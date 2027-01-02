package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

const (
	// Disjoint from WGPair's UDP port ranges (20000..39999 & 40000..59999).
	forwardWGPortBase       = 60000
	forwardMaxSlots         = 5000
	forwardFailureThreshold = 2
	forwardFreshnessTTL     = 45 * time.Second
)

type ForwardRequest struct {
	GroupID   string `json:"group_id,omitempty"`
	EntryUUID string `json:"entry_uuid"`
	PeerUUID  string `json:"peer_uuid"`
	EntryPort int    `json:"entry_port"`
	Mode      string `json:"mode"`
	Protocol  string `json:"protocol"`
	Priority  int    `json:"priority,omitempty"`
	Weight    int    `json:"weight,omitempty"`
}

type ForwardMemberUpdate struct {
	ID       string `json:"id"`
	Priority *int   `json:"priority,omitempty"`
	Weight   *int   `json:"weight,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
}

type forwardLinkSpec struct {
	u     *url.URL
	vmess map[string]any
}

func (s forwardLinkSpec) rewrite(host string, port int, label string) string {
	if s.vmess != nil {
		cp := make(map[string]any, len(s.vmess)+4)
		for k, v := range s.vmess {
			cp[k] = v
		}
		origHost, _ := cp["add"].(string)
		origHost = strings.TrimSpace(origHost)
		tlsVal, _ := cp["tls"].(string)
		sniVal, _ := cp["sni"].(string)
		if strings.EqualFold(strings.TrimSpace(tlsVal), "tls") &&
			strings.TrimSpace(sniVal) == "" &&
			origHost != "" && net.ParseIP(origHost) == nil {
			cp["sni"] = origHost
		}
		cp["add"] = host
		cp["port"] = strconv.Itoa(port)
		cp["ps"] = label
		raw, err := json.Marshal(cp)
		if err != nil {
			return ""
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)
	}
	if s.u == nil {
		return ""
	}
	u := *s.u
	scheme := strings.ToLower(u.Scheme)
	origHost := strings.TrimSpace(u.Hostname())
	if scheme == "socks" {
		u.Scheme = "socks5"
	}
	if origHost != "" && net.ParseIP(origHost) == nil {
		q := u.Query()
		sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
		needsSNI := (scheme == "trojan" && sec != "none") ||
			(scheme == "anytls" && sec != "none") ||
			(scheme == "vless" && (sec == "tls" || sec == "reality"))
		if needsSNI && strings.TrimSpace(q.Get("sni")) == "" && strings.TrimSpace(q.Get("peer")) == "" {
			q.Set("sni", origHost)
			u.RawQuery = q.Encode()
		}
	}
	u.Host = net.JoinHostPort(host, strconv.Itoa(port))
	u.Fragment = label
	u.RawFragment = ""
	return u.String()
}

type forwardTarget struct {
	entry, peer                 database.NodePool
	link                        *url.URL
	spec                        forwardLinkSpec
	port                        int
	entryIdentity, peerIdentity string
}

func forwardRevision(r database.PortForward) uint64 {
	if r.Revision == 0 {
		return 1
	}
	return r.Revision
}

func isForwardableTCPTransport(transport string) bool {
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "", "tcp", "ws", "httpupgrade", "grpc", "http", "h2":
		return true
	default:
		return false
	}
}

func forwardNodeRoleValid(n database.NodePool) bool {
	return n.RoutingType == 1 || n.RoutingType == 2
}

func forwardEntryEligible(n database.NodePool) bool {
	return forwardPeerEligible(n) && wgIPv4(n.IPV4)
}

func forwardPeerEligible(n database.NodePool) bool {
	return forwardNodeRoleValid(n) && !n.IsBlocked && !nodeQuotaBlocked(n) && !n.TunnelEnabled && n.TunnelID == ""
}

func forwardingLink(n database.NodePool, protocol string) (forwardLinkSpec, int, error) {
	raw := strings.TrimSpace(n.Links[protocol])
	if raw == "" || contains(n.DisabledLinks, protocol) || n.TunnelEnabled {
		return forwardLinkSpec{}, 0, errors.New("落地缺少已启用的 TCP 转发协议")
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "vmess://") {
		decoded := safeBase64Decode(raw[8:])
		if decoded == "" {
			return forwardLinkSpec{}, 0, errors.New("落地 VMess 链接格式无效")
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(decoded), &body); err != nil {
			return forwardLinkSpec{}, 0, errors.New("落地 VMess 链接格式无效")
		}
		idStr, _ := body["id"].(string)
		if strings.TrimSpace(idStr) == "" {
			return forwardLinkSpec{}, 0, errors.New("落地 VMess UUID 无效")
		}
		port := parseInt(body["port"])
		if port < 1 || port > 65535 {
			return forwardLinkSpec{}, 0, errors.New("落地监听端口无效")
		}
		netType := ""
		if v, ok := body["net"]; ok && v != nil {
			netType = fmt.Sprint(v)
		}
		if !isForwardableTCPTransport(netType) {
			return forwardLinkSpec{}, 0, errors.New("此 VMess 传输不支持 TCP 透传")
		}
		return forwardLinkSpec{vmess: body}, port, nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return forwardLinkSpec{}, 0, errors.New("落地协议链接格式无效")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return forwardLinkSpec{}, 0, errors.New("落地监听端口无效")
	}
	switch strings.ToLower(u.Scheme) {
	case "vless":
		if u.User == nil {
			return forwardLinkSpec{}, 0, errors.New("落地 VLESS UUID 无效")
		}
		if _, err = uuid.Parse(u.User.Username()); err != nil {
			return forwardLinkSpec{}, 0, errors.New("落地 VLESS UUID 无效")
		}
		if !isForwardableTCPTransport(u.Query().Get("type")) {
			return forwardLinkSpec{}, 0, errors.New("此 VLESS 传输不支持 TCP 透传")
		}
	case "trojan":
		if u.User == nil || u.User.String() == "" {
			return forwardLinkSpec{}, 0, errors.New("落地 Trojan 凭据无效")
		}
		if !isForwardableTCPTransport(u.Query().Get("type")) {
			return forwardLinkSpec{}, 0, errors.New("此 Trojan 传输不支持 TCP 透传")
		}
	case "ss":
		if u.User == nil || u.User.String() == "" {
			return forwardLinkSpec{}, 0, errors.New("落地 Shadowsocks 凭据无效")
		}
	case "anytls":
		if u.User == nil || u.User.String() == "" {
			return forwardLinkSpec{}, 0, errors.New("落地 AnyTLS 凭据无效")
		}
		if !isForwardableTCPTransport(u.Query().Get("type")) {
			return forwardLinkSpec{}, 0, errors.New("此 AnyTLS 传输不支持 TCP 透传")
		}
	case "socks5", "socks":
		if u.Hostname() == "" {
			return forwardLinkSpec{}, 0, errors.New("落地 SOCKS5 地址无效")
		}
	default:
		return forwardLinkSpec{}, 0, errors.New("该协议不支持 TCP 转发（仅支持 VLESS / Trojan / SS / VMess TCP / AnyTLS / SOCKS5）")
	}
	return forwardLinkSpec{u: u}, port, nil
}

// Check ownership using the caller's transaction. Creation already holds the
// node lock, so calling the locking subscription wrappers here would deadlock.
func checkedForwardingLink(db *gorm.DB, n database.NodePool, protocol string) (forwardLinkSpec, int, error) {
	spec, port, err := forwardingLink(n, protocol)
	if err != nil {
		return spec, port, err
	}
	ss, reality := protocol == "ss", protocol == "reality"
	if u := spec.u; u != nil {
		ss = ss || strings.EqualFold(u.Scheme, "ss")
		reality = reality || (strings.EqualFold(u.Scheme, "vless") && strings.EqualFold(u.Query().Get("security"), "reality"))
	}
	if db == nil || (ss && landingSSBlockedWithDB(db, n.UUID)) || (reality && !realityAllowedWithDB(db, n.UUID)) {
		return forwardLinkSpec{}, 0, errors.New("协议受 WireGuard 配对保护，无法用于中转")
	}
	return spec, port, nil
}

var (
	forwardCGNATPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	forwardBenchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	forwardReservedPrefix  = netip.MustParsePrefix("240.0.0.0/4")
)

func publicForwardPeer(n database.NodePool) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(n.IPV4))
	if !forwardPeerEligible(n) || err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	return !forwardCGNATPrefix.Contains(ip) && !forwardBenchmarkPrefix.Contains(ip) && !forwardReservedPrefix.Contains(ip)
}

// ForwardCapabilities mirrors the entry and public destination checks without
// sending Agent identities to the browser.
func ForwardCapabilities(n database.NodePool, binding string) (canEnter, canPublic bool) {
	return binding == "bound" && forwardEntryEligible(n), publicForwardPeer(n)
}

// ForwardableProtocols returns sorted TCP-forwardable protocols enabled on a node.
func ForwardableProtocols(n database.NodePool) []string {
	if !forwardPeerEligible(n) {
		return []string{}
	}
	out := make([]string, 0, len(n.Links))
	for proto := range n.Links {
		if _, _, err := checkedForwardingLink(database.DB, n, proto); err == nil {
			out = append(out, proto)
		}
	}
	sort.Strings(out)
	return out
}

func nodeProtocolPorts(entry database.NodePool) map[int]string {
	ports := make(map[int]string)
	for proto, raw := range entry.Links {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || contains(entry.DisabledLinks, proto) {
			continue
		}
		if port := entry.LinkPorts[proto]; port > 0 && port <= 65535 {
			ports[port] = proto
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "vmess://") {
			if decoded := safeBase64Decode(trimmed[8:]); decoded != "" {
				var body map[string]any
				if json.Unmarshal([]byte(decoded), &body) == nil {
					if port := parseInt(body["port"]); port > 0 && port <= 65535 {
						ports[port] = proto
					}
				}
			}
			continue
		}
		if u, err := url.Parse(trimmed); err == nil {
			if port, err := strconv.Atoi(u.Port()); err == nil && port > 0 && port <= 65535 {
				ports[port] = proto
			}
		}
	}
	return ports
}

func reservedWGListeners(db *gorm.DB) *gorm.DB {
	return db.Model(&database.WGPair{}).Where("NOT (status = ? AND restore_direct = ?)", "disabled", true)
}

// ForwardReservedPorts supplies the authenticated canvas with just port numbers.
// The transaction still checks the chosen socket against current state.
func ForwardReservedPorts(db *gorm.DB, nodes []database.NodePool) (map[string][]int, error) {
	var pairs []database.WGPair
	if err := reservedWGListeners(db).Select("entry_uuid", "entry_port").Find(&pairs).Error; err != nil {
		return nil, err
	}
	wg := make(map[string]int, len(pairs)) // entry_uuid is unique
	for _, pair := range pairs {
		wg[pair.EntryUUID] = pair.EntryPort
	}
	out := make(map[string][]int, len(nodes))
	for _, n := range nodes {
		if !forwardEntryEligible(n) {
			continue
		}
		ports := nodeProtocolPorts(n)
		if port := wg[n.UUID]; port > 0 {
			ports[port] = "wg"
		}
		for port := range ports {
			out[n.UUID] = append(out[n.UUID], port)
		}
		sort.Ints(out[n.UUID])
	}
	return out, nil
}

func entryPortConflict(db *gorm.DB, entry database.NodePool, port int) error {
	if proto, ok := nodeProtocolPorts(entry)[port]; ok {
		return fmt.Errorf("前置端口 %d 已被本机 %s 协议占用", port, strings.ToUpper(proto))
	}
	var wgCount int64
	if err := reservedWGListeners(db).Where("entry_uuid = ? AND entry_port = ?", entry.UUID, port).Count(&wgCount).Error; err != nil {
		return errors.New("无法核对入口端口，请稍后重试")
	}
	if wgCount > 0 {
		return fmt.Errorf("前置端口 %d 已被现有 WG 配对占用", port)
	}
	return nil
}

func forwardNodes(db *gorm.DB, r database.PortForward) (t forwardTarget, err error) {
	if r.EntryUUID == r.PeerUUID || db.First(&t.entry, "uuid = ?", r.EntryUUID).Error != nil || db.First(&t.peer, "uuid = ?", r.PeerUUID).Error != nil {
		return t, errors.New("请选择不同的前置和落地节点")
	}
	if !forwardEntryEligible(t.entry) || !forwardPeerEligible(t.peer) {
		return t, errors.New("节点状态、流量限制或地址不满足条件")
	}
	if r.Mode == "public" {
		if !publicForwardPeer(t.peer) || t.entry.IPV4 == t.peer.IPV4 {
			return t, errors.New("公网模式需要可达的独立落地公网 IPv4")
		}
	}
	t.spec, t.port, err = checkedForwardingLink(db, t.peer, r.Protocol)
	if err != nil {
		return t, err
	}
	t.link = t.spec.u
	t.entryIdentity, err = wgDefault.identityState(db, t.entry, false)
	if err != nil {
		return t, errors.New("前置 Agent 需要绑定独立身份")
	}
	if r.Mode == "wireguard" {
		t.peerIdentity, err = wgDefault.identityState(db, t.peer, false)
		if err != nil || t.entry.InstallID == t.peer.InstallID {
			return t, errors.New("WG 两端需要不同的已绑定 Agent")
		}
	}
	if r.EntryInstallID != "" && (t.entry.InstallID != r.EntryInstallID || t.entryIdentity != r.EntryIdentity || (r.Mode == "wireguard" && (t.peer.InstallID != r.PeerInstallID || t.peerIdentity != r.PeerIdentity))) {
		return t, errors.New("节点身份已变更，请重新建立线路")
	}
	return t, nil
}

func CreateForward(q ForwardRequest) error {
	q.GroupID = strings.TrimSpace(q.GroupID)
	unlock := WGAcquireNodeLocks(q.EntryUUID, q.PeerUUID)
	defer unlock()
	var createdID string
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		return insertForward(tx, q, &createdID)
	})
	if err != nil && createdID != "" {
		forgetForwardStops(createdID)
	}
	return err
}

// Caller holds the node locks and must discard stop proofs on rollback.
func insertForward(tx *gorm.DB, q ForwardRequest, createdID *string) error {
	if q.Priority <= 0 {
		q.Priority = 10
	}
	if q.Weight < 1 {
		q.Weight = 1
	}
	if q.Weight > 20 {
		q.Weight = 20
	}
	if q.GroupID != "" {
		var grp database.ForwardGroup
		if err := lockForwardGroupRow(tx, q.GroupID, &grp); err != nil {
			return errors.New("所属中转调度组不存在")
		}
		q.PeerUUID = grp.PeerUUID
		q.Protocol = grp.Protocol
		q.EntryPort = grp.EntryPort
	}
	if q.EntryPort < 1 || q.EntryPort > 65535 || (q.Mode != "public" && q.Mode != "wireguard") || q.Protocol == "" {
		return errors.New("端口、协议或传输方式无效")
	}
	id := uuid.New()
	r := database.PortForward{
		EntryRemoved: true,
		PeerRemoved:  true,
		Revision:     1,
		ID:           strings.ReplaceAll(id.String(), "-", ""),
		GroupID:      q.GroupID,
		EntryUUID:    q.EntryUUID,
		PeerUUID:     q.PeerUUID,
		EntryPort:    q.EntryPort,
		Mode:         q.Mode,
		Protocol:     q.Protocol,
		Priority:     q.Priority,
		Weight:       q.Weight,
		Enabled:      true,
	}
	t, err := forwardNodes(tx, r)
	if err != nil {
		return err
	}
	if err := entryPortConflict(tx, t.entry, q.EntryPort); err != nil {
		return err
	}
	r.EntryInstallID = t.entry.InstallID
	r.PeerInstallID = t.peer.InstallID
	r.EntryIdentity = t.entryIdentity
	r.PeerIdentity = t.peerIdentity
	if q.Mode == "wireguard" {
		var used []int
		if err = tx.Model(&database.PortForward{}).Where("slot IS NOT NULL").Pluck("slot", &used).Error; err != nil {
			return err
		}
		slots := make(map[int]bool, len(used))
		for _, v := range used {
			slots[v] = true
		}
		first := (int(id[0])<<8 | int(id[1])) % forwardMaxSlots
		for i := 0; i < forwardMaxSlots; i++ {
			slot := (first + i) % forwardMaxSlots
			if !slots[slot] {
				r.Slot = &slot
				break
			}
		}
		if r.Slot == nil {
			return errors.New("没有可分配的 WG 端口与隧道地址")
		}
	}
	if err = tx.Create(&r).Error; err != nil {
		return errors.New("保存失败，请确认前置监听端口未被其他线路占用")
	}
	// Publish before commit so a worker cannot dispatch before we record
	// that these newly allocated endpoints have never been touched.
	*createdID = r.ID
	recordForwardStop(r, false)
	if r.Mode == "wireguard" {
		recordForwardStop(r, true)
	}
	return nil
}

func UpdateForwardMember(u ForwardMemberUpdate) error {
	id := strings.TrimSpace(u.ID)
	if id == "" {
		return errors.New("缺少线路 ID")
	}
	var wake bool
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var cur database.PortForward
		// Serialize enable/disable with revision advances from cleanup workers.
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND removing = ?", id, false).First(&cur).Error; err != nil {
			return errors.New("线路不存在或正在清理")
		}
		updates := map[string]interface{}{}
		if u.Priority != nil {
			p := *u.Priority
			if p < 1 {
				p = 1
			}
			if p > 999 {
				p = 999
			}
			updates["priority"] = p
		}
		if u.Weight != nil {
			w := *u.Weight
			if w < 1 {
				w = 1
			}
			if w > 20 {
				w = 20
			}
			updates["weight"] = w
		}
		if u.Enabled != nil {
			updates["enabled"] = *u.Enabled
			if *u.Enabled != cur.Enabled {
				updates["revision"] = forwardRevision(cur) + 1
				wake = true
			}
		}
		if len(updates) == 0 {
			return nil
		}
		res := tx.Model(&database.PortForward{}).Where("id = ? AND removing = ?", id, false).Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return errors.New("线路不存在或正在清理")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if u.Enabled != nil && !*u.Enabled {
		forwardHealth.Store(id, forwardObservation{
			at:      time.Now(),
			message: "停用中，等待 Agent 停止监听",
		})
	}
	if wake {
		select {
		case forwardWakeCh <- struct{}{}:
		default:
		}
	}
	return nil
}

var (
	forwardWakeCh       = make(chan struct{}, 1)
	forwardReadyCheckFn = forwardAgentReady
	forwardSendFn       = sendBoundCommand
)

type forwardObservation struct {
	quotaStop        *forwardQuotaStop
	at               time.Time
	confirmedAt      time.Time
	message, link    string
	specHash         string
	activeRev        uint64
	consecutiveFails int
	latencyMs        int64
	activeConns      int64
	throughputBPS    *float64
}

func forwardSpecHash(r database.PortForward, t forwardTarget) string {
	slot := -1
	if r.Slot != nil {
		slot = *r.Slot
	}
	return wgHash(fmt.Sprintf("%s|%s|%d|%d|%s|%s|%d|%s|%s|%s|%s",
		r.Mode,
		r.Protocol,
		r.EntryPort,
		t.port,
		strings.TrimSpace(t.entry.IPV4),
		strings.TrimSpace(t.peer.IPV4),
		slot,
		r.EntryInstallID,
		r.PeerInstallID,
		r.EntryIdentity,
		r.PeerIdentity,
	))
}

func (obs forwardObservation) matchesTarget(r database.PortForward, t forwardTarget) bool {
	return obs.activeRev == forwardRevision(r) && obs.specHash == forwardSpecHash(r, t) && obs.link == wgHash(forwardedLink(t, r))
}

func forwardRouteAgentsReady(r database.PortForward) bool {
	return forwardReadyCheckFn(r.EntryInstallID, r.EntryIdentity) &&
		(r.Mode != "wireguard" || forwardReadyCheckFn(r.PeerInstallID, r.PeerIdentity))
}

func (obs forwardObservation) fresh(now time.Time) bool {
	return obs.link != "" && !obs.confirmedAt.IsZero() && now.Sub(obs.confirmedAt) <= forwardFreshnessTTL
}

// A backup can say "removed" even though the agent was activated later.
// Only skip a side we created or confirmed in this process, on the same
// installation and binding, with no subsequent setup attempt.
type forwardSide struct {
	id   string
	peer bool
}

type forwardStopReceipt struct {
	install, identity string
	revision          uint64
}

var forwardStops sync.Map // forwardSide -> forwardStopReceipt

func recordForwardStop(r database.PortForward, peer bool) {
	install, identity := r.EntryInstallID, r.EntryIdentity
	if peer {
		install, identity = r.PeerInstallID, r.PeerIdentity
	}
	forwardStops.Store(forwardSide{r.ID, peer}, forwardStopReceipt{install, identity, forwardRevision(r)})
}

func forgetForwardStops(id string) {
	forwardStops.Delete(forwardSide{id, false})
	forwardStops.Delete(forwardSide{id, true})
}

func forwardStoppedSides(r database.PortForward) (entry, peer bool) {
	confirmed := func(peer bool, install, identity string) bool {
		v, ok := forwardStops.Load(forwardSide{r.ID, peer})
		if !ok || install == "" || identity == "" {
			return false
		}
		s := v.(forwardStopReceipt)
		// A conflict on the other side can advance the shared revision.
		return s.install == install && s.identity == identity && s.revision <= forwardRevision(r)
	}
	return r.EntryRemoved && confirmed(false, r.EntryInstallID, r.EntryIdentity),
		r.Mode == "public" || r.PeerRemoved && confirmed(true, r.PeerInstallID, r.PeerIdentity)
}

func forwardDisabledConfirmed(r database.PortForward) bool {
	entry, peer := forwardStoppedSides(r)
	return entry && peer
}

var forwardHealth sync.Map // id -> forwardObservation; a process restart requires fresh confirmation.

func forwardPayloads(r database.PortForward, t forwardTarget) (a, b wgrelay.Payload) {
	slot := *r.Slot
	host := slot * 2
	rev := forwardRevision(r)
	port := forwardWGPortBase + (slot % forwardMaxSlots)
	addr := func(i int) string { return fmt.Sprintf("10.210.%d.%d/32", i>>8, i&255) }
	a = wgrelay.Payload{
		PairID:       r.ID,
		Revision:     rev,
		Topology:     wgrelay.TransparentTopology,
		Role:         "entry",
		EntryPort:    r.EntryPort,
		TargetPort:   t.port,
		LocalAddress: addr(host),
		PeerAddress:  addr(host + 1),
		ListenPort:   port,
		PeerPort:     port,
	}
	b = a
	b.Role = "landing"
	b.LocalAddress, b.PeerAddress = a.PeerAddress, a.LocalAddress
	b.PeerEndpoint = t.entry.IPV4
	return a, b
}

type forwardSender func(context.Context, string, string, string, interface{}) (json.RawMessage, error)

type forwardCmdError struct {
	action string
	cause  error
}

func (e *forwardCmdError) Error() string {
	return fmt.Sprintf("%s 未确认，请检查 Agent 版本、连通性和端口", e.action)
}
func (e *forwardCmdError) Unwrap() error { return e.cause }

func forwardErrText(err error) string {
	var parts []string
	for cur := err; cur != nil; cur = errors.Unwrap(cur) {
		parts = append(parts, strings.ToLower(cur.Error()))
	}
	return strings.Join(parts, " ")
}

func forwardNeedsRevisionBump(err error) bool {
	if err == nil {
		return false
	}
	msg := forwardErrText(err)
	return strings.Contains(msg, "newer prepare revision") ||
		strings.Contains(msg, "revision conflict") ||
		strings.Contains(msg, "stale")
}

func forwardNeedsFullSetup(err error) bool {
	if err == nil {
		return false
	}
	msg := forwardErrText(err)
	return strings.Contains(msg, "prepared first") ||
		strings.Contains(msg, "not configured") ||
		strings.Contains(msg, "verified before activation") ||
		strings.Contains(msg, "newer prepare revision")
}

func forwardCommand(ctx context.Context, send forwardSender, id, identity, action string, p wgrelay.Payload) (wgrelay.Status, error) {
	var s wgrelay.Status
	data, err := send(ctx, id, identity, "wg-forward-"+action, p)
	if err != nil {
		return s, &forwardCmdError{action: action, cause: err}
	}
	if json.Unmarshal(data, &s) != nil || s.PairID != p.PairID || s.Revision != p.Revision {
		return s, &forwardCmdError{action: action, cause: errors.New("invalid agent status reply")}
	}
	return s, nil
}

func syncForward(ctx context.Context, r database.PortForward, t forwardTarget, send forwardSender) error {
	_, err := syncForwardWithFastPath(ctx, r, t, send, false)
	return err
}

func syncForwardWithFastPath(ctx context.Context, r database.PortForward, t forwardTarget, send forwardSender, alreadyActive bool) (wgrelay.Status, error) {
	entry := func(action string, p wgrelay.Payload) (wgrelay.Status, error) {
		return forwardCommand(ctx, send, r.EntryInstallID, r.EntryIdentity, action, p)
	}
	peer := func(action string, p wgrelay.Payload) (wgrelay.Status, error) {
		return forwardCommand(ctx, send, r.PeerInstallID, r.PeerIdentity, action, p)
	}
	rev := forwardRevision(r)
	ref := wgrelay.Payload{PairID: r.ID, Revision: rev}
	var status wgrelay.Status
	var err error
	if r.Mode == "public" {
		ref.EntryPort = r.EntryPort
		ref.PeerEndpoint = t.peer.IPV4
		ref.TargetPort = t.port
		status, err = entry("public", ref)
	} else {
		if r.Slot == nil {
			return status, errors.New("缺少 WG 隧道地址")
		}
		// Fast-path renewal for an already active WG route: only verify & renew lease (2 RPCs instead of 6).
		if alreadyActive {
			if vst, e := entry("verify", ref); e == nil {
				if st, e2 := entry("activate", ref); e2 == nil && st.Phase == "active" && st.ProxyListening && st.TargetTCPVerified {
					if st.LatencyMs <= 0 && vst.LatencyMs > 0 {
						st.LatencyMs = vst.LatencyMs
					}
					return st, nil
				} else if e2 != nil && !forwardNeedsFullSetup(e2) {
					return st, e2
				}
			} else if !forwardNeedsFullSetup(e) {
				return vst, e
			}
		}
		a, b := forwardPayloads(r, t)
		pa, pb := a, b
		pa.PeerPort = 0
		pb.PeerPort = 0
		pb.PeerEndpoint = ""
		sa, e := entry("prepare", pa)
		if e != nil {
			return status, e
		}
		sb, e := peer("prepare", pb)
		if e != nil {
			return status, e
		}
		a.PeerPublicKey = sb.PublicKey
		b.PeerPublicKey = sa.PublicKey
		if _, e = entry("configure", a); e != nil {
			return status, e
		}
		if _, e = peer("configure", b); e != nil {
			return status, e
		}
		vst, e := entry("verify", ref)
		if e != nil {
			return status, e
		}
		status, err = entry("activate", ref)
		if err == nil && status.LatencyMs <= 0 && vst.LatencyMs > 0 {
			status.LatencyMs = vst.LatencyMs
		}
	}
	if err != nil {
		return status, err
	}
	if status.Phase != "active" || !status.ProxyListening || !status.TargetTCPVerified {
		return status, errors.New("前置监听或落地连通性尚未确认")
	}
	return status, nil
}

func RequestForwardRemoval(id string) error {
	res := database.DB.Model(&database.PortForward{}).Where("id = ?", id).Update("removing", true)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return errors.New("线路不存在")
	}
	forwardHealth.Delete(id)
	return nil
}

// cleanupPins only considers outstanding shutdowns on the original nodes and
// installations. The opaque confirmation changes if either binding changes.
func cleanupPins(db *gorm.DB, r database.PortForward) (map[string]any, string, error) {
	updates := make(map[string]any)
	check := func(nodeID, installID, pin, column string) error {
		if nodeID == "" || installID == "" || pin == "" {
			return ErrAgentIdentity
		}
		var node database.NodePool
		if err := db.Select("uuid", "install_id").Where("uuid = ? AND install_id = ?", nodeID, installID).First(&node).Error; err != nil {
			return err
		}
		current, err := wgDefault.identityState(db, node, false)
		if err != nil {
			return err
		}
		if current != pin {
			updates[column] = current
		}
		return nil
	}
	entryDone, peerDone := forwardStoppedSides(r)
	if !entryDone {
		if err := check(r.EntryUUID, r.EntryInstallID, r.EntryIdentity, "entry_identity"); err != nil {
			return nil, "", err
		}
	}
	if !peerDone {
		if err := check(r.PeerUUID, r.PeerInstallID, r.PeerIdentity, "peer_identity"); err != nil {
			return nil, "", err
		}
	}
	if len(updates) == 0 {
		return nil, "", nil
	}
	return updates, wgHash(fmt.Sprintf("cleanup:%s:%d:%v:%v", r.ID, r.Revision, updates["entry_identity"], updates["peer_identity"])), nil
}

// ConfirmForwardCleanup changes only a terminal, removing route. The worker
// still requires a matching authenticated session and a verified removal reply.
func ConfirmForwardCleanup(id, confirmation string) error {
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var r database.PortForward
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND removing = ?", id, true).First(&r).Error; err != nil {
			return err
		}
		updates, expected, err := cleanupPins(tx, r)
		if err != nil {
			return err
		}
		if expected == "" || confirmation != expected {
			return ErrAgentIdentity
		}
		return requireSingleWrite(tx.Model(&r).Where("removing = ? AND revision = ?", true, r.Revision).Updates(updates))
	})
	if err == nil {
		select {
		case forwardWakeCh <- struct{}{}:
		default:
		}
	}
	return err
}

func forwardStopConflict(err error) bool {
	return errors.Is(err, wgrelay.ErrStaleRevision) || errors.Is(err, wgrelay.ErrRevisionConflict)
}

// A restored panel may lag behind the agent's last acknowledged stop. Persist
// each advance before sending it, so a restart or re-enable cannot reuse it.
// Deletion uses N+1, whereas disabling has already reserved N for the stop.
func stopForwardSides(ctx context.Context, r *database.PortForward) bool {
	if r.Enabled && !r.Removing {
		return false
	}
	stop := func(id, identity, action, field string) bool {
		if strings.TrimSpace(id) == "" || strings.TrimSpace(identity) == "" {
			return false
		}
		peer := field == "peer_removed"
		pending := func() *gorm.DB {
			q := database.DB.WithContext(ctx).Model(&database.PortForward{}).
				Where("id = ? AND revision = ? AND enabled = ? AND removing = ?", r.ID, r.Revision, r.Enabled, r.Removing)
			if peer {
				return q.Where("peer_install_id = ? AND peer_identity = ?", id, identity)
			}
			return q.Where("entry_install_id = ? AND entry_identity = ?", id, identity)
		}
		// Invalidate a restored flag even if the agent is currently offline.
		if (peer && r.PeerRemoved) || (!peer && r.EntryRemoved) {
			if requireSingleWrite(pending().Where(field+" = ?", true).Update(field, false)) != nil {
				return false
			}
		}
		// Bound work per agent per tick. Larger gaps resume at the saved revision.
		for step := uint64(1); step <= 8 && ctx.Err() == nil; step *= 2 {
			rev := forwardRevision(*r)
			ref := wgrelay.Payload{PairID: r.ID, Revision: rev}
			if r.Removing {
				ref.Revision++
			}
			status, err := forwardCommand(ctx, forwardSendFn, id, identity, action, ref)
			conflict := forwardStopConflict(err)
			if !conflict && (err != nil || status.Phase != "removed") {
				return false
			}
			// Older snapshots may store NULL for an unconfirmed side.
			q := pending().Where(field + " IS NOT TRUE")
			if !conflict {
				if requireSingleWrite(q.Update(field, true)) != nil {
					return false
				}
				recordForwardStop(*r, peer)
				return true
			}
			if rev > math.MaxInt64-step || requireSingleWrite(q.Update("revision", rev+step)) != nil {
				return false
			}
			r.Revision = rev + step
		}
		return false
	}
	action := "stop"
	if r.Mode == "wireguard" {
		action = "remove"
	}
	entryDone, peerDone := forwardStoppedSides(*r)
	entryDone = entryDone || stop(r.EntryInstallID, r.EntryIdentity, action, "entry_removed")
	peerDone = peerDone || stop(r.PeerInstallID, r.PeerIdentity, "remove", "peer_removed")
	return entryDone && peerDone
}

func removeForward(ctx context.Context, r database.PortForward) {
	if r.Removing && stopForwardSides(ctx, &r) {
		res := database.DB.WithContext(ctx).Where("removing = ? AND revision = ? AND entry_removed = ? AND (mode = ? OR peer_removed = ?)", true, r.Revision, true, "public", true).Delete(&r)
		if res.Error == nil && res.RowsAffected == 1 {
			forgetForwardStops(r.ID)
		}
	}
}

func forwardedLink(t forwardTarget, r database.PortForward) string {
	spec := t.spec
	if spec.u == nil && spec.vmess == nil {
		spec.u = t.link
	}
	return spec.rewrite(t.entry.IPV4, r.EntryPort, fmt.Sprintf("%s → %s · %d", t.entry.Name, t.peer.Name, r.EntryPort))
}

// PortForwardNodeInUse reports whether nodeUUID participates in any port-forward route.
func PortForwardNodeInUse(nodeUUID string) bool {
	nodeUUID = strings.TrimSpace(nodeUUID)
	if nodeUUID == "" || database.DB == nil || !database.DB.Migrator().HasTable(&database.PortForward{}) {
		return false
	}
	var count int64
	if err := database.DB.Model(&database.PortForward{}).Where("entry_uuid = ? OR peer_uuid = ?", nodeUUID, nodeUUID).Count(&count).Error; err != nil {
		return true
	}
	return count > 0
}

// TriggerPortForwardQuotaStop immediately withdraws subscriptions and stops entry
// forwarding for routes touching a quota-exceeded node without mutating landing VLESS links.
func TriggerPortForwardQuotaStop(nodeUUID string) bool {
	_, reserved := stopQuotaForwards(nodeUUID)
	return reserved
}

func stopQuotaForwards(nodeUUID string) (matched, reserved bool) {
	nodeUUID = strings.TrimSpace(nodeUUID)
	if nodeUUID == "" || database.DB == nil {
		return false, false
	}
	var rows []database.PortForward
	if err := database.DB.Where("(entry_uuid = ? OR peer_uuid = ?) AND enabled = ? AND removing = ?", nodeUUID, nodeUUID, true, false).Find(&rows).Error; err != nil {
		return false, false
	}
	reserved = true
	for _, r := range rows {
		if v, ok := forwardHealth.Load(r.ID); ok {
			obs := v.(forwardObservation)
			if obs.quotaStop != nil && obs.activeRev == forwardRevision(r) {
				obs.quotaStop.dispatch(r)
				continue
			}
		}
		if !reserveForwardStop(r) {
			reserved = false
		}
	}
	return len(rows) > 0, reserved
}

// A stop may be triggered by the websocket reader itself, so never wait for
// an Agent response on that goroutine. Retry unacknowledged sides on ticks.
type forwardQuotaStop struct {
	mu                  sync.Mutex
	entryDone, peerDone bool
}

func reserveForwardStop(r database.PortForward) bool {
	// N+1 fences in-flight setup. N+2 is reserved for recovery, so even a
	// delayed remove cannot tear down a subsequently re-verified route.
	rev := forwardRevision(r)
	var touched database.PortForward
	res := database.DB.Model(&touched).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "entry_removed"}, {Name: "peer_removed"}}}).
		Where("id = ? AND revision = ? AND enabled = ? AND removing = ?", r.ID, r.Revision, true, false).
		Update("revision", rev+2)
	if res.Error != nil || res.RowsAffected != 1 {
		return false
	}
	r.EntryRemoved, r.PeerRemoved = touched.EntryRemoved, touched.PeerRemoved
	entryDone, peerDone := forwardStoppedSides(r)
	r.Revision = rev + 2
	stop := &forwardQuotaStop{entryDone: entryDone, peerDone: peerDone}
	forwardHealth.Store(r.ID, forwardObservation{activeRev: r.Revision, at: time.Now(), message: "节点已触发流量阈值停机，已暂停转发", quotaStop: stop})
	stop.dispatch(r)
	return true
}

func (s *forwardQuotaStop) dispatch(r database.PortForward) {
	if !s.mu.TryLock() {
		return
	}
	entry := !s.entryDone && forwardReadyCheckFn(r.EntryInstallID, r.EntryIdentity)
	peer := !s.peerDone && forwardReadyCheckFn(r.PeerInstallID, r.PeerIdentity)
	if !entry && !peer {
		s.mu.Unlock()
		return
	}
	send := forwardSendFn
	go func() {
		defer s.mu.Unlock()
		ref := wgrelay.Payload{PairID: r.ID, Revision: r.Revision - 1}
		remove := func(id, identity, action string) bool {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			status, err := forwardCommand(ctx, send, id, identity, action, ref)
			if forwardStopConflict(err) {
				// Let the next quota check reserve a newer stop/recovery pair.
				// Never discard a newer observation after quota recovery.
				if v, ok := forwardHealth.Load(r.ID); ok && v.(forwardObservation).quotaStop == s {
					forwardHealth.CompareAndDelete(r.ID, v)
				}
			}
			return err == nil && status.Phase == "removed"
		}
		if entry {
			action := "stop"
			if r.Mode == "wireguard" {
				action = "remove"
			}
			s.entryDone = remove(r.EntryInstallID, r.EntryIdentity, action)
		}
		if peer {
			s.peerDone = remove(r.PeerInstallID, r.PeerIdentity, "remove")
		}
	}()
}

func forwardStillCurrent(r database.PortForward, spec string) bool {
	var latest database.PortForward
	if err := database.DB.First(&latest, "id = ? AND enabled = ? AND removing = ? AND revision = ?", r.ID, true, false, r.Revision).Error; err != nil {
		return false
	}
	target, err := forwardNodes(database.DB, latest)
	return err == nil && forwardSpecHash(latest, target) == spec
}

func stopDisabledForward(ctx context.Context, r database.PortForward) {
	msg := "停用中，等待 Agent 停止监听"
	if stopForwardSides(ctx, &r) {
		msg = "已手动停用"
	}
	forwardHealth.Store(r.ID, forwardObservation{
		at:      time.Now(),
		message: msg,
	})
}

func runForward(ctx context.Context, r database.PortForward) {
	if r.Removing {
		forwardHealth.Delete(r.ID)
		removeForward(ctx, r)
		return
	}
	if !r.Enabled {
		stopDisabledForward(ctx, r)
		return
	}
	now := time.Now()
	var prev forwardObservation
	if v, ok := forwardHealth.Load(r.ID); ok {
		prev = v.(forwardObservation)
	}
	rev := forwardRevision(r)

	t, err := forwardNodes(database.DB, r)
	if nodeQuotaBlocked(t.entry) || nodeQuotaBlocked(t.peer) {
		if prev.quotaStop != nil && prev.activeRev == rev {
			prev.quotaStop.dispatch(r)
		} else {
			reserveForwardStop(r)
		}
		return
	}
	var syncedStatus wgrelay.Status
	var specHash, linkHash string
	hardFailure := false
	if err != nil {
		hardFailure = true
	} else {
		specHash = forwardSpecHash(r, t)
		linkHash = wgHash(forwardedLink(t, r))
		specChanged := prev.specHash != "" && prev.specHash != specHash
		switch {
		case !forwardReadyCheckFn(r.EntryInstallID, r.EntryIdentity):
			err = errors.New("前置 Agent 离线或尚未升级到支持端口转发的版本")
			hardFailure = true
		case r.Mode == "wireguard" && !forwardReadyCheckFn(r.PeerInstallID, r.PeerIdentity):
			err = errors.New("落地 Agent 离线或尚未升级到支持端口转发的版本")
			hardFailure = true
		default:
			// If forwarding parameters (e.g. landing target port or endpoint IP) changed
			// while active, advance revision so agents reconfigure cleanly instead of
			// fast-pathing stale settings or hitting an avoidable revision conflict.
			if specChanged {
				nextRev := rev + 1
				res := database.DB.Model(&database.PortForward{}).
					Where("id = ? AND revision = ? AND removing = ? AND enabled = ?", r.ID, r.Revision, false, true).
					Update("revision", nextRev)
				if res.Error != nil || res.RowsAffected != 1 {
					return
				}
				r.Revision = nextRev
				rev = nextRev
			}
			// Mark each attempted side before sending a command. Even a lost reply may
			// have installed resources. Never require cleanup of an untouched endpoint.
			send := func(c context.Context, id, hash, action string, p interface{}) (json.RawMessage, error) {
				field := "entry_removed"
				untouched := r.EntryRemoved
				if id != r.EntryInstallID {
					field = "peer_removed"
					untouched = r.PeerRemoved
				}
				if untouched {
					result := database.DB.Model(&database.PortForward{}).
						Where("id = ? AND removing = ? AND enabled = ? AND revision = ?", r.ID, false, true, r.Revision).
						Update(field, false)
					if result.Error != nil || result.RowsAffected != 1 {
						return nil, errors.New("线路状态已变更")
					}
					if id == r.EntryInstallID {
						r.EntryRemoved = false
					} else {
						r.PeerRemoved = false
					}
				}
				switch action {
				case "wg-forward-prepare", "wg-forward-activate", "wg-forward-public":
					if !forwardStillCurrent(r, specHash) {
						return nil, errors.New("线路或节点状态已变更")
					}
				}
				forwardStops.Delete(forwardSide{r.ID, id != r.EntryInstallID})
				return forwardSendFn(c, id, hash, action, p)
			}
			canFastPath := !specChanged && prev.activeRev == rev && prev.link != "" && prev.link == linkHash && prev.specHash == specHash
			syncedStatus, err = syncForwardWithFastPath(ctx, r, t, send, canFastPath)
			if err != nil && forwardNeedsRevisionBump(err) {
				// Self-heal from agent-side failed/conflict state by advancing revision for next cycle.
				_ = database.DB.Model(&database.PortForward{}).
					Where("id = ? AND revision = ? AND removing = ? AND enabled = ?", r.ID, r.Revision, false, true).
					Update("revision", rev+1).Error
				hardFailure = true
			} else if err != nil && specChanged {
				// Never debounce a stale healthy observation after target parameters changed.
				hardFailure = true
			}
		}
	}

	// An in-flight result (including a debounced failure) must not republish
	// health after a quota stop, member withdrawal, or change of target.
	if specHash != "" && !forwardStillCurrent(r, specHash) {
		return
	}
	if err == nil {
		forwardHealth.Store(r.ID, forwardObservation{
			at:               now,
			confirmedAt:      now,
			link:             linkHash,
			specHash:         specHash,
			activeRev:        rev,
			consecutiveFails: 0,
			latencyMs:        syncedStatus.LatencyMs,
			activeConns:      syncedStatus.ActiveConns,
			throughputBPS:    syncedStatus.ThroughputBPS,
		})
		return
	}

	obs := forwardObservation{
		// Attribute failures to the attempted revision. Without a confirmed
		// timestamp and matching link they cannot make the route healthy.
		activeRev:        rev,
		at:               now,
		message:          err.Error(),
		consecutiveFails: prev.consecutiveFails + 1,
	}
	// Debounce single transient probe blips while keeping strict fail-closed on hard errors, spec changes, or TTL expiry.
	if !hardFailure && specHash != "" && prev.specHash == specHash && prev.link != "" && !prev.confirmedAt.IsZero() && now.Sub(prev.confirmedAt) < forwardFreshnessTTL && obs.consecutiveFails < forwardFailureThreshold {
		obs.confirmedAt = prev.confirmedAt
		obs.link = prev.link
		obs.specHash = prev.specHash
		obs.activeRev = prev.activeRev
		obs.latencyMs = prev.latencyMs
		obs.activeConns = prev.activeConns
	}
	forwardHealth.Store(r.ID, obs)
}

var portForwardTickInterval = 10 * time.Second

// Each route and each group has at most one worker in flight. Slow DNS APIs or
// unresponsive peers cannot stall renewals on unrelated routes.
func RunPortForwards(ctx context.Context) {
	interval := portForwardTickInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var busy sync.Map
	var groupBusy sync.Map
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		var rows []database.PortForward
		if database.DB.Find(&rows).Error == nil {
			for _, row := range rows {
				r := row
				if _, ok := busy.LoadOrStore(r.ID, true); ok {
					continue
				}
				workers.Add(1)
				go func() {
					defer workers.Done()
					defer busy.Delete(r.ID)
					c, cancel := context.WithTimeout(ctx, 40*time.Second)
					defer cancel()
					runForward(c, r)
				}()
			}
		}
		dispatchForwardGroupReconciles(ctx, &groupBusy, &workers)
		select {
		case <-ctx.Done():
			return
		case <-forwardWakeCh:
		case <-ticker.C:
		}
	}
}

type ForwardView struct {
	database.PortForward
	CleanupConfirmation string   `json:"cleanup_confirmation,omitempty"`
	Status              string   `json:"status"`
	Healthy             bool     `json:"healthy"`
	LatencyMs           int64    `json:"latency_ms,omitempty"`
	SampledAt           int64    `json:"sampled_at,omitempty"`
	ThroughputBPS       *float64 `json:"throughput_bps,omitempty"`
	ActiveConns         int64    `json:"active_conns,omitempty"`
	WGPort              int      `json:"wg_port,omitempty"`
	WGTarget            string   `json:"wg_target,omitempty"`
	EntryName           string   `json:"entry_name,omitempty"`
	EntryIP             string   `json:"entry_ip,omitempty"`
	PeerName            string   `json:"peer_name,omitempty"`
	UsedPercent         float64  `json:"used_percent,omitempty"`
	HasTrafficLimit     bool     `json:"has_traffic_limit,omitempty"`
	DaysUntilReset      int      `json:"days_until_reset"`
	IsGroupActive       bool     `json:"is_group_active,omitempty"`
}

func ForwardList() ([]ForwardView, error) {
	var rows []database.PortForward
	if err := database.DB.Order("priority ASC, entry_uuid ASC, entry_port ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]ForwardView, 0, len(rows))
	for _, r := range rows {
		v := ForwardView{PortForward: r, Status: "等待 Agent 确认", DaysUntilReset: -1}
		if r.Slot != nil {
			_, b := forwardPayloads(r, forwardTarget{})
			v.WGPort = b.ListenPort
			v.WGTarget = strings.TrimSuffix(b.LocalAddress, "/32")
		}
		if !r.Enabled {
			if forwardDisabledConfirmed(r) {
				v.Status = "已停用"
			} else {
				v.Status = "停用中，等待 Agent 停止监听"
			}
		} else if value, ok := forwardHealth.Load(r.ID); ok {
			obs := value.(forwardObservation)
			t, err := forwardNodes(database.DB, r)
			if err == nil && obs.matchesTarget(r, t) {
				v.LatencyMs = obs.latencyMs
				v.ActiveConns = obs.activeConns
				ready := forwardRouteAgentsReady(r)
				v.Healthy = ready && obs.fresh(time.Now())
				if v.Healthy && !r.Removing && obs.message == "" {
					v.SampledAt = obs.confirmedAt.UnixMilli()
					if obs.throughputBPS != nil && *obs.throughputBPS >= 0 {
						v.ThroughputBPS = obs.throughputBPS
					}
				}
				switch {
				case !ready:
					v.Status = "等待 Agent 重新连接"
				case obs.message != "":
					v.Status = obs.message
				case v.Healthy:
					v.Status = "TCP 可达"
				}
			} else if obs.message != "" && obs.activeRev == forwardRevision(r) {
				v.Status = obs.message
			}
		}
		if r.Removing {
			v.Status = "等待 Agent 清理"
			v.Healthy = false
			if _, confirmation, err := cleanupPins(database.DB, r); err != nil {
				v.Status = "等待原节点重新绑定 Agent"
			} else if confirmation != "" {
				v.CleanupConfirmation = confirmation
				v.Status = "Agent 已换绑，请确认清理"
			}
		}
		out = append(out, v)
	}
	return out, nil
}

type forwardSubEntry struct {
	entry, peer database.NodePool
	link        string
}

// Complete all readiness checks before reading any endpoints. A slow
// later member must not leave an earlier snapshot of a shared peer in use.
// Re-read health after this pass so withdrawn observations are excluded.
func readySubscriptionRoutes(rows []database.PortForward, vis SubscriptionVisibilityConfig) []database.PortForward {
	ready := make([]database.PortForward, 0, len(rows))
	for _, r := range rows {
		// Visibility of a forwarded route follows its entry node (matching WGPair):
		// hiding a landing node's raw direct IP must not break relay routes pointing to it.
		if !vis.ShouldIncludeNodeInClashSub(r.EntryUUID) {
			continue
		}
		if v, ok := forwardHealth.Load(r.ID); ok && v.(forwardObservation).fresh(time.Now()) && forwardRouteAgentsReady(r) {
			ready = append(ready, r)
		}
	}
	return ready
}

func forwardSubscriptions(vis SubscriptionVisibilityConfig) []forwardSubEntry {
	db := database.DB
	if db == nil || !db.Migrator().HasTable(&database.PortForward{}) {
		return nil
	}
	var rows []database.PortForward
	if db.Where("removing = ? AND enabled = ? AND (group_id = '' OR group_id IS NULL)", false, true).Order("priority ASC, id ASC").Find(&rows).Error != nil {
		return nil
	}
	var out []forwardSubEntry
	for _, r := range readySubscriptionRoutes(rows, vis) {
		v, ok := forwardHealth.Load(r.ID)
		if !ok {
			continue
		}
		obs := v.(forwardObservation)
		if !obs.fresh(time.Now()) {
			continue
		}
		t, err := forwardNodes(db, r)
		if err != nil {
			continue
		}
		link := forwardedLink(t, r)
		if obs.matchesTarget(r, t) {
			// Readiness checks may overlap a member edit or withdrawal.
			var current database.PortForward
			if db.Select("id").Where("id = ? AND revision = ? AND enabled = ? AND removing = ? AND (group_id = '' OR group_id IS NULL)", r.ID, r.Revision, true, false).Take(&current).Error != nil {
				continue
			}
			out = append(out, forwardSubEntry{t.entry, t.peer, link})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].entry.SortIndex < out[j].entry.SortIndex })
	return out
}
