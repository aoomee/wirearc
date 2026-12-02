package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

type ForwardRequest struct {
	EntryUUID string `json:"entry_uuid"`
	PeerUUID  string `json:"peer_uuid"`
	EntryPort int    `json:"entry_port"`
	Mode      string `json:"mode"`
	Protocol  string `json:"protocol"`
}

type forwardTarget struct {
	entry, peer                 database.NodePool
	link                        *url.URL
	port                        int
	entryIdentity, peerIdentity string
}

func forwardingLink(n database.NodePool, protocol string) (*url.URL, int, error) {
	raw := n.Links[protocol]
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "vless" || u.User == nil || contains(n.DisabledLinks, protocol) || n.TunnelEnabled {
		return nil, 0, errors.New("落地缺少已启用的 VLESS TCP 传输")
	}
	if _, err = uuid.Parse(u.User.Username()); err != nil {
		return nil, 0, errors.New("落地 VLESS UUID 无效")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || (n.LinkPorts[protocol] != 0 && n.LinkPorts[protocol] != port) {
		return nil, 0, errors.New("落地监听端口无效")
	}
	switch u.Query().Get("type") {
	case "", "tcp", "ws", "httpupgrade", "grpc", "http", "h2":
	default:
		return nil, 0, errors.New("此 VLESS 传输不支持 TCP 透传")
	}
	return u, port, nil
}

func forwardNodes(db *gorm.DB, r database.PortForward) (t forwardTarget, err error) {
	if r.EntryUUID == r.PeerUUID || db.First(&t.entry, "uuid = ?", r.EntryUUID).Error != nil || db.First(&t.peer, "uuid = ?", r.PeerUUID).Error != nil {
		return t, errors.New("请选择不同的前置和落地节点")
	}
	if !wgNodeEligible(t.entry, "entry") || t.peer.RoutingType != 2 || t.peer.IsBlocked || t.peer.TrafficThresholdReached || t.peer.TunnelEnabled || t.peer.TunnelID != "" {
		return t, errors.New("节点类型、流量限制或地址不满足条件")
	}
	if r.Mode == "public" {
		ip, e := netip.ParseAddr(t.peer.IPV4)
		if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || t.entry.IPV4 == t.peer.IPV4 {
			return t, errors.New("公网模式需要可达的独立落地公网 IPv4")
		}
	}
	t.link, t.port, err = forwardingLink(t.peer, r.Protocol)
	if err != nil {
		return t, err
	}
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
	if q.EntryPort < 1 || q.EntryPort > 65535 || (q.Mode != "public" && q.Mode != "wireguard") || q.Protocol == "" {
		return errors.New("端口、协议或传输方式无效")
	}
	unlock := WGAcquireNodeLocks()
	defer unlock()
	return database.DB.Transaction(func(tx *gorm.DB) error {
		id := uuid.New()
		r := database.PortForward{EntryRemoved: true, PeerRemoved: true, ID: strings.ReplaceAll(id.String(), "-", ""), EntryUUID: q.EntryUUID, PeerUUID: q.PeerUUID, EntryPort: q.EntryPort, Mode: q.Mode, Protocol: q.Protocol}
		t, err := forwardNodes(tx, r)
		if err != nil {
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
			first := int(id[0])<<6 | int(id[1])>>2
			for i := 0; i < 16384; i++ {
				slot := (first + i) % 16384
				if !slots[slot] {
					r.Slot = &slot
					break
				}
			}
			if r.Slot == nil {
				return errors.New("没有可分配的 WG 地址")
			}
		}
		if err = tx.Create(&r).Error; err != nil {
			return errors.New("保存失败，请确认前置监听端口未被其他线路占用")
		}
		return nil
	})
}

type forwardObservation struct {
	at            time.Time
	message, link string
}

var forwardHealth sync.Map // id -> forwardObservation; a process restart requires fresh confirmation.
func forwardPayloads(r database.PortForward, t forwardTarget) (a, b wgrelay.Payload) {
	slot := *r.Slot
	host := slot * 2
	addr := func(i int) string { return fmt.Sprintf("10.210.%d.%d/32", i>>8, i&255) }
	a = wgrelay.Payload{PairID: r.ID, Revision: 1, Topology: wgrelay.TransparentTopology, Role: "entry", EntryPort: r.EntryPort, TargetPort: t.port, LocalAddress: addr(host), PeerAddress: addr(host + 1), ListenPort: 36000 + slot, PeerPort: 36000 + slot}
	b = a
	b.Role = "landing"
	b.LocalAddress, b.PeerAddress = a.PeerAddress, a.LocalAddress
	b.PeerEndpoint = t.entry.IPV4
	return a, b
}

type forwardSender func(context.Context, string, string, string, interface{}) (json.RawMessage, error)

func forwardCommand(ctx context.Context, send forwardSender, id, identity, action string, p wgrelay.Payload) (wgrelay.Status, error) {
	var s wgrelay.Status
	data, err := send(ctx, id, identity, "wg-forward-"+action, p)
	if err != nil || json.Unmarshal(data, &s) != nil || s.PairID != p.PairID || s.Revision != p.Revision {
		return s, fmt.Errorf("%s 未确认，请检查 Agent 版本、连通性和端口", action)
	}
	return s, nil
}

func syncForward(ctx context.Context, r database.PortForward, t forwardTarget, send forwardSender) error {
	entry := func(action string, p wgrelay.Payload) (wgrelay.Status, error) {
		return forwardCommand(ctx, send, r.EntryInstallID, r.EntryIdentity, action, p)
	}
	peer := func(action string, p wgrelay.Payload) (wgrelay.Status, error) {
		return forwardCommand(ctx, send, r.PeerInstallID, r.PeerIdentity, action, p)
	}
	ref := wgrelay.Payload{PairID: r.ID, Revision: 1}
	var status wgrelay.Status
	var err error
	if r.Mode == "public" {
		ref.EntryPort = r.EntryPort
		ref.PeerEndpoint = t.peer.IPV4
		ref.TargetPort = t.port
		status, err = entry("public", ref)
	} else {
		if r.Slot == nil {
			return errors.New("缺少 WG 隧道地址")
		}
		a, b := forwardPayloads(r, t)
		pa, pb := a, b
		pa.PeerPort = 0
		pb.PeerPort = 0
		pb.PeerEndpoint = ""
		sa, e := entry("prepare", pa)
		if e != nil {
			return e
		}
		sb, e := peer("prepare", pb)
		if e != nil {
			return e
		}
		a.PeerPublicKey = sb.PublicKey
		b.PeerPublicKey = sa.PublicKey
		if _, e = entry("configure", a); e != nil {
			return e
		}
		if _, e = peer("configure", b); e != nil {
			return e
		}
		if _, e = entry("verify", ref); e != nil {
			return e
		}
		status, err = entry("activate", ref)
	}
	if err != nil {
		return err
	}
	if status.Phase != "active" || !status.ProxyListening || !status.TargetTCPVerified {
		return errors.New("前置监听或落地连通性尚未确认")
	}
	return nil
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
func removeForward(ctx context.Context, r database.PortForward) {
	ref := wgrelay.Payload{PairID: r.ID, Revision: 2}
	remove := func(id, action, field string) bool {
		s, err := forwardCommand(ctx, sendBoundCommand, id, "", action, ref)
		return err == nil && s.Phase == "removed" && database.DB.Model(&r).Update(field, true).Error == nil
	}
	action := "stop"
	if r.Mode == "wireguard" {
		action = "remove"
	}
	entryDone := r.EntryRemoved || remove(r.EntryInstallID, action, "entry_removed")
	peerDone := r.Mode == "public" || r.PeerRemoved || remove(r.PeerInstallID, "remove", "peer_removed")
	if entryDone && peerDone {
		database.DB.Delete(&r)
	}
}

func forwardedLink(t forwardTarget, r database.PortForward) string {
	u := *t.link
	u.Host = net.JoinHostPort(t.entry.IPV4, strconv.Itoa(r.EntryPort))
	u.Fragment = fmt.Sprintf("%s → %s · %d", t.entry.Name, t.peer.Name, r.EntryPort)
	u.RawFragment = ""
	return u.String()
}

func runForward(ctx context.Context, r database.PortForward) {
	if r.Removing {
		forwardHealth.Delete(r.ID)
		removeForward(ctx, r)
		return
	}
	t, err := forwardNodes(database.DB, r)
	if err == nil {
		switch {
		case !forwardAgentReady(r.EntryInstallID, r.EntryIdentity):
			err = errors.New("前置 Agent 离线或尚未升级到支持端口转发的版本")
		case r.Mode == "wireguard" && !forwardAgentReady(r.PeerInstallID, r.PeerIdentity):
			err = errors.New("落地 Agent 离线或尚未升级到支持端口转发的版本")
		default:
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
					result := database.DB.Model(&r).Where("removing = ?", false).Update(field, false)
					if result.Error != nil || result.RowsAffected != 1 {
						return nil, errors.New("线路已进入清理阶段")
					}
					if id == r.EntryInstallID {
						r.EntryRemoved = false
					} else {
						r.PeerRemoved = false
					}
				}
				return sendBoundCommand(c, id, hash, action, p)
			}
			err = syncForward(ctx, r, t, send)
		}
	}
	obs := forwardObservation{at: time.Now()}
	if err != nil {
		obs.message = err.Error()
	} else {
		obs.link = wgHash(forwardedLink(t, r))
	}
	forwardHealth.Store(r.ID, obs)
}

// Each route has at most one command chain in flight. A slow peer cannot stall renewals on unrelated entries.
func RunPortForwards(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var busy sync.Map
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		var rows []database.PortForward
		if database.DB.Find(&rows).Error == nil {
			for _, r := range rows {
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
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type ForwardView struct {
	database.PortForward
	Status   string `json:"status"`
	WGPort   int    `json:"wg_port,omitempty"`
	WGTarget string `json:"wg_target,omitempty"`
}

func ForwardList() ([]ForwardView, error) {
	var rows []database.PortForward
	if err := database.DB.Order("entry_uuid,entry_port").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]ForwardView, 0, len(rows))
	for _, r := range rows {
		v := ForwardView{PortForward: r, Status: "等待 Agent 确认"}
		if r.Slot != nil {
			_, b := forwardPayloads(r, forwardTarget{})
			v.WGPort = b.ListenPort
			v.WGTarget = strings.TrimSuffix(b.LocalAddress, "/32")
		}
		if value, ok := forwardHealth.Load(r.ID); ok {
			obs := value.(forwardObservation)
			if obs.message != "" {
				v.Status = obs.message
			} else if time.Since(obs.at) < 45*time.Second {
				v.Status = "TCP 可达"
			}
		}
		if r.Removing {
			v.Status = "等待 Agent 清理"
		}
		out = append(out, v)
	}
	return out, nil
}

type forwardSubEntry struct {
	entry, peer database.NodePool
	link        string
}

func forwardSubscriptions(vis SubscriptionVisibilityConfig) []forwardSubEntry {
	db := database.DB
	if db == nil || !db.Migrator().HasTable(&database.PortForward{}) {
		return nil
	}
	var rows []database.PortForward
	if db.Where("removing = ?", false).Order("id").Find(&rows).Error != nil {
		return nil
	}
	var out []forwardSubEntry
	for _, r := range rows {
		v, ok := forwardHealth.Load(r.ID)
		if !ok {
			continue
		}
		obs := v.(forwardObservation)
		if obs.link == "" || time.Since(obs.at) > 45*time.Second || !vis.ShouldIncludeNodeInClashSub(r.EntryUUID) || !vis.ShouldIncludeNodeInClashSub(r.PeerUUID) {
			continue
		}
		t, err := forwardNodes(db, r)
		if err != nil || !forwardAgentReady(r.EntryInstallID, r.EntryIdentity) || (r.Mode == "wireguard" && !forwardAgentReady(r.PeerInstallID, r.PeerIdentity)) {
			continue
		}
		link := forwardedLink(t, r)
		if wgHash(link) == obs.link {
			out = append(out, forwardSubEntry{t.entry, t.peer, link})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].entry.SortIndex < out[j].entry.SortIndex })
	return out
}
