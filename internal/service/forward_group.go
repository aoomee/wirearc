package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"wirearc/internal/database"
	"wirearc/internal/ddns"
	"wirearc/internal/logger"
)

var (
	domainAssignmentMu   sync.Mutex
	pendingTunnelHosts   = make(map[string]bool)
	forwardGroupOps      sync.Map // group ID -> channel closed when the current DNS operation finishes
	forwardGroupCursorMu sync.Mutex
	forwardGroupCursors  = map[string]int{}
	ddnsProviderFactory  = ddns.NewProvider
)

type ForwardGroupRequest struct {
	ID                string `json:"id,omitempty"`
	Name              string `json:"name"`
	PeerUUID          string `json:"peer_uuid"`
	Protocol          string `json:"protocol"`
	EntryPort         int    `json:"entry_port"`
	Strategy          string `json:"strategy"`
	Switchback        *bool  `json:"switchback,omitempty"`
	QuotaRelayPercent int    `json:"quota_relay_percent,omitempty"`
	CooldownSec       int    `json:"cooldown_sec,omitempty"`
	DDNSEnabled       bool   `json:"ddns_enabled"`
	DDNSProviderID    string `json:"ddns_provider_id,omitempty"`
	DDNSProvider      string `json:"ddns_provider,omitempty"`
	DDNSDomain        string `json:"ddns_domain,omitempty"`
	DDNSTTL           int    `json:"ddns_ttl,omitempty"`
	DDNSKeyID         string `json:"ddns_key_id,omitempty"`
	DDNSKeySecret     string `json:"ddns_key_secret,omitempty"`
}

// ForwardGroupView is the safe API DTO for a ForwardGroup. Secrets are never exposed.
type ForwardGroupView struct {
	database.ForwardGroup
	CanvasVersion        string        `json:"canvas_version"`
	PeerName             string        `json:"peer_name"`
	DDNSProviderName     string        `json:"ddns_provider_name,omitempty"`
	DDNSKeyIDHint        string        `json:"ddns_key_id_hint,omitempty"`
	DDNSSecretConfigured bool          `json:"ddns_secret_configured"`
	DDNSUsesGlobalCF     bool          `json:"ddns_uses_global_cf"`
	HealthyCount         int           `json:"healthy_count"`
	TotalCount           int           `json:"total_count"`
	Members              []ForwardView `json:"members"`
}

func maskCredentialHint(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 6 {
		return "***"
	}
	return s[:3] + "***" + s[len(s)-3:]
}

func validateForwardGroupReq(tx *gorm.DB, req *ForwardGroupRequest) error {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len([]rune(req.Name)) > 64 {
		return errors.New("中转组名称需为 1-64 个字符")
	}
	if req.EntryPort < 1 || req.EntryPort > 65535 {
		return errors.New("统一对外监听端口必须在 1-65535 之间")
	}
	strategy, ok := NormalizeForwardStrategy(req.Strategy)
	if !ok {
		return errors.New("不支持的调度策略")
	}
	req.Strategy = strategy
	if req.QuotaRelayPercent <= 0 || req.QuotaRelayPercent > 100 {
		req.QuotaRelayPercent = 80
	}
	if req.CooldownSec < 10 {
		req.CooldownSec = 120
	}
	if req.CooldownSec > 86400 {
		req.CooldownSec = 86400
	}
	if req.DDNSTTL < 60 {
		req.DDNSTTL = 60
	}
	if req.DDNSTTL > 86400 {
		req.DDNSTTL = 86400
	}

	var peer database.NodePool
	if err := tx.First(&peer, "uuid = ?", strings.TrimSpace(req.PeerUUID)).Error; err != nil {
		return errors.New("所选落地节点不存在")
	}
	if peer.RoutingType != 2 || peer.IsBlocked {
		return errors.New("请选择未屏蔽的落地节点")
	}
	if _, _, err := forwardingLink(peer, strings.TrimSpace(req.Protocol)); err != nil {
		return err
	}

	req.DDNSDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.DDNSDomain), "."))
	if len(req.DDNSDomain) > 253 {
		return errors.New("DDNS 入口域名不能超过 253 字节")
	}
	req.DDNSProviderID = strings.TrimSpace(req.DDNSProviderID)
	req.DDNSProvider = strings.ToLower(strings.TrimSpace(req.DDNSProvider))
	if req.DDNSProviderID != "" {
		var dp database.DNSProvider
		if err := tx.First(&dp, "id = ?", req.DDNSProviderID).Error; err != nil {
			return errors.New("所选 DNS 提供商不存在")
		}
		req.DDNSProvider = dp.Provider
	} else if req.DDNSProvider == "" {
		req.DDNSProvider = ddns.ProviderCloudflare
	}
	if req.DDNSEnabled {
		if req.DDNSDomain == "" || !strings.Contains(req.DDNSDomain, ".") || strings.ContainsAny(req.DDNSDomain, " /\\:@") {
			return errors.New("开启 DDNS 时请填写有效的入口域名（如 relay.example.com）")
		}
		switch req.DDNSProvider {
		case ddns.ProviderCloudflare, ddns.ProviderAliDNS, ddns.ProviderDNSPod, ddns.ProviderHuaweiCloud:
		default:
			return errors.New("不支持的 DDNS 服务商")
		}
		if pendingTunnelHosts[req.DDNSDomain] {
			return errors.New("入口域名正在分配给 Tunnel")
		}
		if err := checkForwardDomainConflict(tx, req.DDNSDomain, strings.TrimSpace(req.ID)); err != nil {
			return err
		}
	}
	return nil
}

func extractDomainHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			raw = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

// ReservePanelHost shares the same namespace with DDNS and node tunnel hosts.
// The panel URL and its own Cloudflare hostname may intentionally coincide.
func ReservePanelHost(raw string) (func(), error) {
	domainAssignmentMu.Lock()
	defer domainAssignmentMu.Unlock()
	return reserveHosts(map[string]bool{extractDomainHost(raw): true}, "")
}

// ReserveTunnelDomain checks every protocol hostname before creating a tunnel.
// The reservation spans the external call and the local update without holding
// a transaction or a global mutex during network I/O.
func ReserveTunnelDomain(domain, nodeUUID string) (func(), error) {
	domainAssignmentMu.Lock()
	defer domainAssignmentMu.Unlock()
	hosts := nodeTunnelHosts(domain)
	return reserveHosts(hosts, nodeUUID)
}

func nodeTunnelHosts(domain string) map[string]bool {
	node := database.NodePool{TunnelEnabled: true, TunnelDomain: extractDomainHost(domain)}
	hosts := map[string]bool{node.TunnelDomain: true}
	for _, proto := range database.SupportedProtocols {
		if host := resolveNodeAccelerateHost(node, proto, ""); host != "" {
			hosts[host] = true
		}
	}
	return hosts
}

// Caller holds domainAssignmentMu until the reservation is published.
func reserveHosts(hosts map[string]bool, nodeUUID string) (func(), error) {
	if hosts[""] {
		return nil, errors.New("Tunnel 域名不能为空")
	}
	if nodeUUID != "" {
		var cfgs []database.SysConfig
		if err := database.DB.Where("key IN ?", []string{"cf_tunnel_subdomain", "panel_url"}).Find(&cfgs).Error; err != nil {
			return nil, err
		}
		for _, cfg := range cfgs {
			if hosts[extractDomainHost(cfg.Value)] {
				return nil, errors.New("Tunnel 域名与面板域名冲突")
			}
		}
	}
	var nodes []database.NodePool
	if err := database.DB.Select("tunnel_domain").Where("uuid <> ? AND tunnel_domain <> ?", nodeUUID, "").Find(&nodes).Error; err != nil {
		return nil, err
	}
	for _, n := range nodes {
		for h := range nodeTunnelHosts(n.TunnelDomain) {
			if hosts[h] {
				return nil, errors.New("Tunnel 域名已被其他节点占用")
			}
		}
	}
	for host := range hosts {
		if pendingTunnelHosts[host] {
			return nil, errors.New("Tunnel 域名正在更新，请稍后重试")
		}
	}
	var groups []database.ForwardGroup
	if err := database.DB.Select("ddns_domain").Where("ddns_enabled = ?", true).Find(&groups).Error; err != nil {
		return nil, fmt.Errorf("检查调度组域名失败: %w", err)
	}
	for _, g := range groups {
		if hosts[extractDomainHost(g.DDNSDomain)] {
			return nil, errors.New("Tunnel 域名与调度组入口域名冲突")
		}
	}
	for host := range hosts {
		pendingTunnelHosts[host] = true
	}
	return func() {
		domainAssignmentMu.Lock()
		defer domainAssignmentMu.Unlock()
		for host := range hosts {
			delete(pendingTunnelHosts, host)
		}
	}, nil
}

// checkForwardDomainConflict prevents a ForwardGroup DDNS entry domain from
// colliding with panel/tunnel domains, node tunnel domains, or another group's
// entry domain so automatic IP switching can never overwrite unrelated DNS.
func checkForwardDomainConflict(tx *gorm.DB, domain, excludeGroupID string) error {
	if domain == "" {
		return nil
	}
	// 1. Protect panel & CF tunnel domains.
	var cfgs []database.SysConfig
	if tx.Migrator().HasTable(&database.SysConfig{}) {
		if err := tx.Where("key IN ?", []string{"panel_url", "cf_tunnel_subdomain"}).Find(&cfgs).Error; err != nil {
			return err
		}
		for _, c := range cfgs {
			if host := extractDomainHost(c.Value); host != "" && host == domain {
				return errors.New("入口域名不能与面板或 Tunnel 域名冲突")
			}
		}
	}
	// 2. Protect managed node tunnel domains.
	var nodes []database.NodePool
	if err := tx.Select("name", "tunnel_domain").Where("tunnel_domain <> ?", "").Find(&nodes).Error; err != nil {
		return err
	}
	for _, node := range nodes {
		node.TunnelDomain = extractDomainHost(node.TunnelDomain)
		if node.TunnelDomain == domain {
			return fmt.Errorf("入口域名与节点「%s」域名冲突", node.Name)
		}
		// Reserve protocol hostnames even while the tunnel is disabled.
		node.TunnelEnabled = true
		for _, proto := range database.SupportedProtocols {
			if resolveNodeAccelerateHost(node, proto, "") == domain {
				return fmt.Errorf("入口域名与节点「%s」Tunnel 协议域名冲突", node.Name)
			}
		}
	}
	// 3. Protect other ForwardGroup entry domains.
	q := tx.Model(&database.ForwardGroup{}).Where("ddns_enabled = ? AND LOWER(ddns_domain) = ?", true, domain)
	if excludeGroupID != "" {
		q = q.Where("id <> ?", excludeGroupID)
	}
	var other database.ForwardGroup
	if err := q.First(&other).Error; err == nil {
		return fmt.Errorf("入口域名已被调度组「%s」占用", other.Name)
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return nil
}

func CreateForwardGroup(req ForwardGroupRequest) (database.ForwardGroup, error) {
	req.PeerUUID = strings.TrimSpace(req.PeerUUID)
	unlock := WGAcquireNodeLocks(req.PeerUUID)
	defer unlock()
	domainAssignmentMu.Lock()
	defer domainAssignmentMu.Unlock()
	req.ID = "" // A new group cannot exclude an existing domain owner.
	var created database.ForwardGroup
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		return insertForwardGroup(tx, req, "", "", &created)
	})
	return created, err
}

func insertForwardGroup(tx *gorm.DB, req ForwardGroupRequest, canvasID, canvasName string, created *database.ForwardGroup) error {
	if err := validateForwardGroupReq(tx, &req); err != nil {
		return err
	}
	switchback := true
	if req.Switchback != nil {
		switchback = *req.Switchback
	}
	g := database.ForwardGroup{
		CanvasID:          canvasID,
		CanvasName:        canvasName,
		ID:                strings.ReplaceAll(uuid.New().String(), "-", ""),
		Name:              req.Name,
		PeerUUID:          strings.TrimSpace(req.PeerUUID),
		Protocol:          strings.TrimSpace(req.Protocol),
		EntryPort:         req.EntryPort,
		Strategy:          req.Strategy,
		Switchback:        switchback,
		QuotaRelayPercent: req.QuotaRelayPercent,
		CooldownSec:       req.CooldownSec,
		DDNSEnabled:       req.DDNSEnabled,
		DDNSProviderID:    req.DDNSProviderID,
		DDNSProvider:      req.DDNSProvider,
		DDNSDomain:        req.DDNSDomain,
		DDNSTTL:           req.DDNSTTL,
		DDNSKeyID:         strings.TrimSpace(req.DDNSKeyID),
		DDNSKeySecret:     strings.TrimSpace(req.DDNSKeySecret),
	}
	if g.DDNSProviderID != "" {
		g.DDNSKeyID, g.DDNSKeySecret = "", ""
	}
	if err := requireSingleWrite(sensitiveDB(tx).Create(&g)); err != nil {
		return err
	}
	// GORM omits zero-value booleans on fields tagged `default:true` during INSERT;
	// explicitly persist false inside the same transaction when requested.
	if !switchback {
		if err := requireSingleWrite(tx.Model(&database.ForwardGroup{}).Where("id = ?", g.ID).Update("switchback", false)); err != nil {
			return err
		}
		g.Switchback = false
	}
	*created = g
	return nil
}

// Adding a member, editing the shared destination and deleting a group must
// observe the same parent row until commit. SQLite serializes writers itself.
func lockForwardGroupRow(tx *gorm.DB, id string, group *database.ForwardGroup) error {
	return tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(group, "id = ?", id).Error
}

func UpdateForwardGroup(req ForwardGroupRequest) (database.ForwardGroup, error) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		return database.ForwardGroup{}, errors.New("缺少中转组 ID")
	}
	req.PeerUUID = strings.TrimSpace(req.PeerUUID)
	unlock := WGAcquireNodeLocks(req.PeerUUID)
	defer unlock()
	domainAssignmentMu.Lock()
	defer domainAssignmentMu.Unlock()
	var updated database.ForwardGroup
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var cur database.ForwardGroup
		if err := lockForwardGroupRow(tx, id, &cur); err != nil {
			return errors.New("中转调度组不存在")
		}
		// Keep immutable landing/port while active members exist; otherwise allow editing.
		var activeMembers int64
		if err := tx.Model(&database.PortForward{}).Where("group_id = ? AND removing = ?", id, false).Count(&activeMembers).Error; err != nil {
			return err
		}
		if activeMembers > 0 {
			req.PeerUUID = cur.PeerUUID
			req.Protocol = cur.Protocol
			req.EntryPort = cur.EntryPort
		} else {
			if strings.TrimSpace(req.PeerUUID) == "" {
				req.PeerUUID = cur.PeerUUID
			}
			if strings.TrimSpace(req.Protocol) == "" {
				req.Protocol = cur.Protocol
			}
			if req.EntryPort == 0 {
				req.EntryPort = cur.EntryPort
			}
		}
		if err := validateForwardGroupReq(tx, &req); err != nil {
			return err
		}
		// The group row is locked. A new publisher must re-read it before
		// contacting DNS, and an existing one must finish before we release the name.
		if cur.DDNSEnabled && (!req.DDNSEnabled || cur.DDNSDomain != req.DDNSDomain) {
			if _, busy := forwardGroupOps.Load(id); busy {
				return errors.New("调度组正在同步，请稍后再更换域名")
			}
		}
		cur.Name = req.Name
		cur.PeerUUID = strings.TrimSpace(req.PeerUUID)
		cur.Protocol = strings.TrimSpace(req.Protocol)
		cur.EntryPort = req.EntryPort
		cur.Strategy = req.Strategy
		if req.Switchback != nil {
			cur.Switchback = *req.Switchback
		}
		cur.QuotaRelayPercent = req.QuotaRelayPercent
		cur.CooldownSec = req.CooldownSec
		providerChanged := cur.DDNSProvider != req.DDNSProvider || cur.DDNSProviderID != req.DDNSProviderID
		ddnsConfigChanged := cur.DDNSEnabled != req.DDNSEnabled ||
			providerChanged ||
			cur.DDNSDomain != req.DDNSDomain ||
			cur.DDNSTTL != req.DDNSTTL ||
			strings.TrimSpace(req.DDNSKeyID) != "" ||
			strings.TrimSpace(req.DDNSKeySecret) != ""
		cur.DDNSEnabled = req.DDNSEnabled
		cur.DDNSProviderID = req.DDNSProviderID
		cur.DDNSProvider = req.DDNSProvider
		cur.DDNSDomain = req.DDNSDomain
		cur.DDNSTTL = req.DDNSTTL
		if cur.DDNSProviderID != "" {
			// When bound to a global DNSProvider, clear stale inline credentials.
			cur.DDNSKeyID = ""
			cur.DDNSKeySecret = ""
		} else if providerChanged {
			cur.DDNSKeyID = strings.TrimSpace(req.DDNSKeyID)
			cur.DDNSKeySecret = strings.TrimSpace(req.DDNSKeySecret)
		} else {
			if strings.TrimSpace(req.DDNSKeyID) != "" {
				cur.DDNSKeyID = strings.TrimSpace(req.DDNSKeyID)
			}
			if strings.TrimSpace(req.DDNSKeySecret) != "" {
				cur.DDNSKeySecret = strings.TrimSpace(req.DDNSKeySecret)
			}
		}
		if !cur.DDNSEnabled || ddnsConfigChanged {
			cur.DDNSSyncedSpec = ""
		}
		cur.LastDDNSError = ""
		if err := requireSingleWrite(sensitiveDB(tx).Select("*").Updates(&cur)); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	return updated, err
}

func deleteForwardGroupTx(tx *gorm.DB, cur database.ForwardGroup, memberIDs *[]string) error {
	id := cur.ID
	if _, busy := forwardGroupOps.Load(id); busy {
		return errors.New("调度组正在同步，请稍后再删除")
	}
	// Mark all member routes for agent cleanup and detach from group so no listeners orphan.
	if err := tx.Model(&database.PortForward{}).Where("group_id = ?", id).Pluck("id", memberIDs).Error; err != nil {
		return err
	}
	result := tx.Model(&database.PortForward{}).Where("group_id = ?", id).Updates(map[string]interface{}{
		"removing": true,
		"group_id": "",
	})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != int64(len(*memberIDs)) {
		return errors.New("调度组成员未全部移除，已取消删除")
	}
	return requireSingleWrite(tx.Delete(&cur))
}

func DeleteForwardGroup(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("缺少中转组 ID")
	}
	var memberIDs []string
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var cur database.ForwardGroup
		if err := lockForwardGroupRow(tx, id, &cur); err != nil {
			return errors.New("中转调度组不存在")
		}
		return deleteForwardGroupTx(tx, cur, &memberIDs)
	})
	if err != nil {
		return err
	}
	// A rolled-back deletion must preserve the routes' last confirmations.
	for _, memberID := range memberIDs {
		forwardHealth.Delete(memberID)
	}
	forwardGroupCursorMu.Lock()
	delete(forwardGroupCursors, id)
	forwardGroupCursorMu.Unlock()
	select {
	case forwardWakeCh <- struct{}{}:
	default:
	}
	return nil
}

func resolveGroupDDNSCreds(g database.ForwardGroup) (ddns.Credentials, bool) {
	return resolveGroupDDNSCredsWithDB(database.DB, g)
}

func resolveGroupDDNSCredsWithDB(db *gorm.DB, g database.ForwardGroup) (ddns.Credentials, bool) {
	if db == nil {
		db = database.DB
	}
	provider := strings.ToLower(strings.TrimSpace(g.DDNSProvider))
	keyID := strings.TrimSpace(g.DDNSKeyID)
	keySecret := strings.TrimSpace(g.DDNSKeySecret)
	if pid := strings.TrimSpace(g.DDNSProviderID); pid != "" {
		// A failed pool lookup must never substitute an unrelated inline or global account.
		var dp database.DNSProvider
		if db == nil || db.First(&dp, "id = ?", pid).Error != nil || strings.TrimSpace(dp.Provider) == "" {
			return ddns.Credentials{}, false
		}
		provider = strings.ToLower(strings.TrimSpace(dp.Provider))
		keyID = strings.TrimSpace(dp.KeyID)
		keySecret = strings.TrimSpace(dp.KeySecret)
	}
	if provider == "" {
		provider = ddns.ProviderCloudflare
	}
	usedGlobalCF := false
	if provider == ddns.ProviderCloudflare && keySecret == "" {
		if db != nil && db.Migrator().HasTable(&database.SysConfig{}) {
			var cfg database.SysConfig
			if err := db.Where("key = ?", "cf_api_key").First(&cfg).Error; err == nil {
				if globalToken := strings.TrimSpace(cfg.Value); globalToken != "" {
					keySecret = globalToken
					usedGlobalCF = true
				}
			}
		}
	}
	return ddns.Credentials{
		Provider:  provider,
		KeyID:     keyID,
		KeySecret: keySecret,
	}, usedGlobalCF
}

func forwardGroupDDNSSpecWithCreds(g database.ForwardGroup, creds ddns.Credentials, ip string) string {
	if !g.DDNSEnabled {
		return ""
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(g.DDNSDomain), "."))
	ip = strings.TrimSpace(ip)
	if domain == "" || ip == "" || (g.DDNSProviderID != "" && creds.Provider == "") {
		return ""
	}
	credDigest := wgHash(fmt.Sprintf("%s|%s|%s",
		strings.ToLower(strings.TrimSpace(creds.Provider)),
		strings.TrimSpace(creds.KeyID),
		strings.TrimSpace(creds.KeySecret),
	))
	if len(credDigest) > 16 {
		credDigest = credDigest[:16]
	}
	return fmt.Sprintf("%s|%s|%s|%d|%s|%s",
		strings.TrimSpace(g.DDNSProviderID),
		strings.ToLower(strings.TrimSpace(creds.Provider)),
		domain,
		g.DDNSTTL,
		ip,
		credDigest,
	)
}

func forwardGroupDDNSSpec(g database.ForwardGroup, ip string) string {
	return forwardGroupDDNSSpecWithDB(database.DB, g, ip)
}

func forwardGroupDDNSSpecWithDB(db *gorm.DB, g database.ForwardGroup, ip string) string {
	creds, _ := resolveGroupDDNSCredsWithDB(db, g)
	return forwardGroupDDNSSpecWithCreds(g, creds, ip)
}

func applyGroupDDNS(ctx context.Context, g database.ForwardGroup, ip string) error {
	creds, _ := resolveGroupDDNSCreds(g)
	return applyGroupDDNSWithCreds(ctx, g, creds, ip)
}

func applyGroupDDNSWithCreds(ctx context.Context, g database.ForwardGroup, creds ddns.Credentials, ip string) error {
	if !g.DDNSEnabled || strings.TrimSpace(g.DDNSDomain) == "" {
		return nil
	}
	if g.DDNSProviderID != "" && creds.Provider == "" {
		return errors.New("无法读取调度组绑定的 DNS 提供商")
	}
	prov, err := ddnsProviderFactory(creds)
	if err != nil {
		return err
	}
	return prov.UpsertRecord(ctx, ddns.RecordConfig{
		Domain:  g.DDNSDomain,
		TTL:     g.DDNSTTL,
		Proxied: false,
	}, ip)
}

func verifiedForwardTarget(db *gorm.DB, g database.ForwardGroup, r database.PortForward) (forwardTarget, error) {
	if !r.Enabled || r.Removing || r.GroupID != g.ID || r.EntryPort != g.EntryPort || r.PeerUUID != g.PeerUUID || r.Protocol != g.Protocol {
		return forwardTarget{}, errors.New("前置已停用或与调度组配置不一致")
	}
	target, err := forwardNodes(db, r)
	if err != nil {
		return target, err
	}
	v, ok := forwardHealth.Load(r.ID)
	if !ok {
		return target, errors.New("目标前置尚未通过探活确认")
	}
	obs := v.(forwardObservation)
	if !obs.matchesTarget(r, target) || !obs.fresh(time.Now()) {
		return target, errors.New("前置探活已失效，请等待重新确认")
	}
	return target, nil
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

// publishForwardSelection runs under lockForwardGroup. A failed or uncertain
// DNS write must not advance the selected route, cooldown or rotation cursor.
// The provider call runs outside both transactions so other routes can renew.
func publishForwardSelection(ctx context.Context, g database.ForwardGroup, r database.PortForward, ip string, creds ddns.Credentials, writeDNS bool, updates map[string]any) error {
	spec := forwardGroupDDNSSpecWithCreds(g, creds, ip)
	if g.DDNSEnabled && spec == "" {
		return errors.New("调度组 DDNS 配置不完整")
	}
	db := database.DB.WithContext(ctx)
	// Session readiness reads the global pool and must run outside the
	// transaction (production SQLite has one connection).
	save := func(values map[string]any, pending bool) error {
		if !forwardRouteAgentsReady(r) {
			return errors.New("线路 Agent 已离线，未确认切换")
		}
		return db.Transaction(func(tx *gorm.DB) error {
			var latest database.ForwardGroup
			locked := clause.Locking{Strength: "UPDATE"}
			if err := tx.Clauses(locked).First(&latest, "id = ?", g.ID).Error; err != nil {
				return err
			}
			if !latest.UpdatedAt.Equal(g.UpdatedAt) || latest.DDNSEnabled != g.DDNSEnabled ||
				(g.DDNSEnabled && forwardGroupDDNSSpecWithDB(tx, latest, ip) != spec) {
				return errors.New("调度组或 DNS 配置已变更，请重试")
			}
			var member database.PortForward
			if err := tx.Clauses(locked).First(&member, "id = ? AND revision = ?", r.ID, r.Revision).Error; err != nil {
				return err
			}
			target, err := verifiedForwardTarget(tx, latest, member)
			if err != nil {
				return err
			}
			if target.entry.IPV4 != ip || member.EntryUUID != r.EntryUUID {
				return errors.New("前置地址已变化，请重新确认")
			}
			if pending {
				if err := checkForwardDomainConflict(tx, latest.DDNSDomain, latest.ID); err != nil {
					return err
				}
				// A timeout may occur after the provider has already changed DNS.
				// Withdraw the old confirmation before starting this request.
				return requireSingleWrite(tx.Model(&latest).UpdateColumn("ddns_synced_spec", ""))
			}
			return requireSingleWrite(tx.Model(&latest).Updates(values))
		})
	}
	if writeDNS {
		if err := save(nil, true); err != nil {
			return err
		}
		if err := applyGroupDDNSWithCreds(ctx, g, creds, ip); err != nil {
			// Only attach errors to the version that initiated the request.
			// Compare timestamps in Go to avoid SQLite TEXT formatting mismatches.
			saveErr := db.Transaction(func(tx *gorm.DB) error {
				var latest database.ForwardGroup
				if txErr := lockForwardGroupRow(tx, g.ID, &latest); txErr != nil {
					if errors.Is(txErr, gorm.ErrRecordNotFound) {
						return nil
					}
					return txErr
				}
				if !latest.UpdatedAt.Equal(g.UpdatedAt) {
					return nil
				}
				return requireSingleWrite(tx.Model(&latest).Update("last_ddns_error", truncateRunes(err.Error(), 255)))
			})
			return errors.Join(err, saveErr)
		}
		updates["ddns_synced_spec"] = spec
		updates["last_ddns_error"] = ""
	}
	return save(updates, false)
}

// Serialize provider writes and their database acknowledgements for a single group.
func lockForwardGroup(ctx context.Context, id string) (func(), error) {
	done := make(chan struct{})
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		active, busy := forwardGroupOps.LoadOrStore(id, done)
		if !busy {
			return func() { forwardGroupOps.Delete(id); close(done) }, nil
		}
		select {
		case <-active.(chan struct{}):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func ForceSwitchForwardGroup(ctx context.Context, groupID, routeID string) error {
	groupID = strings.TrimSpace(groupID)
	routeID = strings.TrimSpace(routeID)
	unlock, err := lockForwardGroup(ctx, groupID)
	if err != nil {
		return err
	}
	defer unlock()
	var g database.ForwardGroup
	if err := database.DB.First(&g, "id = ?", groupID).Error; err != nil {
		return errors.New("中转调度组不存在")
	}
	var r database.PortForward
	if err := database.DB.First(&r, "id = ? AND group_id = ? AND removing = ?", routeID, groupID, false).Error; err != nil {
		return errors.New("目标前置线路不属于该调度组")
	}
	if !r.Enabled {
		return errors.New("该前置线路已停用，无法切换为主用")
	}
	target, err := verifiedForwardTarget(database.DB, g, r)
	if err != nil {
		return err
	}
	entry := target.entry
	creds, _ := resolveGroupDDNSCreds(g)
	return publishForwardSelection(ctx, g, r, entry.IPV4, creds, g.DDNSEnabled, map[string]any{
		"active_route_id": r.ID, "active_ip": entry.IPV4, "active_entry_name": truncateRunes(entry.Name, 128),
		"last_switch_at": time.Now(), "last_switch_reason": truncateRunes(fmt.Sprintf("管理员手动切换至 %s (%s)", entry.Name, entry.IPV4), 255),
		"all_down": false,
	})
}

func TestForwardGroupDDNS(ctx context.Context, groupID string) (string, error) {
	groupID = strings.TrimSpace(groupID)
	unlock, err := lockForwardGroup(ctx, groupID)
	if err != nil {
		return "", err
	}
	defer unlock()
	var g database.ForwardGroup
	db := database.DB.WithContext(ctx)
	if err := db.First(&g, "id = ?", groupID).Error; err != nil {
		return "", errors.New("中转调度组不存在")
	}
	if !g.DDNSEnabled || strings.TrimSpace(g.DDNSDomain) == "" {
		return "", errors.New("该中转组未启用 DDNS 或未填写域名")
	}
	// Keep the current route when verified, then try enabled entries by priority.
	var members []database.PortForward
	if err := db.Where("group_id = ? AND enabled = ? AND removing = ?", g.ID, true, false).
		Clauses(clause.OrderBy{Expression: clause.Expr{SQL: "CASE WHEN id = ? THEN 0 ELSE 1 END, priority, id", Vars: []any{g.ActiveRouteID}}}).
		Find(&members).Error; err != nil {
		return "", err
	}
	for _, r := range members {
		target, err := verifiedForwardTarget(db, g, r)
		if err != nil || !forwardRouteAgentsReady(r) {
			continue
		}
		entry := target.entry
		updates := map[string]any{"active_route_id": r.ID, "active_ip": entry.IPV4, "active_entry_name": truncateRunes(entry.Name, 128), "all_down": false}
		if r.ID != g.ActiveRouteID || entry.IPV4 != g.ActiveIP || g.AllDown {
			updates["last_switch_at"] = time.Now()
			updates["last_switch_reason"] = truncateRunes("手动同步 DDNS 至 "+entry.Name, 255)
		}
		creds, _ := resolveGroupDDNSCreds(g)
		if err := publishForwardSelection(ctx, g, r, entry.IPV4, creds, true, updates); err != nil {
			return "", err
		}
		return fmt.Sprintf("已将 %s 解析同步至 %s", g.DDNSDomain, entry.IPV4), nil
	}
	return "", errors.New("暂无通过探活的在线前置，未修改 DNS")
}

func dispatchForwardGroupReconciles(ctx context.Context, groupBusy *sync.Map, workers *sync.WaitGroup) {
	if database.DB == nil || !database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		return
	}
	var groups []database.ForwardGroup
	if err := database.DB.Order("created_at ASC").Find(&groups).Error; err != nil || len(groups) == 0 {
		return
	}
	for _, grp := range groups {
		g := grp
		if _, loaded := groupBusy.LoadOrStore(g.ID, true); loaded {
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer groupBusy.Delete(g.ID)
			c, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			reconcileOneForwardGroup(c, g, time.Now())
		}()
	}
}

func reconcileForwardGroups(ctx context.Context) {
	if database.DB == nil || !database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		return
	}
	var groups []database.ForwardGroup
	if err := database.DB.Order("created_at ASC").Find(&groups).Error; err != nil || len(groups) == 0 {
		return
	}
	now := time.Now()
	for _, g := range groups {
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		reconcileOneForwardGroup(c, g, now)
		cancel()
	}
}

func reconcileOneForwardGroup(ctx context.Context, snapshot database.ForwardGroup, now time.Time) {
	unlock, err := lockForwardGroup(ctx, snapshot.ID)
	if err != nil {
		return
	}
	defer unlock()
	var g database.ForwardGroup
	if database.DB.WithContext(ctx).First(&g, "id = ?", snapshot.ID).Error != nil {
		return
	}
	var members []database.PortForward
	if err := database.DB.Where("group_id = ? AND removing = ? AND enabled = ?", g.ID, false, true).Order("priority ASC, id ASC").Find(&members).Error; err != nil {
		return
	}
	if len(members) == 0 {
		if g.ActiveRouteID != "" || g.ActiveIP != "" || g.ActiveEntryName != "" || g.DDNSSyncedSpec != "" || g.LastDDNSError != "" || g.AllDown {
			enabled := database.DB.Model(&database.PortForward{}).Select("1").Where("group_id = ? AND enabled = ? AND removing = ?", g.ID, true, false)
			result := database.DB.WithContext(ctx).Model(&database.ForwardGroup{}).Where("id = ? AND NOT EXISTS (?)", g.ID, enabled).Updates(map[string]interface{}{
				"active_route_id":    "",
				"active_ip":          "",
				"active_entry_name":  "",
				"ddns_synced_spec":   "",
				"last_ddns_error":    "",
				"all_down":           false,
				"last_switch_reason": "暂无已启用的前置线路",
			})
			if result.Error != nil && logger.Log != nil {
				logger.Log.Warn("清理空中转组状态失败", "group", g.ID, "error", result.Error)
			}
		}
		return
	}

	candidates := make([]ForwardCandidate, 0, len(members))
	for _, m := range members {
		target, err := forwardNodes(database.DB, m)
		if err != nil {
			continue
		}
		var obs forwardObservation
		if v, ok := forwardHealth.Load(m.ID); ok {
			obs = v.(forwardObservation)
		}
		if !obs.matchesTarget(m, target) || !forwardRouteAgentsReady(m) {
			obs = forwardObservation{}
		}
		candidates = append(candidates, buildForwardCandidate(m, target.entry, obs, now))
	}

	forwardGroupCursorMu.Lock()
	cursor := forwardGroupCursors[g.ID]
	forwardGroupCursorMu.Unlock()
	decision, nextCursor := ChooseForwardCandidate(g, candidates, now, cursor)

	if decision.Selected == nil {
		// All entries down: keep existing DNS record intact to avoid NXDOMAIN negative caching
		// while entry listeners stay fail-closed and subscriptions withdraw/reject.
		if !g.AllDown {
			updates := map[string]interface{}{
				"all_down":           true,
				"last_switch_reason": truncateRunes(decision.Reason, 255),
			}
			markedAllDown := false
			txErr := database.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
				var latest database.ForwardGroup
				if err := lockForwardGroupRow(tx, g.ID, &latest); err != nil {
					return err
				}
				if !latest.UpdatedAt.Equal(g.UpdatedAt) || latest.AllDown {
					return nil
				}
				if err := requireSingleWrite(tx.Model(&latest).Updates(updates)); err != nil {
					return err
				}
				markedAllDown = true
				return nil
			})
			if txErr != nil || !markedAllDown {
				return
			}
			go sendForwardGroupTelegramAlert(database.DB, fmt.Sprintf("🚨 中转调度组全部不可用\n调度组：%s\n域名：%s\n状态：所有前置中转均不可达，已保持阻断等待恢复", g.Name, fallbackDomainLabel(g)))
		}
		return
	}

	chosen := decision.Selected
	creds, _ := resolveGroupDDNSCreds(g)
	desiredSpec := forwardGroupDDNSSpecWithCreds(g, creds, chosen.EntryIP)
	needDDNSSync := desiredSpec != "" && (g.DDNSSyncedSpec != desiredSpec || decision.Switched || g.ActiveIP != chosen.EntryIP || g.AllDown || g.LastDDNSError != "")

	if !decision.Switched && !decision.SlotAdvanced && !g.AllDown && g.ActiveIP == chosen.EntryIP && g.ActiveEntryName == chosen.EntryName && !needDDNSSync {
		return
	}

	updates := map[string]interface{}{
		"active_route_id":   chosen.RouteID,
		"active_ip":         chosen.EntryIP,
		"active_entry_name": chosen.EntryName,
		"all_down":          false,
	}
	if decision.Switched || decision.SlotAdvanced || g.AllDown {
		ts := now
		updates["last_switch_at"] = &ts
	}
	if decision.Switched || g.AllDown {
		reason := decision.Reason
		if g.AllDown && reason == "" {
			reason = fmt.Sprintf("线路恢复，切换至 %s (%s)", chosen.EntryName, chosen.EntryIP)
		}
		updates["last_switch_reason"] = reason
	}
	var selected database.PortForward
	for _, m := range members {
		if m.ID == chosen.RouteID {
			selected = m
			break
		}
	}
	if err := publishForwardSelection(ctx, g, selected, chosen.EntryIP, creds, needDDNSSync, updates); err != nil {
		if logger.Log != nil {
			logger.Log.Warn("调度组切换未确认", "group", g.Name, "error", err)
		}
		return
	}
	if nextCursor != cursor {
		forwardGroupCursorMu.Lock()
		forwardGroupCursors[g.ID] = nextCursor
		forwardGroupCursorMu.Unlock()
	}
	if (decision.Switched || g.AllDown) && g.ActiveRouteID != "" {
		ddnsNote := ""
		if g.DDNSEnabled {
			ddnsNote = fmt.Sprintf("\nDDNS：%s → %s", g.DDNSDomain, chosen.EntryIP)
		}
		go sendForwardGroupTelegramAlert(database.DB, fmt.Sprintf("🔀 中转调度组自动切换\n调度组：%s\n当前主用：%s (%s)\n原因：%s%s",
			g.Name, chosen.EntryName, chosen.EntryIP, updates["last_switch_reason"], ddnsNote))
	}
}

func fallbackDomainLabel(g database.ForwardGroup) string {
	if g.DDNSEnabled && g.DDNSDomain != "" {
		return fmt.Sprintf("%s:%d", g.DDNSDomain, g.EntryPort)
	}
	return fmt.Sprintf("策略组 (端口 %d)", g.EntryPort)
}

func sendForwardGroupTelegramAlert(db *gorm.DB, text string) {
	if db == nil {
		return
	}
	var cfgList []database.SysConfig
	if err := db.Where("key IN ?", []string{"tg_bot_enabled", "tg_bot_token", "tg_bot_whitelist"}).Find(&cfgList).Error; err != nil {
		return
	}
	cfg := map[string]string{}
	for _, c := range cfgList {
		cfg[c.Key] = strings.TrimSpace(c.Value)
	}
	if cfg["tg_bot_enabled"] != "true" || cfg["tg_bot_token"] == "" {
		return
	}
	targets := parseTGNotifyTargets(cfg["tg_bot_whitelist"])
	if len(targets) == 0 {
		return
	}
	bot, err := newTelegramBotAPI(cfg["tg_bot_token"])
	if err != nil {
		return
	}
	for _, t := range targets {
		msg := tgbotapi.NewMessage(t.UserID, text)
		_, _ = bot.Send(msg)
	}
}

func ListForwardGroups() ([]ForwardGroupView, error) {
	return ForwardGroupsWithRoutes(nil)
}

// ForwardGroupsWithRoutes uses the same route observations for the list and its nested groups.
func ForwardGroupsWithRoutes(allForwards []ForwardView) ([]ForwardGroupView, error) {
	if database.DB == nil || !database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		return []ForwardGroupView{}, nil
	}
	var groups []database.ForwardGroup
	if err := database.DB.Order("created_at ASC").Find(&groups).Error; err != nil {
		return nil, err
	}
	if allForwards == nil {
		var err error
		allForwards, err = ForwardList()
		if err != nil {
			return nil, err
		}
	}

	var nodes []database.NodePool
	_ = database.DB.Find(&nodes).Error
	nodeByUUID := make(map[string]database.NodePool, len(nodes))
	for _, n := range nodes {
		nodeByUUID[n.UUID] = n
	}

	now := time.Now()
	membersByGroup := map[string][]ForwardView{}
	for _, fv := range allForwards {
		if fv.GroupID == "" {
			continue
		}
		if entry, ok := nodeByUUID[fv.EntryUUID]; ok {
			fv.EntryName = entry.Name
			fv.EntryIP = entry.IPV4
			fv.DaysUntilReset = DaysUntilTrafficReset(entry, now)
			if entry.TrafficLimit > 0 {
				used := ComputeTrafficUsedByLimitType(entry.TrafficUp, entry.TrafficDown, entry.TrafficLimitType)
				fv.HasTrafficLimit = true
				fv.UsedPercent = float64(used) / float64(entry.TrafficLimit) * 100.0
			}
		}
		if peer, ok := nodeByUUID[fv.PeerUUID]; ok {
			fv.PeerName = peer.Name
		}
		membersByGroup[fv.GroupID] = append(membersByGroup[fv.GroupID], fv)
	}

	dnsNames := map[string]string{}
	if database.DB.Migrator().HasTable(&database.DNSProvider{}) {
		var dps []database.DNSProvider
		_ = database.DB.Find(&dps).Error
		for _, dp := range dps {
			dnsNames[dp.ID] = dp.Name
		}
	}

	out := make([]ForwardGroupView, 0, len(groups))
	for _, g := range groups {
		creds, usesGlobalCF := resolveGroupDDNSCreds(g)
		members := membersByGroup[g.ID]
		healthy := 0
		for i := range members {
			if members[i].ID == g.ActiveRouteID {
				members[i].IsGroupActive = true
			}
			if members[i].Healthy {
				healthy++
			}
		}
		sort.SliceStable(members, func(i, j int) bool {
			if members[i].IsGroupActive != members[j].IsGroupActive {
				return members[i].IsGroupActive
			}
			if members[i].Priority != members[j].Priority {
				return members[i].Priority < members[j].Priority
			}
			return members[i].EntryName < members[j].EntryName
		})
		out = append(out, ForwardGroupView{
			ForwardGroup:         g,
			CanvasVersion:        canvasVersion(g, members),
			PeerName:             nodeByUUID[g.PeerUUID].Name,
			DDNSProviderName:     dnsNames[g.DDNSProviderID],
			DDNSKeyIDHint:        maskCredentialHint(creds.KeyID),
			DDNSSecretConfigured: creds.KeySecret != "",
			DDNSUsesGlobalCF:     usesGlobalCF,
			HealthyCount:         healthy,
			TotalCount:           len(members),
			Members:              members,
		})
	}
	return out, nil
}

func groupUnifiedDDNSLink(peer database.NodePool, g database.ForwardGroup) (string, error) {
	u, _, err := forwardingLink(peer, g.Protocol)
	if err != nil {
		return "", err
	}
	copyURL := *u
	copyURL.Host = net.JoinHostPort(g.DDNSDomain, strconv.Itoa(g.EntryPort))
	copyURL.Fragment = g.Name
	copyURL.RawFragment = ""
	return copyURL.String(), nil
}
