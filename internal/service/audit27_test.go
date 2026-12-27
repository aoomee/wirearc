package service

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
	"wirearc/internal/logger"
)

func TestAudit27RawNodesYAMLBlocksASCIIUnicodeEscapeInjection(t *testing.T) {
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.WGPair{}, &database.WGPairNode{}, &database.CustomNode{}, &database.AirportNode{}, &database.AirportSub{}); err != nil {
		t.Fatal(err)
	}
	// Inject a custom node whose name contains literal \U0000000A and \U0000003A
	// trying to smuggle an extra YAML key after serialization.
	evilName := `HK\U0000000A  skip-cert-verify\U0000003A true`
	if err := db.Create(&database.CustomNode{
		ID:          "cn-evil",
		Name:        evilName,
		Protocol:    "ss",
		Link:        "ss://YWVzLTEyOC1nY206cGFzcw@198.51.100.10:8388#" + evilName,
		RoutingType: 1,
	}).Error; err != nil {
		t.Fatal(err)
	}

	out, err := GenerateRawNodesYAML(1, false)
	if err != nil {
		t.Fatal(err)
	}
	var parsed ClashProvider
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("YAML broken by injection: %v\n%s", err, out)
	}
	if len(parsed.Proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(parsed.Proxies))
	}
	if parsed.Proxies[0].SkipCertVerify {
		t.Fatalf("YAML injection set skip-cert-verify=true:\n%s", out)
	}
}

func TestAudit27ClientSubscriptionsStripControlChars(t *testing.T) {
	n := &ClashNode{
		Name:     "HK-Node",
		Type:     "vmess",
		Server:   "198.51.100.10",
		Port:     443,
		UUID:     "11111111-1111-1111-1111-111111111111",
		Network:  "ws",
		TLS:      true,
		SNI:      "good.example.com\n[Rule]\nFINAL,DIRECT",
		WSOpts:   map[string]interface{}{"path": "/ws\n[MITM]\nhostname=*", "headers": map[string]string{"Host": "a.com\r\nb"}},
		Password: "pw\n[Script]",
	}
	sanitizeClashNodeForClient(n)
	line, ok := formatSurgeProxyLine("HK-Node", n, false)
	if !ok {
		t.Fatal("expected valid Surge line")
	}
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("Surge proxy line contains injected newline: %q", line)
	}
}

func TestAudit27AirportSSRFBlockedByDefault(t *testing.T) {
	if !airportBlockPrivateIPs {
		t.Fatal("airportBlockPrivateIPs must default to true")
	}
	for _, bad := range []string{
		"http://127.0.0.1:8080/sub",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal",
		"http://100.64.0.1/tailscale",
		"file:///etc/passwd",
	} {
		if err := validateAirportSubURL(bad); err == nil {
			t.Fatalf("expected SSRF URL %q to be rejected", bad)
		}
	}
	if err := validateAirportSubURL("https://sub.example.com/api/v1/client/subscribe?token=abc"); err != nil {
		t.Fatalf("expected valid public URL accepted, got %v", err)
	}
}

func TestAudit27IntervalDaysRuleChangeDoesNotWipeCurrentCycle(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	oldLocal := time.Local
	time.Local = loc
	defer func() { time.Local = oldLocal }()

	now := time.Date(2026, time.June, 15, 14, 30, 0, 0, loc)
	oldAnchor := time.Date(2026, time.January, 1, 0, 0, 0, 0, loc)

	resetAt := ResolveTrafficResetAtOnRuleChange(TrafficResetModeIntervalDays, 0, now)
	if resetAt == nil {
		t.Fatal("expected non-nil TrafficResetAt when switching to interval_days")
	}
	if shouldResetNodeTrafficNow(TrafficResetModeIntervalDays, 0, 30, resetAt, &oldAnchor, oldAnchor, now.Add(time.Minute)) {
		t.Fatal("switching an older node to interval_days must not immediately wipe current-cycle traffic")
	}
	// Next cycle boundary must still trigger normally.
	nextBoundary := now.AddDate(0, 0, 30)
	if !shouldResetNodeTrafficNow(TrafficResetModeIntervalDays, 0, 30, resetAt, &oldAnchor, oldAnchor, nextBoundary) {
		t.Fatal("expected interval_days to reset on the next cycle boundary")
	}
}

func TestAudit27DeleteNodeCleansAgentIdentity(t *testing.T) {
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.NodePool{}, &database.NodeTrafficStat{}, &database.AgentIdentity{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.NodePool{UUID: "u-del", InstallID: "inst-del", Name: "n"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.AgentIdentity{NodeUUID: "u-del", InstallID: "inst-del", Bound: true, SecretHash: strings.Repeat("a", 64)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := DeleteNodeWithTrafficHistory("u-del"); err != nil {
		t.Fatalf("DeleteNodeWithTrafficHistory failed: %v", err)
	}
	var count int64
	db.Model(&database.AgentIdentity{}).Where("node_uuid = ?", "u-del").Count(&count)
	if count != 0 {
		t.Fatalf("expected agent_identities row to be deleted with node, got count=%d", count)
	}
}

func TestAudit27QuotaBlockDuringDirectABumpsRevision(t *testing.T) {
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.NodePool{}, &database.WGPair{}, &database.WGPairNode{}, &database.AgentIdentity{}); err != nil {
		t.Fatal(err)
	}
	pair := database.WGPair{
		ID:              "pair-direct-race",
		TopologyVersion: 2,
		EntryUUID:       "entry-1",
		PeerUUID:        "peer-1",
		Status:          "cleanup_pending",
		Phase:           "direct_a",
		RestoreDirect:   true,
		DesiredRevision: 5,
	}
	if err := db.Create(&pair).Error; err != nil {
		t.Fatal(err)
	}
	coord := &wgPairCoordinator{db: db, confirmed: map[string]uint64{}, inflight: map[string]context.CancelFunc{}}
	if !coord.triggerQuotaBlock("entry-1") {
		t.Fatal("expected triggerQuotaBlock to match pair")
	}
	var got database.WGPair
	if err := db.First(&got, "id = ?", pair.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.RestoreDirect || got.Phase != "block_a" || got.DesiredRevision != 6 {
		t.Fatalf("expected revision bumped to 6 and phase=block_a, got phase=%s restore_direct=%v rev=%d", got.Phase, got.RestoreDirect, got.DesiredRevision)
	}
}

func TestAudit27LinksUpdateValidatesAndRespectsWGProtection(t *testing.T) {
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.NodePool{}, &database.WGPairNode{}, &database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.NodePool{
		UUID:      "node-lu",
		InstallID: "inst-lu",
		Name:      "lu",
		IPV4:      "198.51.100.1",
		Links:     map[string]string{"reality": "vless://orig"},
	}).Error; err != nil {
		t.Fatal(err)
	}

	hub := &TrafficHub{}
	badPayload, _ := json.Marshal(wsLinksUpdatePayload{
		IPv4:  `1.2.3.4" onclick="alert(1)`,
		Links: map[string]string{`"><script>alert(1)</script>`: "evil://x", "hy2": "hysteria2://ok@198.51.100.1:8443", "reality": "vless://bad@198.51.100.1:99999", "ss": "ss://"},
	})
	hub.handleLinksUpdate(wsMessage{InstallID: "inst-lu", Payload: badPayload}, "127.0.0.1")

	var got database.NodePool
	if err := db.First(&got, "uuid = ?", "node-lu").Error; err != nil {
		t.Fatal(err)
	}
	if got.IPV4 != "198.51.100.1" {
		t.Fatalf("invalid IPv4 overwrote DB: %q", got.IPV4)
	}
	if _, bad := got.Links[`"><script>alert(1)</script>`]; bad {
		t.Fatal("unsupported/XSS protocol key was stored in links")
	}
	if got.Links["reality"] != "vless://orig" || len(got.Links) != 2 {
		t.Fatal("malformed reports replaced a working link or created a broken one")
	}
	if got.Links["hy2"] != "hysteria2://ok@198.51.100.1:8443" {
		t.Fatalf("valid hy2 link not stored: %+v", got.Links)
	}

	// Mark node as WG-protected and confirm links_update cannot overwrite IPv4 or links.
	if err := db.Create(&database.WGPairNode{PairID: "p1", NodeUUID: "node-lu"}).Error; err != nil {
		t.Fatal(err)
	}
	nextPayload, _ := json.Marshal(wsLinksUpdatePayload{
		IPv4:  "198.51.100.2",
		Links: map[string]string{"reality": "vless://drifted"},
	})
	hub.handleLinksUpdate(wsMessage{InstallID: "inst-lu", Payload: nextPayload}, "127.0.0.1")
	if err := db.First(&got, "uuid = ?", "node-lu").Error; err != nil {
		t.Fatal(err)
	}
	if got.IPV4 != "198.51.100.1" || got.Links["reality"] != "vless://orig" {
		t.Fatalf("WG-protected node mutated by links_update: ipv4=%q reality=%q", got.IPV4, got.Links["reality"])
	}
}

func TestAudit27RemoveForwardPassesBoundIdentity(t *testing.T) {
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	rec := database.PortForward{
		ID:             "pf-id-check",
		Mode:           "public",
		EntryInstallID: "entry-inst",
		EntryIdentity:  "bound-entry-hash",
		Revision:       3,
		Removing:       true,
	}
	if err := db.Create(&rec).Error; err != nil {
		t.Fatal(err)
	}

	var gotIdentity string
	prevSend := forwardSendFn
	forwardSendFn = func(_ context.Context, _ string, identity, _ string, _ any) (json.RawMessage, error) {
		gotIdentity = identity
		raw, _ := json.Marshal(wgrelay.Status{Phase: "removed", Revision: 4})
		return raw, nil
	}
	t.Cleanup(func() { forwardSendFn = prevSend })

	removeForward(context.Background(), rec)
	if gotIdentity != "bound-entry-hash" {
		t.Fatalf("removeForward bypassed bound identity pin: got %q, want %q", gotIdentity, "bound-entry-hash")
	}
}

func TestAudit27ManualPreferredIPOptValidationAndResolution(t *testing.T) {
	openAuditSQLite(t)
	prevLog := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = prevLog })
	if _, err := AddManualIPOpt("bad", "not-an-ip"); err == nil {
		t.Fatal("expected AddManualIPOpt to reject invalid IP")
	}
	if _, err := AddManualIPOpt("cf-v4", "104.16.132.229"); err != nil {
		t.Fatalf("AddManualIPOpt valid IPv4 failed: %v", err)
	}
	SetManualIPOptPriority("preferred")
	ip, err := GetTopIPOptIPForFamily(true, false)
	if err != nil || ip != "104.16.132.229" {
		t.Fatalf("expected preferred manual IPv4 104.16.132.229, got %q err=%v", ip, err)
	}
}
