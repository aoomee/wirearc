package service

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"
	"wirearc/internal/logger"
)

// Upstream representation changes independently of the administrator's routing choice.
type audit4bcFeed struct{ body, clashHeader, v2Header string }

func (f *audit4bcFeed) RoundTrip(r *http.Request) (*http.Response, error) {
	h := make(http.Header)
	usage := f.v2Header
	if strings.HasPrefix(r.UserAgent(), "Clash/") {
		usage = f.clashHeader
	}
	h.Set("Subscription-Userinfo", usage)
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(f.body)), Request: r}, nil
}

func attach4bcFeed(t *testing.T, feed *audit4bcFeed) {
	t.Helper()
	auditFeedSetup(t)
	http.DefaultTransport = feed
}

func TestAudit4bcRotateAndReorder(t *testing.T) {
	const a = "  - {name: HK, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: first}"
	const b = "  - {name: HK, type: ss, server: b.example.org, port: 8388, cipher: aes-128-gcm, password: first}"
	f := &audit4bcFeed{body: "proxies:\n" + a + "\n" + b}
	attach4bcFeed(t, f)
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	result := database.DB.Model(&database.AirportNode{}).Where("sub_id = ? AND original_index = 0", "sample").Update("routing_type", 1)
	if result.Error != nil || result.RowsAffected != 1 {
		t.Fatalf("enable A: %d %v", result.RowsAffected, result.Error)
	}
	f.body = strings.ReplaceAll("proxies:\n"+b+"\n"+a, "password: first", "password: second")
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	var rows []database.AirportNode
	if err := database.DB.Where("sub_id = ?", "sample").Order("original_index").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d", len(rows))
	}
	for _, r := range rows {
		n := ParseLinkToClashNode(r.Link, "")
		if n == nil {
			t.Fatal("missing proxy")
		}
		if (r.RoutingType == 1) != (n.Server == "a.example.org") {
			t.Errorf("after rotation %s routing_type=%d", n.Server, r.RoutingType)
		}
	}
}

func TestAudit4bcPartialUsage(t *testing.T) {
	f := &audit4bcFeed{body: "proxies:\n  - {name: Demo, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: demo}", v2Header: "download=10; total=1000"}
	attach4bcFeed(t, f)
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	f.clashHeader = "total=1000"
	f.v2Header = "total=1000; download=90"
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	var s database.AirportSub
	if err := database.DB.First(&s, "id = ?", "sample").Error; err != nil {
		t.Fatal(err)
	}
	if s.Download != 90 {
		t.Errorf("download after partial Clash header=%d, want 90", s.Download)
	}
}

func TestAudit4bcTrojanPassword(t *testing.T) {
	const input = "proxies:\n  - {name: Demo, type: trojan, server: trojan.example.org, port: 443, password: 'demo:west', network: grpc, grpc-opts: {grpc-service-name: custom}}"
	items, err := parseClashYAML([]byte(input))
	if err != nil || len(items) != 1 {
		t.Fatalf("parse: %d %v", len(items), err)
	}
	proxy := ParseLinkToClashNode(items[0].Link, "")
	if proxy == nil {
		t.Fatal("missing proxy")
	}
	if proxy.Password != "demo:west" {
		t.Errorf("round trip retained %d of 9 password characters", len(proxy.Password))
	}
}

func TestAudit4bcFixedDayAfterOfflineMonthEnd(t *testing.T) {
	last := time.Date(2026, 10, 18, 0, 0, 0, 0, time.Local)
	restart := time.Date(2026, 12, 2, 9, 0, 0, 0, time.Local)
	if !shouldResetNodeTrafficNow(TrafficResetModeFixedDay, 18, 0, &last, nil, time.Time{}, restart) {
		t.Errorf("November 18 reset is still outstanding on December 2")
	}
	last = restart
	if shouldResetNodeTrafficNow(TrafficResetModeFixedDay, 18, 0, &last, nil, time.Time{}, restart.AddDate(0, 0, 1)) {
		t.Error("duplicate reset after catch-up")
	}
	if !shouldResetNodeTrafficNow(TrafficResetModeFixedDay, 18, 0, &last, nil, time.Time{}, time.Date(2026, 12, 18, 0, 0, 0, 0, time.Local)) {
		t.Error("next scheduled reset is missing")
	}
}

func TestAudit4bcVMessTunnelName(t *testing.T) {
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.WGPair{}, &database.WGPairNode{}, &database.CustomNode{}); err != nil {
		t.Fatal(err)
	}
	prev := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = prev })
	t.Chdir(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(cfIPOptResultFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfIPOptResultFile, []byte(`{"top10":[{"ip":"192.0.2.88"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.SysConfig{Key: "cf_ipopt_apply_tunnel_nodes", Value: "true"}).Error; err != nil {
		t.Fatal(err)
	}
	link := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"Demo","id":"11111111-2222-4333-8444-555555555555","add":"192.0.2.11","port":"8443","net":"ws","path":"/","tls":"tls","host":"origin.example.org","sni":"origin.example.org"}`))
	node := database.NodePool{UUID: "sample", InstallID: "sample", Name: "Demo", RoutingType: 1, IPMode: 1, IPV4: "192.0.2.11", TunnelEnabled: true, TunnelDomain: "edge.example.org", Links: map[string]string{"vmess_wst": link}}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := GenerateV2RaySubBase64(false)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Fields(string(lines)) {
		body, ok := strings.CutPrefix(line, "vmess://")
		if !ok {
			continue
		}
		data, err := base64.StdEncoding.DecodeString(body)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg["add"] != "192.0.2.88" {
			t.Fatalf("optimized address not applied: %v", cfg["add"])
		}
		if cfg["host"] != "edge-vmess-wst.example.org" || cfg["sni"] != "edge-vmess-wst.example.org" {
			t.Errorf("optimized VMess host=%v sni=%v, want tunnel hostname", cfg["host"], cfg["sni"])
		}
		return
	}
	t.Fatal("missing VMess node")
}

func TestAudit4bcAmbiguousRoutesStayDisabled(t *testing.T) {
	node := func(host, pass string, routing int) database.AirportNode {
		return database.AirportNode{Name: "HK", Protocol: "trojan", Link: "trojan://" + pass + "@" + host + ":443#HK", RoutingType: routing}
	}
	old := []database.AirportNode{node("a.example.org", "one", 1), node("b.example.org", "one", 0)}
	fresh := []database.AirportNode{node("b.example.org", "one", 0), node("c.example.org", "two", 0)}
	preserveAirportNodeRouting(old, fresh)
	for _, n := range fresh {
		if n.RoutingType != 0 {
			t.Fatal("unidentified replacement inherited a sibling's routing choice")
		}
	}
}

func TestAudit4bcUsagePrecedenceAndZero(t *testing.T) {
	f := &audit4bcFeed{body: "proxies:\n  - {name: Demo, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: demo}", clashHeader: "download=0; total=bad", v2Header: "download=100; total=200"}
	attach4bcFeed(t, f)
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	var sub database.AirportSub
	if err := database.DB.First(&sub, "id = ?", "sample").Error; err != nil {
		t.Fatal(err)
	}
	if sub.Download != 0 || sub.Total != 200 {
		t.Errorf("download=%d, total=%d", sub.Download, sub.Total)
	}
}

func TestAudit4bcPendingResetCountdown(t *testing.T) {
	loc := time.Local
	last := time.Date(2026, 10, 18, 0, 0, 0, 0, loc)
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, loc)
	node := database.NodePool{TrafficResetMode: TrafficResetModeFixedDay, ResetDay: 18, TrafficResetAt: &last}
	if days := DaysUntilTrafficReset(node, now); days != 0 {
		t.Fatalf("overdue reset: %d days", days)
	}
	node.TrafficResetAt = &now
	if days := DaysUntilTrafficReset(node, now); days != 16 {
		t.Errorf("after catch-up: %d days", days)
	}
}

func TestAudit4bcSSEndpointIdentity(t *testing.T) {
	const address = "a.example.org:8388"
	const credentials = "aes-128-gcm:demo"
	user := base64.StdEncoding.EncodeToString([]byte(credentials))
	for _, tc := range []struct{ link, name string }{
		{"ss://" + user + "@" + address + "/?group=demo", ""},
		{"ss://" + user + "@" + address + "#HK:1", "HK:1"},
		{"ss://" + base64.StdEncoding.EncodeToString([]byte(credentials+"@"+address+"#inside")), "inside"},
		{"ss://" + base64.StdEncoding.EncodeToString([]byte(credentials+"@"+address)) + "#outside", "outside"},
	} {
		n := ParseLinkToClashNode(tc.link, "")
		if n == nil || n.Server != "a.example.org" || n.Port != 8388 || n.Name != tc.name {
			t.Fatalf("wrong endpoint or name for %q", tc.name)
		}
	}
}

func TestAudit4bcNewNodeDoesNotCatchUpPreviousCycle(t *testing.T) {
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.Local)
	created := now.AddDate(0, 0, -1)
	if shouldResetNodeTrafficNow(TrafficResetModeFixedDay, 18, 0, nil, nil, created, now) {
		t.Fatal("reset before node's first billing boundary")
	}
}

func TestAudit4bcConversionLogOmitsLinkCredentials(t *testing.T) {
	var out strings.Builder
	old := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(&out, nil))
	t.Cleanup(func() { logger.Log = old })
	logLinkParseSkip("invalid format", "demo://sample-credential@example.org:443#display-name")
	if strings.Contains(out.String(), "sample-credential") || !strings.Contains(out.String(), "display-name") {
		t.Fatal("expected the diagnostic to identify the node without logging its share URI")
	}
}
