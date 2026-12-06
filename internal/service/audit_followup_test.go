package service

import (
	"encoding/base64"
	"fmt"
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

type auditFeed struct{ header string }

func (f *auditFeed) RoundTrip(req *http.Request) (*http.Response, error) {
	const body = `proxies:
  - {name: HK, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: demo}
  - {name: HK, type: ss, server: b.example.org, port: 8388, cipher: aes-128-gcm, password: demo}
`
	h := make(http.Header)
	if strings.HasPrefix(req.UserAgent(), "v2rayN/") {
		h.Set("Subscription-Userinfo", f.header)
	}
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func auditFeedSetup(t *testing.T) *auditFeed {
	t.Helper()
	db := openAuditSQLite(t)
	f := &auditFeed{}
	previous := http.DefaultTransport
	http.DefaultTransport = f
	t.Cleanup(func() { http.DefaultTransport = previous })
	if err := db.Create(&database.AirportSub{ID: "sample", URL: "https://feed.example.org/"}).Error; err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAuditFollowupDuplicateNames(t *testing.T) {
	auditFeedSetup(t)
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	res := database.DB.Model(&database.AirportNode{}).Where("sub_id = ? AND original_index = 0", "sample").Update("routing_type", 1)
	if res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("select first node: %d %v", res.RowsAffected, res.Error)
	}
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	var rows []database.AirportNode
	if err := database.DB.Order("original_index").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("node count = %d", len(rows))
	}
	if rows[0].RoutingType != 1 || rows[1].RoutingType != 0 {
		t.Errorf("routing types [%d %d], expected [1 0]", rows[0].RoutingType, rows[1].RoutingType)
	}
}

func TestAuditFollowupSubscriptionUsage(t *testing.T) {
	f := auditFeedSetup(t)
	for _, n := range []int64{10, 90} {
		f.header = fmt.Sprintf("download=%d; total=1000", n)
		if err := SyncAirportSubscription("sample"); err != nil {
			t.Fatal(err)
		}
		var s database.AirportSub
		if err := database.DB.First(&s, "id = ?", "sample").Error; err != nil {
			t.Fatal(err)
		}
		if s.Download != n {
			t.Errorf("response download=%d, stored=%d", n, s.Download)
		}
	}
}

func TestAuditFollowupTrojanGRPC(t *testing.T) {
	items, err := parseClashYAML([]byte(`proxies:
  - name: demo
    type: trojan
    server: grpc.example.org
    port: 443
    password: demo
    network: grpc
    grpc-opts: {grpc-service-name: custom-grpc}
`))
	if err != nil || len(items) != 1 {
		t.Fatalf("nodes=%d, err=%v", len(items), err)
	}
	proxy := ParseLinkToClashNode(items[0].Link, "")
	if proxy == nil {
		t.Fatal("node missing")
	}
	if got := proxy.GRPCOpts["grpc-service-name"]; got != "custom-grpc" {
		t.Errorf("gRPC service = %q, want custom-grpc", got)
	}
}

func TestAuditFollowupResetCycle(t *testing.T) {
	today := time.Date(2026, 12, 4, 0, 0, 0, 0, time.Local)
	anchor := today.AddDate(0, 0, 1)
	node := database.NodePool{TrafficResetMode: TrafficResetModeIntervalDays, TrafficResetIntervalDays: 30, TrafficResetAnchorAt: &anchor}
	for n := 0; n <= 35; n++ {
		if shouldResetNodeTrafficNow(node.TrafficResetMode, 0, 30, nil, &anchor, time.Time{}, today.AddDate(0, 0, n)) {
			if d := DaysUntilTrafficReset(node, today); d != n {
				t.Errorf("forwarding reports %d day(s), first actual reset in %d", d, n)
			}
			return
		}
	}
	t.Fatal("no reset in 35 days")
}

func TestAuditFollowupTunnelAddressFamily(t *testing.T) {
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
	if err := os.WriteFile(cfIPOptResultFile, []byte(`{"top10":[{"ip":"192.0.2.88"},{"ip":"2001:db8::99"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.SysConfig{Key: "cf_ipopt_apply_tunnel_nodes", Value: "true"}).Error; err != nil {
		t.Fatal(err)
	}
	node := database.NodePool{UUID: "sample", InstallID: "sample", Name: "Sample", RoutingType: 1, IPMode: 2, IPV6: "2001:db8::11", TunnelEnabled: true, TunnelDomain: "edge.example.org", Links: map[string]string{"vless_wst": "vless://demo@[2001:db8::11]:443?security=tls&type=ws"}}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := GenerateRawNodesYAML(1, false)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := GenerateV2RaySubBase64(false)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(v2)
	if err != nil {
		t.Fatal(err)
	}
	for label, output := range map[string]string{"Clash": raw, "V2Ray": string(decoded)} {
		if !strings.Contains(output, "Sample") {
			t.Fatalf("%s omitted test node", label)
		}
		if strings.Contains(output, "192.0.2.88") {
			t.Errorf("%s emitted the IPv4 candidate for IPv6-only node", label)
		}
	}
}
