package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"nhooyr.io/websocket"
	"wirearc/internal/database"
)

func TestMixedDirectAndForwardNodeQuotaResetsDirectCredentials(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)

	// 1. Entry node serving BOTH direct connections (ss, hy2) AND an enabled PortForward to landing.
	entry := database.NodePool{
		UUID:                    "mixed-entry",
		InstallID:               "dddddddddddd",
		Name:                    "MixedEntry",
		RoutingType:             1,
		IPV4:                    "198.51.100.51",
		TrafficLimit:            100,
		TrafficThresholdEnabled: true,
		TrafficThresholdPercent: 80,
		Links: map[string]string{
			"ss":  "ss://YWVzLTEyOC1nY206cGFzcw@198.51.100.51:8388#SS",
			"hy2": "hysteria2://pass@198.51.100.51:8443?sni=example.com#HY2",
		},
	}
	landing := database.NodePool{
		UUID:                    "mixed-landing",
		InstallID:               "eeeeeeeeeeee",
		Name:                    "MixedLanding",
		RoutingType:             2,
		IPV4:                    "198.51.100.52",
		TrafficLimit:            100,
		TrafficThresholdEnabled: true,
		TrafficThresholdPercent: 80,
		Links: map[string]string{
			"reality": "vless://11111111-2222-4333-8444-555555555555@198.51.100.52:443?security=reality&type=tcp&pbk=abc&sni=example.com#R",
			"hy2":     "hysteria2://pass2@198.51.100.52:8443?sni=example.com#HY2",
		},
	}
	if err := c.db.Create(&entry).Error; err != nil {
		t.Fatal(err)
	}
	if err := c.db.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}
	pf := database.PortForward{
		ID:        "pf-mixed-1",
		EntryUUID: entry.UUID,
		PeerUUID:  landing.UUID,
		EntryPort: 19443,
		Protocol:  "reality",
		Mode:      "public",
		Enabled:   true,
	}
	if err := c.db.Create(&pf).Error; err != nil {
		t.Fatal(err)
	}

	// Attach mock WS agents for both entry and landing to inspect reset-links payloads.
	h := GetTrafficHub()
	captureReset := func(installID string) <-chan []string {
		ch := make(chan []string, 2)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		ready := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			h.agentMu.Lock()
			h.agentConns[installID] = conn
			h.agentMu.Unlock()
			close(ready)
			<-ctx.Done()
		}))
		t.Cleanup(srv.Close)
		client, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.CloseNow() })
		<-ready
		go func() {
			for {
				_, data, err := client.Read(ctx)
				if err != nil {
					return
				}
				var cmd struct {
					Action  string `json:"action"`
					Payload struct {
						Protocols []string `json:"protocols"`
					} `json:"payload"`
				}
				if json.Unmarshal(data, &cmd) == nil && cmd.Action == "reset-links" {
					ch <- cmd.Payload.Protocols
					return
				}
			}
		}()
		return ch
	}

	entryCmdCh := captureReset(entry.InstallID)
	landingCmdCh := captureReset(landing.InstallID)

	// Entry exceeds quota: must stop PortForward AND reset BOTH direct protocols (hy2, ss).
	if !CheckAndHandleNodeTrafficThresholdRealtime(entry.InstallID, 90, 0) {
		t.Fatal("entry threshold not detected")
	}
	select {
	case protos := <-entryCmdCh:
		if strings.Join(protos, ",") != "hy2,ss" {
			t.Fatalf("expected entry reset-links for [hy2,ss], got %v", protos)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reset-links on mixed direct+forward entry node")
	}

	// Landing exceeds quota: all its routes are suspended. Both direct and shared credentials must rotate.
	if !CheckAndHandleNodeTrafficThresholdRealtime(landing.InstallID, 90, 0) {
		t.Fatal("landing threshold not detected")
	}
	select {
	case protos := <-landingCmdCh:
		if strings.Join(protos, ",") != "hy2,reality" {
			t.Fatalf("expected landing reset-links for [hy2,reality], got %v", protos)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reset-links on mixed direct+forward landing node")
	}
}

func TestTrafficReconnectDeltaOver100GiBAndPanelRestartPersistence(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	const GiB = int64(1024 * 1024 * 1024)

	node := database.NodePool{
		UUID:                    "u-big-delta",
		InstallID:               "ffffffffffff",
		Name:                    "BigDeltaNode",
		RoutingType:             1,
		TrafficLimit:            100 * GiB,
		TrafficLimitType:        "total",
		TrafficThresholdEnabled: true,
		TrafficThresholdPercent: 95,
		Links:                   map[string]string{"ss": "ss://YWVzLTEyOC1nY206cGFzcw@198.51.100.60:8388#SS"},
	}
	if err := c.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	InitNodeNotifyConfigCache()

	// Helper to send a live WS report into the hub.
	sendLive := func(h *TrafficHub, bootID string, rx, tx int64) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		done := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(done)
			HandleAgentWS(w, r)
		}))
		defer srv.Close()
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
		conn, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		msg, _ := json.Marshal(AgentTrafficMsg{
			InstallID: node.InstallID,
			TS:        time.Now().Unix(),
			CounterRX: rx,
			CounterTX: tx,
			BootID:    bootID,
		})
		if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
			t.Fatal(err)
		}
		time.Sleep(80 * time.Millisecond)
		_ = conn.Close(websocket.StatusNormalClosure, "bye")
		<-done
	}

	// Part 1: Panel restart persistence (baseline 10 GiB -> +82 GiB before shutdown -> +5 GiB during restart -> total 87 GiB).
	h1 := GetTrafficHub()
	prevPtr := globalHubPtr.Swap(h1)
	t.Cleanup(func() { globalHubPtr.Store(prevPtr) })
	sendLive(h1, "boot-A", 1*GiB, 10*GiB)
	sendLive(h1, "boot-A", 1*GiB, 92*GiB) // +82 GiB TX accumulated
	if err := FlushTrafficSnapshot(); err != nil {
		t.Fatalf("FlushTrafficSnapshot failed: %v", err)
	}

	// Simulate fresh panel restart: clear in-memory hub nodes map so ensureNodeLiveState reloads from DB.
	h1.mu.Lock()
	delete(h1.nodes, node.InstallID)
	h1.mu.Unlock()

	// While panel was restarting, agent forwarded 5 GiB more (counter TX 92 -> 97 GiB) on same boot-A.
	sendLive(h1, "boot-A", 1*GiB, 97*GiB)
	h1.mu.RLock()
	st := h1.nodes[node.InstallID]
	gotTX := st.TotalTXBytes
	h1.mu.RUnlock()
	if gotTX != 87*GiB {
		t.Fatalf("expected 87 GiB after restart (82 + 5), got %d GiB", gotTX/GiB)
	}

	// Part 2: Reconnect delta > 100 GiB (120 GiB TX + 1 GiB RX on same boot-A) must NOT be dropped.
	sendLive(h1, "boot-A", 2*GiB, 217*GiB) // +1 GiB RX, +120 GiB TX
	h1.mu.RLock()
	st = h1.nodes[node.InstallID]
	finalRX, finalTX := st.TotalRXBytes, st.TotalTXBytes
	h1.mu.RUnlock()
	if finalRX != 1*GiB || finalTX != 207*GiB {
		t.Fatalf("expected 1 GiB RX & 207 GiB TX (no 100 GiB drop), got rx=%d GiB tx=%d GiB", finalRX/GiB, finalTX/GiB)
	}
	var persisted database.NodePool
	if err := c.db.First(&persisted, "uuid = ?", node.UUID).Error; err != nil {
		t.Fatal(err)
	}
	if !persisted.TrafficThresholdReached {
		t.Fatal("expected quota threshold triggered after 120 GiB reconnect delta")
	}
	// Crash after the threshold write but before the next periodic flush.
	if persisted.TrafficCounterTX != 217*GiB || persisted.TrafficCounterRX != 2*GiB || persisted.TrafficCounterBootID != "boot-A" {
		t.Fatal("threshold write left a stale baseline")
	}
	h1.mu.Lock()
	delete(h1.nodes, node.InstallID)
	h1.mu.Unlock()
	DeleteNodeTrafficThresholdConfig(node.InstallID)
	sendLive(h1, "boot-A", 2*GiB, 217*GiB)
	h1.mu.RLock()
	defer h1.mu.RUnlock()
	if st := h1.nodes[node.InstallID]; st.TotalTXBytes != finalTX || st.TotalRXBytes != finalRX {
		t.Fatal("unchanged counters billed again after restart")
	}

}

func TestSingboxSubTypedDNSAndVMessQUICHandling(t *testing.T) {
	db := openAuditSQLite(t)
	vmessQuicJSON, _ := json.Marshal(map[string]any{
		"v": "2", "ps": "QUIC-Node", "add": "relay.example.com", "port": 20014,
		"id": "11111111-2222-4333-8444-555555555555", "aid": 0, "net": "quic", "tls": "tls", "sni": "relay.example.com",
	})
	vmessQuicLink := "vmess://" + base64.StdEncoding.EncodeToString(vmessQuicJSON)

	if err := db.Create(&database.NodePool{
		UUID: "sb-1", InstallID: "sb1111111111", Name: "SB", RoutingType: 1, IPV4: "198.51.100.70",
		Links: map[string]string{
			"vmess_quic": vmessQuicLink,
			"ss":         "ss://YWVzLTEyOC1nY206cGFzcw@198.51.100.70:8388#SS",
		},
	}).Error; err != nil {
		t.Fatal(err)
	}

	// 1. sing-box JSON uses typed DNS servers (no legacy "address"), default_domain_resolver, and transport.type="quic".
	sbRaw, err := GenerateSingboxSub(false, nil)
	if err != nil {
		t.Fatalf("GenerateSingboxSub failed: %v", err)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal([]byte(sbRaw), &sbDoc); err != nil {
		t.Fatal(err)
	}
	dnsObj := sbDoc["dns"].(map[string]any)
	servers := dnsObj["servers"].([]any)
	for _, s := range servers {
		srvMap := s.(map[string]any)
		if _, hasLegacy := srvMap["address"]; hasLegacy {
			t.Fatalf("sing-box DNS server still uses legacy address field: %+v", srvMap)
		}
		if srvMap["type"] == "" || srvMap["server"] == "" {
			t.Fatalf("sing-box DNS server missing typed fields: %+v", srvMap)
		}
	}
	routeObj := sbDoc["route"].(map[string]any)
	if routeObj["default_domain_resolver"] != "local" {
		t.Fatalf("expected route.default_domain_resolver=local, got %v", routeObj["default_domain_resolver"])
	}
	foundQuicTransport := false
	for _, o := range sbDoc["outbounds"].([]any) {
		om := o.(map[string]any)
		if om["type"] == "vmess" {
			if tr, ok := om["transport"].(map[string]any); ok && tr["type"] == "quic" {
				foundQuicTransport = true
			}
		}
	}
	if !foundQuicTransport {
		t.Fatal("expected sing-box vmess_quic outbound to include transport.type=quic")
	}

	// 2. Clash/Mihomo, Surge, Loon, and QX must NOT emit broken vmess_quic nodes.
	rawYAML, err := GenerateRawNodesYAML(1, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawYAML, "network: quic") {
		t.Fatalf("Clash provider emitted unsupported vmess network: quic:\n%s", rawYAML)
	}
	n := ParseLinkToClashNode(vmessQuicLink, "")
	if _, ok := formatSurgeProxyLine("Q", n, false); ok {
		t.Fatal("Surge should reject vmess+quic")
	}
	if _, ok := formatLoonProxyLine("Q", n); ok {
		t.Fatal("Loon should reject vmess+quic")
	}
	if _, ok := formatQXProxyLine("Q", n); ok {
		t.Fatal("Quantumult X should reject vmess+quic")
	}
}

func TestClashGoogleFCMDedupeAndAirportFormats(t *testing.T) {
	db := openAuditSQLite(t)

	// 1. Disabling GoogleFCM removes RULE-SET:GoogleFCM_域 from fake-ip-filter.
	if err := db.Create(&database.SysConfig{Key: "clash_active_modules", Value: "OpenAI"}).Error; err != nil {
		t.Fatal(err)
	}
	cfg, err := RenderClashConfig("https://p.example/1", "https://p.example/2", "https://p.example", "tok")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "RULE-SET:GoogleFCM_域") {
		t.Fatal("disabled GoogleFCM still referenced in fake-ip-filter")
	}

	// 2. GenerateRawNodesYAML deduplicates duplicate proxy names and avoids empty custom names.
	_ = db.Create(&database.AirportSub{ID: "s1", Name: "S1", URL: "https://a.example"}).Error
	_ = db.Create(&database.AirportSub{ID: "s2", Name: "S2", URL: "https://b.example"}).Error
	_ = db.Create(&database.AirportNode{ID: "n1", SubID: "s1", Name: "HK 01", RoutingType: 1, Link: "ss://YWVzLTEyOC1nY206cGFzczE=@1.1.1.1:8388#HK%2001"}).Error
	_ = db.Create(&database.AirportNode{ID: "n2", SubID: "s2", Name: "HK 01", RoutingType: 1, Link: "ss://YWVzLTEyOC1nY206cGFzczI=@2.2.2.2:8388#HK%2001"}).Error
	_ = db.Create(&database.CustomNode{ID: "c1", Name: "自定义节点", RoutingType: 1, Link: "vless://11111111-1111-1111-1111-111111111111@3.3.3.3:443?type=tcp&security=none"}).Error

	rawOut, err := GenerateRawNodesYAML(1, false)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(rawOut), &doc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range doc.Proxies {
		name, _ := p["name"].(string)
		if strings.TrimSpace(name) == "" {
			t.Fatalf("empty proxy name in GenerateRawNodesYAML: %+v", doc.Proxies)
		}
		if seen[name] {
			t.Fatalf("duplicate proxy name %q in GenerateRawNodesYAML", name)
		}
		seen[name] = true
	}

	// 3. Airport Clash YAML supports hysteria2, tuic, anytls, ssr, socks5, http.
	clashYAML := []byte(`proxies:
  - name: HY2
    type: hysteria2
    server: 1.2.3.4
    port: 8443
    password: secret
    sni: hy2.example.com
    skip-cert-verify: true
  - name: TUIC
    type: tuic
    server: 1.2.3.4
    port: 8444
    uuid: 11111111-1111-1111-1111-111111111111
    password: secret
    sni: tuic.example.com
  - name: AnyTLS
    type: anytls
    server: 1.2.3.4
    port: 8445
    password: secret
  - name: SOCKS
    type: socks5
    server: 1.2.3.4
    port: 1080
    username: u
    password: p
  - name: HTTP
    type: http
    server: 1.2.3.4
    port: 8080
`)
	items, err := parseClashYAML(clashYAML)
	if err != nil || len(items) != 5 {
		t.Fatalf("expected 5 parsed Clash YAML nodes, got len=%d err=%v", len(items), err)
	}

	// 4. Plain-text URI subscription and Base64 with BOM/whitespace parse cleanly.
	plainSub := "\xef\xbb\xbfss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#Plain1\n"
	if got := parseBase64Sub(plainSub); len(got) != 1 {
		t.Fatalf("expected plain-text URI sub fallback to parse 1 node, got %d", len(got))
	}
	b64WithSpaces := "\xef\xbb\xbf  " + base64.StdEncoding.EncodeToString([]byte("ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#B64")) + " \n "
	if got := parseBase64Sub(b64WithSpaces); len(got) != 1 {
		t.Fatalf("expected BOM+whitespace Base64 sub to parse 1 node, got %d", len(got))
	}
}

func TestWGV2EntryRebootAutoRecoversAndDeleteNodeCleansDisabledPairs(t *testing.T) {
	c, _ := newWGTest(t)
	p := createWG(t, c)
	wgSteps(t, c, p.ID, 8)

	// Simulate Entry A reboot: wg-v2-status returns errWGReprovisionRequired.
	origSend := c.send
	reproSent := false
	c.send = func(ctx context.Context, id, action string, v interface{}) (json.RawMessage, error) {
		if id == "aaaaaaaaaaaa" && action == "wg-v2-status" && !reproSent {
			reproSent = true
			return nil, errWGReprovisionRequired
		}
		return origSend(ctx, id, action, v)
	}
	wgSteps(t, c, p.ID, 1)
	row := wgStored(t, c, p.ID)
	if row.Status != "cleanup_pending" || !row.AutoRecover {
		t.Fatalf("expected cleanup_pending with AutoRecover=true after entry reboot lease invalidation, got status=%s auto_recover=%v", row.Status, row.AutoRecover)
	}

	// Finish cleanup -> disabled/blocked with AutoRecover=true.
	c.send = origSend
	wgSteps(t, c, p.ID, 4)
	row = wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Phase != "blocked" || !row.AutoRecover {
		t.Fatalf("expected disabled/blocked with AutoRecover=true, got %+v", row)
	}

	// Advance clock past backoff; induce one transient failure during pending re-provision.
	c.now = func() time.Time { return row.NextRetryAt.Add(time.Second) }
	wgSteps(t, c, p.ID, 1) // enters pending/guard_a with AutoRecover=true
	transientOnce := false
	c.send = func(ctx context.Context, id, action string, v interface{}) (json.RawMessage, error) {
		if action == "wg-v2-guard" && !transientOnce {
			transientOnce = true
			return nil, errWGTransient
		}
		return origSend(ctx, id, action, v)
	}
	wgSteps(t, c, p.ID, 1)
	row = wgStored(t, c, p.ID)
	if row.Status != "cleanup_pending" || !row.AutoRecover {
		t.Fatalf("transient failure during auto-recovery pending stage must preserve AutoRecover=true, got status=%s auto_recover=%v", row.Status, row.AutoRecover)
	}

	// Complete cleanup & second auto-recovery cleanly to active.
	c.send = origSend
	wgSteps(t, c, p.ID, 4)
	row = wgStored(t, c, p.ID)
	c.now = func() time.Time { return row.NextRetryAt.Add(time.Second) }
	wgSteps(t, c, p.ID, 9)
	row = wgStored(t, c, p.ID)
	if row.Status != "active" || row.AutoRecover {
		t.Fatalf("expected pair to recover to active with AutoRecover=false, got status=%s auto_recover=%v", row.Status, row.AutoRecover)
	}

	// Now disable & restore direct, then delete entry node: disabled wg_pairs row must be removed (no orphans).
	if _, err := c.save(context.Background(), WGPairPush{UUID: "entry", PeerUUID: "landing", EntryPort: 8443, Revision: row.DesiredRevision + 1, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	wgSteps(t, c, p.ID, 5)
	_ = c.db.AutoMigrate(&database.NodeTrafficStat{})
	prevDB := database.DB
	database.DB = c.db
	t.Cleanup(func() { database.DB = prevDB })
	if err := DeleteNodeWithTrafficHistory("entry"); err != nil {
		t.Fatalf("DeleteNodeWithTrafficHistory failed: %v", err)
	}
	var orphanCount int64
	c.db.Model(&database.WGPair{}).Where("entry_uuid = ?", "entry").Count(&orphanCount)
	if orphanCount != 0 {
		t.Fatalf("expected disabled wg_pairs cleaned on node delete, found %d orphans", orphanCount)
	}
}

func TestLinkPortsDesyncForwardingAndCFCertDomainIsolation(t *testing.T) {
	db := openAuditSQLite(t)
	_ = db.AutoMigrate(&database.WGPair{}, &database.WGPairNode{})

	// 1. forwardingLink trusts live port from Links even if LinkPorts differs.
	peer := database.NodePool{
		UUID: "pf-peer", RoutingType: 2,
		Links:     map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.80:443?type=tcp&security=reality&pbk=abc&sni=example.com#R"},
		LinkPorts: map[string]int{"reality": 8443},
	}
	_, port, err := forwardingLink(peer, "reality")
	if err != nil || port != 443 {
		t.Fatalf("expected live port 443 despite stale LinkPorts, got port=%d err=%v", port, err)
	}

	// 2. handleLinksUpdate syncs LinkPorts and rejects HTML-corrupted links.
	_ = db.Create(&database.NodePool{
		UUID: "lu-sync", InstallID: "lusync000001", Name: "LU", RoutingType: 2,
		Links:     map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.80:443?type=tcp&security=reality#R"},
		LinkPorts: map[string]int{"reality": 443},
	}).Error
	hub := &TrafficHub{}
	payload, _ := json.Marshal(wsLinksUpdatePayload{
		Links: map[string]string{
			"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.80:9443?type=tcp&security=reality#R",
			"ss":      "ss://abc@<!DOCTYPE html>:8388#Bad",
		},
	})
	hub.handleLinksUpdate(wsMessage{InstallID: "lusync000001", Payload: payload}, "127.0.0.1")
	var after database.NodePool
	_ = db.First(&after, "uuid = ?", "lu-sync").Error
	if after.LinkPorts["reality"] != 9443 {
		t.Fatalf("expected LinkPorts[reality] synced to 9443, got %+v", after.LinkPorts)
	}
	if _, hasBad := after.Links["ss"]; hasBad {
		t.Fatalf("HTML-corrupted link must not be stored: %+v", after.Links)
	}

	// 3. SaveCFCertSettings preserves cf_domain root zone while storing cert subdomain in cf_cert_domain.
	_ = db.Create(&database.SysConfig{Key: "cf_domain", Value: "example.com"}).Error
	if err := SaveCFCertSettings(map[string]string{"cf_domain": "panel.example.com"}); err != nil {
		t.Fatal(err)
	}
	var rootCfg, certCfg database.SysConfig
	_ = db.First(&rootCfg, "key = ?", "cf_domain").Error
	_ = db.First(&certCfg, "key = ?", "cf_cert_domain").Error
	if rootCfg.Value != "example.com" || certCfg.Value != "panel.example.com" {
		t.Fatalf("expected cf_domain=example.com & cf_cert_domain=panel.example.com, got root=%q cert=%q", rootCfg.Value, certCfg.Value)
	}

	// 4. Telegram Markdown escaping protects underscore protocol names and node names.
	if got := escapeMarkdown("VLESS_WST"); got != `VLESS\_WST` {
		t.Fatalf("expected escaped VLESS_WST, got %q", got)
	}
}

func TestReportedLinksKeepEndpointWhenDiscoveryTimesOut(t *testing.T) {
	raw := "vless://new-user@:8443?type=ws#fixture"
	vm := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"","port":8443,"id":"new-user","net":"ws"}`))
	for _, link := range []string{raw, vm} {
		fixed, port, ok := inspectReportedLink(link, "", "2001:db8::5")
		parsed := ParseLinkToClashNode(fixed, "")
		if !ok || port != 8443 || parsed == nil || parsed.Server != "2001:db8::5" || parsed.UUID != "new-user" {
			t.Fatal("failed to preserve endpoint and new credentials")
		}
		if _, _, ok := inspectReportedLink(link, "", ""); ok {
			t.Fatal("accepted missing endpoint")
		}
	}
	custom := "vless://new-user@custom.example.org:443?type=ws"
	if got, _, ok := inspectReportedLink(custom, "198.51.100.2", ""); !ok || got != custom {
		t.Fatal("overwrote custom host")
	}
}

func TestTrafficLandingFallbackCustomSocksAndClashForwardYamlq(t *testing.T) {
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.ForwardGroup{}, &database.PortForward{}, &database.CustomNode{}); err != nil {
		t.Fatal(err)
	}

	// 1. DetectProtocolFromLink recognizes both socks:// and socks5://, and service custom-node helpers enforce 0..2 routing_type.
	if got := DetectProtocolFromLink("socks://user:pass@1.2.3.4:1080#Alias"); got != "socks5" {
		t.Fatalf("expected socks:// protocol socks5, got %q", got)
	}
	if got := DetectProtocolFromLink("socks5://user:pass@1.2.3.4:1080#Std"); got != "socks5" {
		t.Fatalf("expected socks5:// protocol socks5, got %q", got)
	}
	if _, err := AddCustomNode("socks://1.2.3.4:1080#Bad", 3); err == nil {
		t.Fatal("expected AddCustomNode routingType=3 to fail")
	}
	if _, err := AddCustomNode("socks://1.2.3.4:1080#BadNeg", -1); err == nil {
		t.Fatal("expected AddCustomNode routingType=-1 to fail")
	}
	cn, err := AddCustomNode("socks://1.2.3.4:1080#Good", 0)
	if err != nil || cn.Protocol != "socks5" || cn.RoutingType != 0 {
		t.Fatalf("expected AddCustomNode routingType=0 socks5 to succeed, got cn=%+v err=%v", cn, err)
	}
	if err := UpdateCustomNode(cn.ID, "socks://1.2.3.4:1080#BadUpd", 4); err == nil {
		t.Fatal("expected UpdateCustomNode routingType=4 to fail")
	}
	if err := BatchSaveCustomNodes([]database.CustomNode{{Link: "socks://1.2.3.4:1080#BatchBad", RoutingType: -2}}); err == nil {
		t.Fatal("expected BatchSaveCustomNodes routingType=-2 to fail")
	}
	if err := BatchSaveCustomNodes([]database.CustomNode{{Link: "socks://1.2.3.4:1080#BatchBlocked", RoutingType: 0}}); err != nil {
		t.Fatalf("expected BatchSaveCustomNodes routingType=0 to succeed, got %v", err)
	}
	savedCustom, err := ListCustomNodes()
	if err != nil || len(savedCustom) != 1 || savedCustom[0].RoutingType != 0 || savedCustom[0].Protocol != "socks5" {
		t.Fatalf("expected BatchSaveCustomNodes to preserve routingType=0 socks5, got %+v err=%v", savedCustom, err)
	}

	// 2. GetTrafficLandingNodes includes direct-only setups as fallback and orders landing (2) ahead of direct (1).
	nDirect := database.NodePool{UUID: "u-dir-only", InstallID: "inst-dir-001", Name: "DirectOnly", Region: "hk", RoutingType: 1, SortIndex: 1}
	if err := db.Create(&nDirect).Error; err != nil {
		t.Fatal(err)
	}
	onlyDirectList, err := GetTrafficLandingNodes()
	if err != nil || len(onlyDirectList) != 1 || onlyDirectList[0].UUID != nDirect.UUID {
		t.Fatalf("expected GetTrafficLandingNodes fallback to direct node, got %+v err=%v", onlyDirectList, err)
	}
	nLanding := database.NodePool{UUID: "u-land-prio", InstallID: "inst-lnd-002", Name: "LandingPrio", Region: "jp", RoutingType: 2, SortIndex: 5}
	nGhost := database.NodePool{UUID: "u-ghost-3", InstallID: "inst-ghs-003", Name: "GhostOutOfRange", Region: "us", RoutingType: 3, SortIndex: 0}
	if err := db.Create(&nLanding).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&nGhost).Error; err != nil {
		t.Fatal(err)
	}
	orderedList, err := GetTrafficLandingNodes()
	if err != nil || len(orderedList) != 2 || orderedList[0].UUID != nLanding.UUID || orderedList[1].UUID != nDirect.UUID {
		t.Fatalf("expected landing node first then direct node (excluding routing_type=0), got %+v err=%v", orderedList, err)
	}

	// 3. RenderClashConfig strips control characters in ForwardGroups names uniformly via yamlq.
	if err := db.Create(&database.ForwardGroup{
		ID:   "fg-ctrl-chars",
		Name: "HK\r\nRelay\x00Group",
	}).Error; err != nil {
		t.Fatal(err)
	}
	clashOut, err := RenderClashConfig("https://p.example/r", "https://p.example/e", "https://p.example", "tok")
	if err != nil {
		t.Fatalf("RenderClashConfig failed: %v", err)
	}
	if strings.Contains(clashOut, `\n`) || strings.Contains(clashOut, `\r`) || strings.Contains(clashOut, `\x00`) {
		t.Fatalf("expected control characters stripped from ForwardGroups in Clash output, got:\n%s", clashOut)
	}
	if got := strings.Count(clashOut, `"HKRelayGroup"`); got != 3 {
		t.Fatalf("expected sanitized ForwardGroup name in all 3 Clash policy sections, count=%d", got)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(clashOut), &parsed); err != nil {
		t.Fatalf("rendered Clash YAML invalid: %v", err)
	}
}
