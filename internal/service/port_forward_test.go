package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
	"wirearc/internal/logger"
)

func TestPortForwardSharedLandingAndVisibility(t *testing.T) {
	c, _ := newWGTest(t)
	previous := database.DB
	database.DB = c.db
	t.Cleanup(func() { database.DB = previous })
	if err := c.db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	var a, b database.NodePool
	c.db.First(&a, "uuid = ?", "entry")
	c.db.First(&b, "uuid = ?", "landing")
	// The public forwarding destination and all protocol credentials come from the landing.
	b.Links = a.Links
	b.LinkPorts = a.LinkPorts
	if err := c.db.Save(&b).Error; err != nil {
		t.Fatal(err)
	}
	a.UUID = "second"
	a.InstallID = "cccccccccccc"
	a.IPV4 = "198.51.100.3"
	if err := c.db.Create(&a).Error; err != nil {
		t.Fatal(err)
	}
	if err := c.db.Create(&database.AgentIdentity{NodeUUID: a.UUID, InstallID: a.InstallID, Bound: true, SecretHash: strings.Repeat("c", 64)}).Error; err != nil {
		t.Fatal(err)
	}
	req := ForwardRequest{EntryUUID: "entry", PeerUUID: "landing", EntryPort: 8444, Mode: "wireguard", Protocol: "reality"}
	if err := CreateForward(req); err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(req); err == nil {
		t.Fatal("duplicate entry socket accepted")
	}
	req.EntryUUID = "second"
	if err := CreateForward(req); err != nil {
		t.Fatal(err)
	}
	req.EntryPort = 8445
	req.Mode = "public"
	if err := CreateForward(req); err != nil {
		t.Fatal(err)
	}
	var rows []database.PortForward
	c.db.Order("entry_uuid,entry_port").Find(&rows)
	if len(rows) != 3 || rows[0].Slot == nil || rows[1].Slot == nil || *rows[0].Slot == *rows[1].Slot || rows[2].Slot != nil {
		t.Fatalf("bad shared landing allocation: %d", len(rows))
	}
	for _, r := range rows {
		target, err := forwardNodes(c.db, r)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(forwardedLink(target, r))
		if err != nil || u.User.String() != target.link.User.String() || u.RawQuery != target.link.RawQuery || u.Hostname() != target.entry.IPV4 {
			t.Fatal("VLESS credentials or entry address changed")
		}
	}
	groups, err := forwardGroups()
	if err != nil || len(groups) != 1 {
		t.Fatalf("fallback groups=%v err=%v", groups, err)
	}
	body, err := ForwardProvider(groups[0].Key)
	if err != nil || !strings.Contains(string(body), "reject") || strings.Contains(string(body), "direct") {
		t.Fatalf("unconfirmed routes leaked: %s %v", body, err)
	}
	if err := RequestForwardRemoval(rows[0].ID); err != nil {
		t.Fatal(err)
	}
	var count int64
	c.db.Model(&database.PortForward{}).Where("removing = ?", false).Count(&count)
	if count != 2 {
		t.Fatal("removal affected sibling routes")
	}
}
func TestPortForwardWGFailureNeverUsesPublic(t *testing.T) {
	slot := 15
	r := database.PortForward{ID: "aaaaaaaaaaaaaaaa", Mode: "wireguard", Slot: &slot, EntryInstallID: "entry", PeerInstallID: "landing", EntryPort: 1443}
	target := forwardTarget{entry: database.NodePool{IPV4: "192.0.2.12"}, port: 443}
	var actions []string
	send := func(ctx context.Context, id, identity, action string, body interface{}) (json.RawMessage, error) {
		actions = append(actions, id+"/"+action)
		p := body.(wgrelay.Payload)
		if action == "wg-forward-configure" && ((id == "entry" && p.PeerEndpoint != "") || (id == "landing" && p.PeerEndpoint != target.entry.IPV4)) {
			t.Fatal("invalid reverse WG endpoints")
		}
		if action == "wg-forward-verify" {
			return nil, errors.New("no tunnel")
		}
		return json.Marshal(wgrelay.Status{PairID: r.ID, Revision: 1, PublicKey: "fake-public"})
	}
	if err := syncForward(context.Background(), r, target, send); err == nil {
		t.Fatal("broken tunnel accepted")
	}
	got := strings.Join(actions, ",")
	if len(actions) != 5 || strings.Contains(got, "public") || strings.Contains(got, "activate") {
		t.Fatalf("unexpected commands %s", got)
	}
}

func TestPortForwardEntryPortConflictAndDisjointWGPortPool(t *testing.T) {
	c, _ := newWGTest(t)
	prevDB := database.DB
	database.DB = c.db
	t.Cleanup(func() { database.DB = prevDB })
	if err := c.db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}

	var a, b database.NodePool
	c.db.First(&a, "uuid = ?", "entry")
	c.db.First(&b, "uuid = ?", "landing")
	b.Links = a.Links
	b.LinkPorts = a.LinkPorts
	if err := c.db.Save(&b).Error; err != nil {
		t.Fatal(err)
	}

	// Entry node already has REALITY on port 8443 -> must reject conflicting forward port 8443.
	if err := CreateForward(ForwardRequest{EntryUUID: "entry", PeerUUID: "landing", EntryPort: 8443, Mode: "wireguard", Protocol: "reality"}); err == nil {
		t.Fatal("expected entry port conflict with existing REALITY protocol port 8443")
	}

	// Non-conflicting port 18443 succeeds and allocates a WG UDP port outside WGPair's 20000..59999 pool.
	if err := CreateForward(ForwardRequest{EntryUUID: "entry", PeerUUID: "landing", EntryPort: 18443, Mode: "wireguard", Protocol: "reality"}); err != nil {
		t.Fatalf("unexpected error on free port: %v", err)
	}
	var row database.PortForward
	if err := c.db.First(&row, "entry_port = ?", 18443).Error; err != nil {
		t.Fatal(err)
	}
	if row.Revision != 1 || row.Slot == nil {
		t.Fatalf("unexpected initial revision/slot: %+v", row)
	}
	aPayload, bPayload := forwardPayloads(row, forwardTarget{entry: a, port: 8443})
	if aPayload.ListenPort < 60000 || aPayload.ListenPort > 65535 || bPayload.ListenPort != aPayload.ListenPort {
		t.Fatalf("PortForward WG UDP port %d overlaps WGPair 20000..59999 pool", aPayload.ListenPort)
	}
}

func TestPortForwardFastPathRenewalAndDynamicRevisionSelfHeal(t *testing.T) {
	c, _ := newWGTest(t)
	prevDB := database.DB
	database.DB = c.db
	t.Cleanup(func() { database.DB = prevDB })
	if err := c.db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}

	slot := 7
	r := database.PortForward{
		ID:             "1122334455667788",
		EntryUUID:      "entry",
		PeerUUID:       "landing",
		EntryPort:      18444,
		Mode:           "wireguard",
		Protocol:       "reality",
		Revision:       1,
		Slot:           &slot,
		EntryInstallID: "aaaaaaaaaaaa",
		PeerInstallID:  "bbbbbbbbbbbb",
	}
	target := forwardTarget{entry: database.NodePool{IPV4: "198.51.100.1"}, port: 8443}

	// 1. Fast-path renewal when already active executes only verify + activate (2 RPCs instead of 6).
	var fastCalls []string
	fastSend := func(ctx context.Context, id, identity, action string, body interface{}) (json.RawMessage, error) {
		fastCalls = append(fastCalls, id+"/"+action)
		return json.Marshal(wgrelay.Status{PairID: r.ID, Revision: 1, Phase: "active", ProxyListening: true, TargetTCPVerified: true})
	}
	if _, err := syncForwardWithFastPath(context.Background(), r, target, fastSend, true); err != nil {
		t.Fatalf("fast-path renewal failed: %v", err)
	}
	if got := strings.Join(fastCalls, ","); got != "aaaaaaaaaaaa/wg-forward-verify,aaaaaaaaaaaa/wg-forward-activate" {
		t.Fatalf("expected 2-step fast-path renewal, got %s", got)
	}

	// 2. If fast-path reports agent restarted ("prepared first"), automatically falls back to full 6-step setup.
	var fallbackCalls []string
	firstVerify := true
	fallbackSend := func(ctx context.Context, id, identity, action string, body interface{}) (json.RawMessage, error) {
		fallbackCalls = append(fallbackCalls, id+"/"+action)
		if firstVerify && action == "wg-forward-verify" {
			firstVerify = false
			return nil, errors.New("relay pair must be prepared first")
		}
		return json.Marshal(wgrelay.Status{PairID: r.ID, Revision: 1, Phase: "active", PublicKey: "fake-pub", ProxyListening: true, TargetTCPVerified: true})
	}
	if _, err := syncForwardWithFastPath(context.Background(), r, target, fallbackSend, true); err != nil {
		t.Fatalf("fallback after agent restart failed: %v", err)
	}
	if len(fallbackCalls) != 7 {
		t.Fatalf("expected 1 failed verify + 6 full setup calls, got %d: %v", len(fallbackCalls), fallbackCalls)
	}

	// 3. Revision bump detection matches wrapped cause errors so failed routes self-heal.
	wrapped := &forwardCmdError{action: "prepare", cause: errors.New("relay requires a newer prepare revision")}
	if !forwardNeedsRevisionBump(wrapped) {
		t.Fatal("forwardNeedsRevisionBump failed to unwrap cause error")
	}
}

func TestPortForwardLandingQuotaWaitsForCredentialResetAndWithdrawsHealth(t *testing.T) {
	oldLog := logger.Log
	if logger.Log == nil {
		logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c, _ := newWGTest(t)
	prevDB := database.DB
	database.DB = c.db
	trafficThresholdMu.Lock()
	oldCache := trafficThresholdCache
	trafficThresholdCache = make(map[string]*trafficThresholdRuntimeConfig)
	trafficThresholdMu.Unlock()
	t.Cleanup(func() {
		logger.Log = oldLog
		database.DB = prevDB
		trafficThresholdMu.Lock()
		trafficThresholdCache = oldCache
		trafficThresholdMu.Unlock()
	})
	if err := c.db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}

	var a, b database.NodePool
	c.db.First(&a, "uuid = ?", "entry")
	c.db.First(&b, "uuid = ?", "landing")
	b.Links = a.Links
	b.LinkPorts = a.LinkPorts
	b.TrafficLimit = 100
	b.TrafficThresholdEnabled = true
	b.TrafficThresholdPercent = 80
	b.TrafficUp = 75
	if err := c.db.Save(&b).Error; err != nil {
		t.Fatal(err)
	}

	if err := CreateForward(ForwardRequest{EntryUUID: "entry", PeerUUID: "landing", EntryPort: 18445, Mode: "public", Protocol: "reality"}); err != nil {
		t.Fatalf("CreateForward: %v", err)
	}
	var pf database.PortForward
	c.db.First(&pf, "entry_port = ?", 18445)
	t.Cleanup(func() { forwardHealth.Delete(pf.ID) })

	// Seed healthy observation before quota breach.
	forwardHealth.Store(pf.ID, forwardObservation{
		at:          time.Now(),
		confirmedAt: time.Now(),
		link:        "fake-hash",
		activeRev:   1,
	})

	if !PortForwardNodeInUse("landing") {
		t.Fatal("expected PortForwardNodeInUse(landing) == true")
	}

	// Trigger quota threshold on landing: withdraw health immediately, keep reset pending while the landing is offline.
	if err := c.db.Model(&b).Update("traffic_up", 95).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := forwardNodes(c.db, pf); err == nil {
		t.Fatal("route still eligible after exceeding quota, before enforcement")
	}
	if !CheckAndHandleNodeTrafficThreshold(&b, 95, "test-pf-quota") {
		t.Fatal("expected threshold reached")
	}
	var updated database.NodePool
	c.db.First(&updated, "uuid = ?", "landing")
	if !updated.TrafficThresholdReached || !updated.TrafficThresholdActionPending {
		t.Fatalf("expected reached=true pending=true for PortForward node, got reached=%v pending=%v",
			updated.TrafficThresholdReached, updated.TrafficThresholdActionPending)
	}
	v, ok := forwardHealth.Load(pf.ID)
	if !ok || v.(forwardObservation).link != "" {
		t.Fatalf("expected forwardHealth link cleared on quota breach, got %+v", v)
	}
}

func TestQuotaSharedLandingWithInactiveRoutes(t *testing.T) {
	db, r := auditRelay(t, "wireguard")
	defer forgetForwardStops(r.ID)
	old := database.PortForward{ID: "inactive", EntryUUID: "b", PeerUUID: r.PeerUUID, EntryPort: r.EntryPort, Mode: "public", Protocol: r.Protocol}
	must23(t, db.Create(&old).Error)
	must23(t, db.Model(&old).Update("enabled", false).Error)
	auditBreach(t)
	var n database.NodePool
	must23(t, db.First(&n, "uuid = ?", r.PeerUUID).Error)
	if !n.TrafficThresholdReached || !n.TrafficThresholdActionPending || n.ThresholdCommandID != "" {
		t.Fatal("offline landing reset must remain pending despite inactive sibling")
	}
	var stopped, untouched database.PortForward
	must23(t, db.First(&stopped, "id = ?", r.ID).Error)
	must23(t, db.First(&untouched, "id = ?", old.ID).Error)
	if stopped.Revision != r.Revision+2 || untouched.Revision != old.Revision {
		t.Fatal("expected only the enabled route to receive a stop")
	}
}

func TestPortForwardFlexibleRolesAndAllTCPProtocols(t *testing.T) {
	c, _ := newWGTest(t)
	prevDB := database.DB
	database.DB = c.db
	t.Cleanup(func() { database.DB = prevDB })
	if err := c.db.AutoMigrate(&database.PortForward{}, &database.ForwardGroup{}); err != nil {
		t.Fatal(err)
	}

	vmessWS := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"orig-vmess","add":"198.51.100.3","port":"20001","id":"11111111-1111-4111-8111-111111111111","aid":"0","net":"ws","type":"none","host":"ws.example.com","path":"/ws","tls":"tls","sni":"ws.example.com"}`))
	vmessQUIC := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"orig-quic","add":"198.51.100.3","port":"20002","id":"11111111-1111-4111-8111-111111111111","aid":"0","net":"quic","type":"none","tls":"tls"}`))

	directB := database.NodePool{
		UUID:        "direct-b",
		InstallID:   "dddddddddddd",
		Name:        "Direct-B",
		RoutingType: 1,
		IPV4:        "198.51.100.3",
		Links: map[string]string{
			"reality":    "vless://11111111-1111-4111-8111-111111111111@198.51.100.3:8443?security=reality&type=tcp&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234#raw",
			"trojan":     "trojan://secretpass@198.51.100.3:9443?sni=example.com&allowInsecure=1#raw",
			"ss":         "ss://2022-blake3-aes-128-gcm:c2VjcmV0a2V5MTIzNDU2@198.51.100.3:10443#raw",
			"vmess_ws":   vmessWS,
			"anytls":     "anytls://anypass@198.51.100.3:11443?security=tls&sni=example.com&type=tcp#raw",
			"socks5":     "socks5://user:pass@198.51.100.3:12443#raw",
			"hy2":        "hysteria2://hy2pass@198.51.100.3:13443?sni=example.com#raw",
			"tuic":       "tuic://11111111-1111-4111-8111-111111111111:tuicpass@198.51.100.3:14443#raw",
			"vmess_quic": vmessQUIC,
		},
		DisabledLinks: []string{"socks5"},
	}
	if err := c.db.Create(&directB).Error; err != nil {
		t.Fatal(err)
	}
	if err := c.db.Create(&database.AgentIdentity{
		NodeUUID: directB.UUID, InstallID: directB.InstallID, Bound: true, SecretHash: strings.Repeat("d", 64),
	}).Error; err != nil {
		t.Fatal(err)
	}

	// ForwardableProtocols exposes enabled TCP protocols and excludes UDP-only / disabled ones.
	gotProtos := ForwardableProtocols(directB)
	wantProtos := []string{"anytls", "reality", "ss", "trojan", "vmess_ws"}
	if strings.Join(gotProtos, ",") != strings.Join(wantProtos, ",") {
		t.Fatalf("ForwardableProtocols = %v, want %v", gotProtos, wantProtos)
	}

	// Direct (routing_type=1) -> Direct (routing_type=1) is allowed across all TCP protocols.
	for i, proto := range []string{"trojan", "ss", "vmess_ws", "anytls"} {
		port := 19000 + i
		if err := CreateForward(ForwardRequest{
			EntryUUID: "entry", PeerUUID: "direct-b", EntryPort: port, Mode: "wireguard", Protocol: proto,
		}); err != nil {
			t.Fatalf("CreateForward(%s) on routing_type=1 peer failed: %v", proto, err)
		}
		var row database.PortForward
		if err := c.db.First(&row, "entry_port = ?", port).Error; err != nil {
			t.Fatal(err)
		}
		target, err := forwardNodes(c.db, row)
		if err != nil {
			t.Fatalf("forwardNodes(%s): %v", proto, err)
		}
		rewritten := forwardedLink(target, row)
		parsed := ParseLinkToClashNode(rewritten, "")
		if parsed == nil || parsed.Server != target.entry.IPV4 || parsed.Port != port {
			t.Fatalf("ParseLinkToClashNode(%s) = %+v from %q", proto, parsed, rewritten)
		}
		ddnsLink, err := groupUnifiedDDNSLink(directB, database.ForwardGroup{
			Name: "DDNS-" + proto, Protocol: proto, DDNSDomain: "relay.example.org", EntryPort: port,
		})
		if err != nil {
			t.Fatalf("groupUnifiedDDNSLink(%s): %v", proto, err)
		}
		parsedDDNS := ParseLinkToClashNode(ddnsLink, "")
		if parsedDDNS == nil || parsedDDNS.Server != "relay.example.org" || parsedDDNS.Port != port || parsedDDNS.Name != "DDNS-"+proto {
			t.Fatalf("ParseLinkToClashNode(DDNS %s) = %+v from %q", proto, parsedDDNS, ddnsLink)
		}
	}

	// Landing (routing_type=2) -> Direct (routing_type=1) is also allowed (decoupled grouping).
	if err := CreateForward(ForwardRequest{
		EntryUUID: "landing", PeerUUID: "direct-b", EntryPort: 19100, Mode: "wireguard", Protocol: "trojan",
	}); err != nil {
		t.Fatalf("CreateForward(routing_type=2 -> routing_type=1) failed: %v", err)
	}

	// Self-loop, disabled protocol, and UDP-only protocols remain rejected.
	for _, bad := range []ForwardRequest{
		{EntryUUID: "direct-b", PeerUUID: "direct-b", EntryPort: 19200, Mode: "wireguard", Protocol: "trojan"},
		{EntryUUID: "entry", PeerUUID: "direct-b", EntryPort: 19201, Mode: "wireguard", Protocol: "socks5"},
		{EntryUUID: "entry", PeerUUID: "direct-b", EntryPort: 19202, Mode: "wireguard", Protocol: "hy2"},
		{EntryUUID: "entry", PeerUUID: "direct-b", EntryPort: 19203, Mode: "wireguard", Protocol: "tuic"},
		{EntryUUID: "entry", PeerUUID: "direct-b", EntryPort: 19204, Mode: "wireguard", Protocol: "vmess_quic"},
	} {
		if err := CreateForward(bad); err == nil {
			t.Fatalf("expected rejection for %+v", bad)
		}
	}
}
