package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
	"wirearc/internal/logger"
	"wirearc/internal/sharelink"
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

func TestForwardWithdrawsWGOwnedProtocols(t *testing.T) {
	c, _ := newWGTest(t)
	oldDB, oldReady := database.DB, forwardReadyCheckFn
	defer func() { database.DB = oldDB; forwardReadyCheckFn = oldReady }()
	database.DB = c.db
	forwardReadyCheckFn = func(string, string) bool { return true }
	if err := c.db.AutoMigrate(&database.PortForward{}, &database.ForwardGroup{}); err != nil {
		t.Fatal(err)
	}
	var n database.NodePool
	if err := c.db.First(&n, "uuid = ?", "landing").Error; err != nil {
		t.Fatal(err)
	}
	n.Links["ss"] = sharelink.Shadowsocks("aes-256-gcm", "testdata-only", "198.51.100.2", 443, "fixture")
	if err := c.db.Save(&n).Error; err != nil {
		t.Fatal(err)
	}
	var groups []database.ForwardGroup
	for i, spec := range []struct{ entry, peer, protocol string }{{"entry", "landing", "ss"}, {"landing", "entry", "reality"}} {
		branch := CanvasChange{PeerUUID: spec.peer, Port: 18871 + i, Protocol: spec.protocol, Entries: []CanvasEntry{{UUID: spec.entry, Mode: "wireguard"}}}
		_, err := ApplyCanvas(CanvasRequest{Name: "mock", Changes: []CanvasChange{branch}})
		if err != nil {
			t.Fatal(err)
		}
		var row database.PortForward
		if err := c.db.First(&row, "entry_port = ?", 18871+i).Error; err != nil {
			t.Fatal(err)
		}
		f, err := forwardNodes(c.db, row)
		if err != nil {
			t.Fatal(err)
		}
		forwardHealth.Store(row.ID, forwardObservation{at: time.Now(), confirmedAt: time.Now(), link: wgHash(forwardedLink(f, row)), specHash: forwardSpecHash(row, f), activeRev: row.Revision})
		defer forwardHealth.Delete(row.ID)
		var g database.ForwardGroup
		if err := c.db.First(&g, "id = ?", row.GroupID).Error; err != nil {
			t.Fatal(err)
		}
		if len(managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g)) != 1 {
			t.Fatal("missing initial link", spec.protocol)
		}
		groups = append(groups, g)
	}
	pair := createWG(t, c)
	for _, steps := range []int{0, 8} {
		if steps > 0 {
			wgSteps(t, c, pair.ID, steps)
		}
		for _, g := range groups {
			var node database.NodePool
			if err := c.db.First(&node, "uuid = ?", g.PeerUUID).Error; err != nil {
				t.Fatal(err)
			}
			if slices.Contains(ForwardableProtocols(node), g.Protocol) {
				t.Fatal("offered protected protocol", g.Protocol)
			}
			if _, err := groupUnifiedDDNSLink(node, g); err == nil {
				t.Fatal("published DDNS link", g.Protocol)
			}
			if len(managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g)) != 0 {
				t.Fatal("published protected subscription", g.Protocol)
			}
			payload, err := ForwardProvider(managedGroupKey(g.ID))
			if err != nil || strings.Contains(string(payload), "type: ss") || strings.Contains(string(payload), "type: vless") {
				t.Fatal("provider did not withdraw", g.Protocol, err)
			}
			var row database.PortForward
			if err := c.db.First(&row, "group_id = ?", g.ID).Error; err != nil {
				t.Fatal(err)
			}
			if err := CreateForward(ForwardRequest{EntryUUID: row.EntryUUID, PeerUUID: g.PeerUUID, Protocol: g.Protocol, Mode: "public", EntryPort: g.EntryPort + 100}); err == nil || !strings.Contains(err.Error(), "配对保护") {
				t.Fatal("standalone guard", g.Protocol, err)
			}
			branch := CanvasChange{PeerUUID: g.PeerUUID, Protocol: g.Protocol, Port: g.EntryPort + 100, Entries: []CanvasEntry{{UUID: row.EntryUUID, Mode: "wireguard"}}}
			if _, err := ApplyCanvas(CanvasRequest{Name: "protected", Changes: []CanvasChange{branch}}); err == nil || !strings.Contains(err.Error(), "配对保护") {
				t.Fatal("canvas guard", g.Protocol, err)
			}
		}
	}
}

func TestForwardReservedPortsMatchValidation(t *testing.T) {
	c, _ := newWGTest(t)
	pair := createWG(t, c)
	var entry database.NodePool
	if err := c.db.First(&entry, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	entry.Links = map[string]string{"trojan": "trojan://fixture@198.51.100.1:18444", "ss": "ss://fixture@198.51.100.1:18446"}
	entry.LinkPorts = map[string]int{"trojan": 18443, "ss": 18445}
	entry.DisabledLinks = []string{"ss"}
	for _, released := range []bool{false, true} {
		if released {
			if err := c.db.Model(&database.WGPair{}).Where("id = ?", pair.ID).Updates(map[string]any{"status": "disabled", "restore_direct": true}).Error; err != nil {
				t.Fatal(err)
			}
		}
		ports, err := ForwardReservedPorts(c.db, []database.NodePool{entry})
		if err != nil {
			t.Fatal(err)
		}
		want := []int{8443, 18443, 18444}
		if released {
			want = want[1:]
		}
		if !slices.Equal(ports[entry.UUID], want) {
			t.Fatalf("reserved ports %v, want %v", ports, want)
		}
		for _, port := range []int{8443, 18443, 18444, 18445, 18446} {
			if (entryPortConflict(c.db, entry, port) != nil) != slices.Contains(want, port) {
				t.Fatalf("inconsistent port %d", port)
			}
		}
	}
}

func TestPublicForwardPeerRejectsSpecialIPv4Ranges(t *testing.T) {
	base := database.NodePool{UUID: "land", RoutingType: 2}
	for _, bad := range []string{"100.64.0.1", "100.127.255.254", "198.18.0.1", "198.19.255.1", "240.0.0.1", "10.0.0.1", "127.0.0.1"} {
		n := base
		n.IPV4 = bad
		if publicForwardPeer(n) {
			t.Fatalf("publicForwardPeer(%s) = true, want false", bad)
		}
	}
	for _, ok := range []string{"198.51.100.2", "203.0.113.9", "1.1.1.1"} {
		n := base
		n.IPV4 = ok
		if !publicForwardPeer(n) {
			t.Fatalf("publicForwardPeer(%s) = false, want true", ok)
		}
	}
}

func TestNodeProtocolPortsParsesVMessJSON(t *testing.T) {
	vmessRaw := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"vm","add":"198.51.100.1","port":"28443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","path":"/ws"}`))
	n := database.NodePool{
		UUID:        "entry-vm",
		RoutingType: 1,
		IPV4:        "198.51.100.1",
		Links:       map[string]string{"vmess_ws": "vmess://" + vmessRaw},
	}
	ports := nodeProtocolPorts(n)
	if ports[28443] != "vmess_ws" {
		t.Fatalf("expected VMess port 28443 in nodeProtocolPorts, got %v", ports)
	}
}

func TestForwardRewritePreservesDomainSNIAndNormalizesSocks(t *testing.T) {
	vmessTLS := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"vm","add":"jp.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","tls":"tls","path":"/ws"}`))
	landing := database.NodePool{
		UUID:        "land-sni",
		RoutingType: 2,
		IPV4:        "198.51.100.2",
		Links: map[string]string{
			"trojan":    "trojan://secret@jp.example.com:443?type=tcp#JP",
			"vless_wst": "vless://11111111-1111-1111-1111-111111111111@jp.example.com:443?security=tls&type=ws&path=/ws#JP",
			"anytls":    "anytls://secret@jp.example.com:443?type=tcp#JP",
			"vmess_wst": "vmess://" + vmessTLS,
			"socks5":    "socks://user:pass@198.51.100.2:1080#JP",
		},
	}
	for _, proto := range []string{"trojan", "vless_wst", "anytls", "vmess_wst"} {
		spec, port, err := forwardingLink(landing, proto)
		if err != nil || port != 443 {
			t.Fatalf("forwardingLink(%s) err=%v port=%d", proto, err, port)
		}
		rewritten := spec.rewrite("203.0.113.10", 18443, "relay")
		parsed := ParseLinkToClashNode(rewritten, "")
		if parsed == nil || parsed.Server != "203.0.113.10" || parsed.Port != 18443 {
			t.Fatalf("ParseLinkToClashNode(%s) = %+v from %q", proto, parsed, rewritten)
		}
		sni := parsed.SNI
		if sni == "" {
			sni = parsed.ServerName
		}
		if sni != "jp.example.com" {
			t.Fatalf("%s lost original domain SNI: got %q (parsed=%+v, link=%q)", proto, sni, parsed, rewritten)
		}
	}
	spec, port, err := forwardingLink(landing, "socks5")
	if err != nil || port != 1080 {
		t.Fatalf("forwardingLink(socks5) err=%v port=%d", err, port)
	}
	rewrittenSocks := spec.rewrite("203.0.113.10", 18444, "relay-socks")
	if !strings.HasPrefix(rewrittenSocks, "socks5://") {
		t.Fatalf("expected socks:// normalized to socks5://, got %q", rewrittenSocks)
	}
	if parsed := ParseLinkToClashNode(rewrittenSocks, ""); parsed == nil || parsed.Type != "socks5" || parsed.Port != 18444 {
		t.Fatalf("ParseLinkToClashNode(rewritten socks5) = %+v", parsed)
	}
	if parsed := ParseLinkToClashNode("socks://198.51.100.2:1080#Bare", ""); parsed == nil || parsed.Type != "socks5" || parsed.Port != 1080 {
		t.Fatalf("ParseLinkToClashNode(bare socks://) = %+v", parsed)
	}
}

func TestRunForwardPublicBumpsRevisionOnSpecChange(t *testing.T) {
	c, _ := newWGTest(t)
	prevDB := database.DB
	database.DB = c.db
	t.Cleanup(func() { database.DB = prevDB })
	if err := c.db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	var landing database.NodePool
	if err := c.db.First(&landing, "uuid = ?", "landing").Error; err != nil {
		t.Fatal(err)
	}
	landing.IPV4 = "198.51.100.2"
	landing.Links = map[string]string{
		"reality": "vless://11111111-1111-1111-1111-111111111111@198.51.100.2:443?security=reality&sni=example.com#L",
	}
	if err := c.db.Save(&landing).Error; err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(ForwardRequest{
		EntryUUID: "entry", PeerUUID: "landing", EntryPort: 19443, Mode: "public", Protocol: "reality",
	}); err != nil {
		t.Fatal(err)
	}
	var r database.PortForward
	if err := c.db.First(&r, "entry_port = ?", 19443).Error; err != nil {
		t.Fatal(err)
	}
	origReady, origSend := forwardReadyCheckFn, forwardSendFn
	t.Cleanup(func() {
		forwardReadyCheckFn = origReady
		forwardSendFn = origSend
		forwardHealth.Delete(r.ID)
	})
	forwardReadyCheckFn = func(string, string) bool { return true }
	var seenRevs []uint64
	var seenTargets []int
	forwardSendFn = func(_ context.Context, _ string, _ string, action string, payload interface{}) (json.RawMessage, error) {
		p := payload.(wgrelay.Payload)
		seenRevs = append(seenRevs, p.Revision)
		seenTargets = append(seenTargets, p.TargetPort)
		return json.Marshal(wgrelay.Status{
			PairID: p.PairID, Revision: p.Revision, Phase: "active",
			ProxyListening: true, TargetTCPVerified: true, LatencyMs: 12,
		})
	}
	runForward(t.Context(), r)
	// Mutate landing protocol port and re-run without restarting process.
	if err := c.db.First(&landing, "uuid = ?", "landing").Error; err != nil {
		t.Fatal(err)
	}
	landing.Links["reality"] = strings.Replace(landing.Links["reality"], ":443?", ":8443?", 1)
	if err := c.db.Save(&landing).Error; err != nil {
		t.Fatal(err)
	}
	if err := c.db.First(&r, "id = ?", r.ID).Error; err != nil {
		t.Fatal(err)
	}
	runForward(t.Context(), r)
	if len(seenRevs) != 2 || seenRevs[0] != 1 || seenRevs[1] != 2 || seenTargets[1] != 8443 {
		t.Fatalf("expected proactive public revision bump 1->2 for target 8443, got revs=%v targets=%v", seenRevs, seenTargets)
	}
}

func TestHidingLandingNodePreservesRelaySubscriptionsAndHidingEntryWithdraws(t *testing.T) {
	g, rs, _ := failoverFixture(t)
	// Hide the landing node ("dst") so its raw direct link does not leak in subscriptions,
	// while keeping entry nodes ("a", "b") visible.
	hideLanding := SubscriptionVisibilityConfig{
		NodeOverrides: map[string]bool{"dst": false},
	}
	rawVis, _ := json.Marshal(hideLanding.NodeOverrides)
	if err := database.DB.Create(&database.SysConfig{Key: SubNodeVisibilityKey, Value: string(rawVis)}).Error; err != nil {
		t.Fatal(err)
	}
	groups, err := forwardGroups()
	if err != nil || len(groups) != 1 {
		t.Fatalf("expected managed forward group to remain in Clash groups when only landing is hidden, got %v (%v)", groups, err)
	}
	if links := managedGroupSubscriptionLinks(hideLanding, g); len(links) != 1 {
		t.Fatalf("expected managed group relay link preserved when landing hidden, got %v", links)
	}
	if v2Links := allForwardV2RayLinks(hideLanding, nil); len(v2Links) != 1 {
		t.Fatalf("expected V2Ray forward links preserved when landing hidden, got %v", v2Links)
	}
	// Now explicitly hide BOTH entry nodes ("a" and "b"): the relay group and links must withdraw.
	hideEntries := SubscriptionVisibilityConfig{
		NodeOverrides: map[string]bool{"dst": false, rs[0].EntryUUID: false, rs[1].EntryUUID: false},
	}
	rawEntries, _ := json.Marshal(hideEntries.NodeOverrides)
	if err := database.DB.Model(&database.SysConfig{}).Where("key = ?", SubNodeVisibilityKey).Update("value", string(rawEntries)).Error; err != nil {
		t.Fatal(err)
	}
	groupsAfter, err := forwardGroups()
	if err != nil || len(groupsAfter) != 0 {
		t.Fatalf("expected forward group omitted when all entries are hidden, got %v (%v)", groupsAfter, err)
	}
	if links := managedGroupSubscriptionLinks(hideEntries, g); len(links) != 0 {
		t.Fatalf("expected 0 links when all entries are hidden, got %v", links)
	}
}
