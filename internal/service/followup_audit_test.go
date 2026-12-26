package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"nhooyr.io/websocket"

	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
	"wirearc/internal/logger"
)

func TestFollowupPublicForwardQuotaRecovery(t *testing.T) {
	t.Run("new stop", func(t *testing.T) { testPublicQuotaRecovery(t, false) })
	t.Run("legacy stop", func(t *testing.T) { testPublicQuotaRecovery(t, true) })
}

func testPublicQuotaRecovery(t *testing.T, legacy bool) {
	h := identityTestDB(t)
	secret := enrollTestAgent(t)
	db := database.DB
	if err := db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "node-a").Update("ipv4", "198.51.100.1").Error; err != nil {
		t.Fatal(err)
	}
	landing := database.NodePool{UUID: "target", Name: "landing", InstallID: "cccccccccccc", IPV4: "198.51.100.3", RoutingType: 2, Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.3:443?security=reality"}}
	if err := db.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(ForwardRequest{EntryUUID: "node-a", PeerUUID: landing.UUID, EntryPort: 20117, Mode: "public", Protocol: "reality"}); err != nil {
		t.Fatal(err)
	}
	var r database.PortForward
	if err := db.First(&r).Error; err != nil {
		t.Fatal(err)
	}
	defer forwardHealth.Delete(r.ID)
	if err := db.Model(&r).Update("entry_removed", false).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ready := make(chan struct{})
	finished := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		defer close(finished)
		sess, e := authenticateAgentRequest(req)
		if e != nil {
			w.WriteHeader(401)
			return
		}
		c, e := websocket.Accept(w, req, nil)
		if e != nil {
			return
		}
		defer c.CloseNow()
		h.agentMu.Lock()
		h.agentConns[r.EntryInstallID] = c
		h.agentSessions[c] = sess
		h.agentMu.Unlock()
		close(ready)
		for {
			_, data, e := c.Read(req.Context())
			if e != nil {
				return
			}
			var reply AgentCommandResult
			if json.Unmarshal(data, &reply) == nil {
				h.acceptAgentResult(c, r.EntryInstallID, reply)
			}
		}
	}))
	defer srv.Close()
	headers := requestAgent(r.EntryInstallID, secret, true).Header
	headers.Set(AgentCapabilityHeader, WGRelayCapability+",vless-forward-v1")
	client, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client(), HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { client.CloseNow(); <-finished }()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("agent did not connect")
	}
	if !forwardAgentReady(r.EntryInstallID, r.EntryIdentity) {
		t.Fatal("not ready")
	}
	var routes wgrelay.PublicForwards
	stopped := make(chan uint64, 1)
	replies := make(chan string, 8)
	go func() {
		var fence uint64
		for {
			_, raw, e := client.Read(ctx)
			if e != nil {
				return
			}
			var cmd struct {
				Action  string          `json:"action"`
				ID      string          `json:"command_id"`
				Payload json.RawMessage `json:"payload"`
			}
			if json.Unmarshal(raw, &cmd) != nil {
				return
			}
			var p wgrelay.Payload
			json.Unmarshal(cmd.Payload, &p)
			result := AgentCommandResult{CommandID: cmd.ID, Type: "result", Status: "ok"}
			// The actual agent handles stop and rejected revisions. Simulate a healthy
			// connection for a newer revision so no external network is contacted.
			remove := cmd.Action == "wg-forward-stop"
			if remove || p.Revision <= fence {
				status, e := routes.Apply(ctx, cmd.Payload, remove)
				if e != nil {
					result.Status = "error"
					result.Message = e.Error()
				} else {
					result.Data, _ = json.Marshal(status)
					if remove {
						fence = p.Revision
					}
				}
			} else {
				result.Data, _ = json.Marshal(wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "active", ProxyListening: true, TargetTCPVerified: true})
			}
			data, _ := json.Marshal(result)
			if client.Write(ctx, websocket.MessageText, data) != nil {
				return
			}
			if remove {
				stopped <- fence
			} else {
				replies <- result.Message
			}
		}
	}()
	if err := db.Model(&landing).Update("traffic_threshold_reached", true).Error; err != nil {
		t.Fatal(err)
	}
	TriggerPortForwardQuotaStop(landing.UUID)
	select {
	case rev := <-stopped:
		if rev != r.Revision+1 {
			t.Fatalf("unexpected stop revision %d", rev)
		}
		var current database.PortForward
		if err := db.First(&current).Error; err != nil || current.Revision <= rev {
			t.Fatalf("no recovery revision reserved: %d, %v", current.Revision, err)
		}
		if legacy {
			// Simulate an upgrade with the database still behind the agent.
			ref := wgrelay.Payload{PairID: r.ID, Revision: r.Revision}
			if _, err := forwardCommand(ctx, sendBoundCommand, r.EntryInstallID, r.EntryIdentity, "stop", ref); !errors.Is(err, wgrelay.ErrStaleRevision) {
				t.Fatalf("public stop lost the revision rejection: %v", err)
			}
			if err := db.Model(&current).Update("revision", r.Revision).Error; err != nil {
				t.Fatal(err)
			}
		}
	case <-ctx.Done():
		t.Fatal("no stop")
	}
	if err := db.Model(&landing).Update("traffic_threshold_reached", false).Error; err != nil {
		t.Fatal(err)
	}
	attempts := 1
	if legacy {
		attempts = 3
	}
	for i := 0; i < attempts; i++ {
		var row database.PortForward
		if err := db.First(&row).Error; err != nil {
			t.Fatal(err)
		}
		runForward(ctx, row)
		select {
		case msg := <-replies:
			t.Logf("renewal %d revision %d reply %q", i, row.Revision, msg)
		case <-ctx.Done():
			t.Fatal("no renewal")
		}
		if v, ok := forwardHealth.Load(row.ID); ok && v.(forwardObservation).fresh(time.Now()) {
			return
		}
	}
	t.Error("route did not recover after quota reset")
}

func TestFollowupDDNSSnapshot(t *testing.T) {
	g, r, mock := failoverFixture(t)
	mock.fail = true
	var ran bool
	db := database.DB
	// Pause provider generation after it has read the group, then fail a switch.
	if err := db.Callback().Query().After("gorm:query").Register("audit:overlap", func(q *gorm.DB) {
		if ran || q.Statement.Table != "forward_groups" {
			return
		}
		if _, ok := q.Statement.Dest.(*[]database.ForwardGroup); !ok {
			return
		}
		ran = true
		if err := ForceSwitchForwardGroup(context.Background(), g.ID, r[1].ID); err == nil {
			t.Fatal("expected DNS failure")
		}
	}); err != nil {
		t.Fatal(err)
	}
	body, err := ForwardProvider(managedGroupKey(g.ID))
	if err != nil || !ran {
		t.Fatal("hook", err)
	}
	latest := readFailoverGroup(t, g.ID)
	if latest.DDNSSyncedSpec != "" || latest.LastDDNSError == "" {
		t.Fatal("expected withdrawn confirmation")
	}
	if strings.Contains(string(body), g.DDNSDomain) {
		t.Error("overlapping subscription published domain despite withdrawn confirmation")
	}
	fresh, err := ForwardProvider(managedGroupKey(g.ID))
	if err != nil || !strings.Contains(string(fresh), "reject") {
		t.Fatal("expected fresh request to reject", err)
	}
}

func TestFollowupTunnelDomainConflict(t *testing.T) {
	db := forwardMatrix(t)
	node := database.NodePool{UUID: "tunnel", InstallID: "tttttttttttt", Name: "tunnel", TunnelEnabled: true, TunnelDomain: "abc123.example.org", Links: map[string]string{"vmess_wst": "fixture"}}
	if e := db.Create(&node).Error; e != nil {
		t.Fatal(e)
	}
	domain := resolveNodeAccelerateHost(node, "vmess_wst", node.IPV4)
	if domain != "abc123-vmess-wst.example.org" {
		t.Fatal(domain)
	}
	_, err := CreateForwardGroup(ForwardGroupRequest{Name: "test", PeerUUID: "x", Protocol: "reality", EntryPort: 20000, DDNSEnabled: true, DDNSDomain: domain, DDNSProvider: "cloudflare", DDNSKeySecret: "fixture"})
	if err == nil {
		t.Error("accepted the tunnel protocol hostname for DDNS")
	}
}

func TestFollowupLegacyTime(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	reported := time.Now()
	legacy := dayStartLocal(reported).Format(time.RFC3339)
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_up": 70, "traffic_limit": 100, "traffic_threshold_percent": 80, "traffic_threshold_enabled": true, "traffic_update_at": legacy}).Error; err != nil {
		t.Fatal(err)
	}
	CheckAndHandleNodeTrafficThresholdRealtime("aaaaaaaaaaaa", 90, 0)
	if err := SaveNodeTrafficTotalsBatch([]TrafficBatchItem{{InstallID: "aaaaaaaaaaaa", TXBytes: 90}}, reported.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var n database.NodePool
	if e := c.db.First(&n, "uuid = ?", "entry").Error; e != nil {
		t.Fatal(e)
	}
	if n.TrafficUp != 90 || !n.TrafficThresholdReached {
		t.Errorf("old time=%v up=%d reached=%v", n.TrafficUpdateAt, n.TrafficUp, n.TrafficThresholdReached)
	}
}

func TestFollowupBlockedPending(t *testing.T) {
	c, _, p := setupQuotaTestEnv(t)
	if e := c.db.Model(&database.NodePool{}).Where("uuid in ?", []string{"entry", "landing"}).Updates(map[string]any{"traffic_limit": 100, "traffic_threshold_percent": 80, "traffic_threshold_enabled": true}).Error; e != nil {
		t.Fatal(e)
	}
	CheckAndHandleNodeTrafficThresholdRealtime("aaaaaaaaaaaa", 90, 0)
	wgSteps(t, c, p.ID, 5)
	row := wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Phase != "blocked" {
		t.Fatal(row.Status, row.Phase)
	}
	CheckAndHandleNodeTrafficThresholdRealtime("bbbbbbbbbbbb", 90, 0)
	wgSteps(t, c, p.ID, 5)
	var n database.NodePool
	if e := c.db.First(&n, "uuid = ?", "landing").Error; e != nil {
		t.Fatal(e)
	}
	cfg := getOrLoadTrafficThresholdConfig(n.InstallID)
	if !n.TrafficThresholdReached || n.TrafficThresholdActionPending || cfg == nil || !cfg.Reached || cfg.ActionPending {
		t.Error("second endpoint must remain stopped with no pending action in storage and cache")
	}
	if after := wgStored(t, c, p.ID); after.Status != "disabled" || after.Phase != "blocked" || after.AutoRecover || after.RestoreDirect {
		t.Error("second breach must not restore a blocked pair")
	}
}

// Reproduce the threshold update and cache reload used by apiUpdateOfflineNotifySetting.
// A public forward only needs the entry agent, so the landing may have no live reports.
func TestFollowupLowerLandingThreshold(t *testing.T) {
	g, routes, _ := failoverFixture(t)
	db := database.DB
	if err := db.AutoMigrate(&database.WGPair{}, &database.WGPairNode{}); err != nil {
		t.Fatal(err)
	}
	oldLog := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = oldLog })
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", g.PeerUUID).Updates(map[string]any{"traffic_limit": 100, "traffic_up": 90, "traffic_threshold_enabled": true, "traffic_threshold_percent": 95}).Error; err != nil {
		t.Fatal(err)
	}
	if len(managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g)) != 1 {
		t.Fatal("expected healthy initial subscription")
	}
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", g.PeerUUID).Update("traffic_threshold_percent", 80).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := forwardNodes(db, routes[0]); err == nil {
		t.Fatal("renewal allowed during quota edit")
	}
	ReconcileNodeTrafficThresholdAfterConfigChange(g.PeerUUID)
	var landing database.NodePool
	if e := db.First(&landing, "uuid = ?", g.PeerUUID).Error; e != nil {
		t.Fatal(e)
	}
	UpdateNodeTrafficThresholdConfigFromNode(landing)
	defer DeleteNodeTrafficThresholdConfig(landing.InstallID)
	old := forwardSendFn
	defer func() { forwardSendFn = old }()
	var renewals int
	forwardSendFn = func(ctx context.Context, id, hash, action string, payload any) (json.RawMessage, error) {
		if action == "wg-forward-public" {
			renewals++
		}
		p := payload.(wgrelay.Payload)
		return json.Marshal(wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "active", ProxyListening: true, TargetTCPVerified: true})
	}
	for i := 0; i < 3; i++ {
		runForward(context.Background(), routes[0])
	}
	links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g)
	// This landing is offline. Its shared direct credentials still need rotation.
	if !landing.TrafficThresholdReached || !landing.TrafficThresholdActionPending || renewals != 0 || len(links) != 0 {
		t.Errorf("landing usage 90%%, new threshold 80%%: reached=%v pending=%v renewals=%d published=%d", landing.TrafficThresholdReached, landing.TrafficThresholdActionPending, renewals, len(links))
	}
}

func TestFollowupSQLiteTrafficInstants(t *testing.T) {
	db := setupTrafficTestDB(t)
	// UTC day boundary makes the older sample look lexically newer.
	instant := time.Date(2026, 12, 19, 22, 0, 0, 123456789, time.UTC)
	n := database.NodePool{UUID: "legacy", InstallID: "legacy-time"}
	if err := db.Create(&n).Error; err != nil {
		t.Fatal(err)
	}
	for _, batch := range []bool{false, true} {
		for _, newer := range []bool{false, true} {
			zone := time.FixedZone("west", -4*3600)
			want := int64(40)
			sample := instant.Add(-time.Nanosecond)
			if newer {
				zone = time.FixedZone("east", 8*3600)
				sample = instant.Add(time.Nanosecond)
				want = 90
			}
			legacy := instant.In(zone).Format(time.RFC3339Nano)
			if err := db.Model(&n).Updates(map[string]any{"traffic_update_at": legacy, "traffic_up": 40}).Error; err != nil {
				t.Fatal(err)
			}
			if batch {
				if err := SaveNodeTrafficTotalsBatch([]TrafficBatchItem{{InstallID: n.InstallID, TXBytes: 90}}, sample); err != nil {
					t.Fatal(err)
				}
			} else if ok, err := SaveNodeTrafficTotalOnly(n.InstallID, 0, 90, sample); err != nil || ok != newer {
				t.Fatalf("newer=%v, saved=%v, error=%v", newer, ok, err)
			}
			var current database.NodePool
			if err := db.First(&current).Error; err != nil || current.TrafficUp != want {
				t.Fatalf("batch=%v newer=%v total=%d, want %d, error=%v", batch, newer, current.TrafficUp, want, err)
			}
		}
	}
}

func TestFollowupLateTunnelConflict(t *testing.T) {
	g, _, provider := failoverFixture(t)
	if err := database.DB.Model(&g).Update("ddns_domain", "edge-vless-hut.example.org").Error; err != nil {
		t.Fatal(err)
	}
	node := database.NodePool{UUID: "reserved", InstallID: "reserved-id", TunnelDomain: "EDGE.Example.ORG."}
	if err := database.DB.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	before := provider.calls
	if _, err := TestForwardGroupDDNS(context.Background(), g.ID); err == nil || provider.calls != before {
		t.Fatal("late tunnel conflict did not prevent the provider write")
	}
}

func TestFollowupQuotaEditIncludesDirtyCounters(t *testing.T) {
	c, _, p := setupQuotaTestEnv(t)
	h := GetTrafficHub()
	old := globalHubPtr.Swap(h)
	t.Cleanup(func() { globalHubPtr.Store(old) })
	h.nodes["aaaaaaaaaaaa"] = &NodeLiveState{NodeUUID: "entry", InstallID: "aaaaaaaaaaaa", Dirty: true, TotalTXBytes: 90, LastLiveAt: time.Now()}
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_limit": 100, "traffic_up": 70, "traffic_threshold_enabled": true, "traffic_threshold_percent": 80}).Error; err != nil {
		t.Fatal(err)
	}
	ReconcileNodeTrafficThresholdAfterConfigChange("entry")
	var n database.NodePool
	if err := c.db.First(&n, "uuid = ?", "entry").Error; err != nil || n.TrafficUp != 90 || !n.TrafficThresholdReached || !n.TrafficThresholdActionPending {
		t.Fatalf("unflushed sample lost: up=%d reached=%v pending=%v error=%v", n.TrafficUp, n.TrafficThresholdReached, n.TrafficThresholdActionPending, err)
	}
	if row := wgStored(t, c, p.ID); row.Status != "cleanup_pending" {
		t.Fatalf("pair status %q", row.Status)
	}
}
