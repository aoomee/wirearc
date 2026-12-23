package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"nhooyr.io/websocket"
	"wirearc/internal/database"
	"wirearc/internal/logger"
)

func TestWGCheckActiveResolvesHandshakeDeadlock(t *testing.T) {
	c, f := newWGTest(t)
	p := createWG(t, c)
	wgSteps(t, c, p.ID, 8)
	if row := wgStored(t, c, p.ID); row.Status != "active" {
		t.Fatalf("expected active pair, got %s", row.Status)
	}

	// Simulate overnight idle state: landing's latest-handshakes > 3m so first landing wg-verify
	// returns ErrProbeTimeout, and succeeds ONLY after entry executes wg-verify to trigger handshake.
	var mu sync.Mutex
	var calls []string
	entryTriggeredHandshake := false
	baseSend := f.send
	c.send = func(ctx context.Context, id, action string, v interface{}) (json.RawMessage, error) {
		mu.Lock()
		calls = append(calls, id+":"+action)
		triggered := entryTriggeredHandshake
		if id == "aaaaaaaaaaaa" && action == "wg-verify" {
			entryTriggeredHandshake = true
		}
		mu.Unlock()
		if id == "bbbbbbbbbbbb" && action == "wg-verify" && !triggered {
			return nil, fmt.Errorf("landing handshake stale: %w", errWGTransient)
		}
		return baseSend(ctx, id, action, v)
	}

	if err := c.step(context.Background(), p.ID); err != nil {
		t.Fatalf("checkActive step failed: %v", err)
	}
	row := wgStored(t, c, p.ID)
	if row.Status != "active" || row.RetryCount != 0 {
		t.Fatalf("expected handshake deadlock recovery to keep pair active with retry=0, got status=%s retry=%d err=%s", row.Status, row.RetryCount, row.Error)
	}
	want := []string{
		"bbbbbbbbbbbb:wg-v2-ss",
		"bbbbbbbbbbbb:wg-verify",
		"aaaaaaaaaaaa:wg-verify",
		"bbbbbbbbbbbb:wg-verify",
		"aaaaaaaaaaaa:wg-v2-status",
	}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("unexpected probe sequence:\n got: %v\nwant: %v", calls, want)
	}
}

func TestWGAutoRecoverAfterTransientFailureButNotOnRevocationOrQuota(t *testing.T) {
	c, f := newWGTest(t)
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }

	p := createWG(t, c)
	wgSteps(t, c, p.ID, 8)
	if row := wgStored(t, c, p.ID); row.Status != "active" {
		t.Fatalf("expected active, got %s", row.Status)
	}

	// 1. Transient outage exhausts wgActiveGraceBudget -> cleanup_pending with AutoRecover=true.
	f.offline["bbbbbbbbbbbb"] = true
	if err := c.step(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(wgActiveGraceBudget + 5*time.Second)
	if err := c.step(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	row := wgStored(t, c, p.ID)
	if row.Status != "cleanup_pending" || !row.AutoRecover {
		t.Fatalf("expected cleanup_pending with AutoRecover=true after transient timeout, got status=%s auto_recover=%v", row.Status, row.AutoRecover)
	}

	// 2. Peer comes back online -> finishes safe cleanup (block_a -> remove_a -> remove_b) into blocked+AutoRecover,
	//    then once backoff elapses, automatically re-provisions back to active!
	f.offline["bbbbbbbbbbbb"] = false
	wgSteps(t, c, p.ID, 3)
	row = wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Phase != "blocked" || !row.AutoRecover {
		t.Fatalf("expected disabled/blocked with AutoRecover=true after cleanup, got status=%s phase=%s auto_recover=%v", row.Status, row.Phase, row.AutoRecover)
	}
	now = now.Add(20 * time.Second)
	wgSteps(t, c, p.ID, 9)
	row = wgStored(t, c, p.ID)
	if row.Status != "active" || row.AutoRecover {
		t.Fatalf("expected pair to auto-recover back to active, got status=%s auto_recover=%v err=%s", row.Status, row.AutoRecover, row.Error)
	}

	// 3. Revocation must NEVER set AutoRecover and must NEVER auto-recover.
	if err := c.db.Model(&database.AgentIdentity{}).Where("node_uuid = ?", "landing").Updates(map[string]interface{}{"bound": false, "secret_hash": ""}).Error; err != nil {
		t.Fatal(err)
	}
	if err := c.step(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	row = wgStored(t, c, p.ID)
	if row.Status != "cleanup_pending" || row.AutoRecover {
		t.Fatalf("revoked pair must enter cleanup_pending with AutoRecover=false, got status=%s auto_recover=%v", row.Status, row.AutoRecover)
	}
	// Complete cleanup after rebind, then verify step() does NOT auto-recover without explicit admin confirmation.
	if err := c.db.Model(&database.AgentIdentity{}).Where("node_uuid = ?", "landing").Updates(map[string]interface{}{"bound": true, "secret_hash": strings.Repeat("b", 64)}).Error; err != nil {
		t.Fatal(err)
	}
	wgSteps(t, c, p.ID, 3)
	now = now.Add(5 * time.Minute)
	if err := c.step(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	row = wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Phase != "blocked" || row.AutoRecover {
		t.Fatalf("revoked pair auto-recovered without admin confirmation: status=%s phase=%s auto_recover=%v", row.Status, row.Phase, row.AutoRecover)
	}
}

func TestHandleNodeOnlineDoesNotMutateWGInUseNode(t *testing.T) {
	oldLog := logger.Log
	if logger.Log == nil {
		logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	t.Cleanup(func() { logger.Log = oldLog })

	c, _ := newWGTest(t)
	oldDB, oldWG := database.DB, wgDefault
	database.DB = c.db
	wgDefault = c
	t.Cleanup(func() { database.DB = oldDB; wgDefault = oldWG })

	p := createWG(t, c)
	wgSteps(t, c, p.ID, 8)

	var before database.NodePool
	if err := c.db.First(&before, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}

	hub := &TrafficHub{}
	payloadBytes, _ := json.Marshal(wsNodeOnlinePayload{
		IPv4:     "203.0.113.99",
		Links:    map[string]string{"reality": "vless://mutated@203.0.113.99:8443"},
		AgentVer: "v9.9.9",
	})
	hub.handleNodeOnline(wsMessage{
		Type:      "node_online",
		InstallID: "aaaaaaaaaaaa",
		Payload:   payloadBytes,
	}, "203.0.113.99")

	var after database.NodePool
	if err := c.db.First(&after, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	if after.IPV4 != before.IPV4 {
		t.Fatalf("handleNodeOnline mutated WG-in-use node IPv4: before=%s after=%s", before.IPV4, after.IPV4)
	}
	if after.Links["reality"] != before.Links["reality"] {
		t.Fatalf("handleNodeOnline mutated WG-in-use node Links: before=%s after=%s", before.Links["reality"], after.Links["reality"])
	}
	if after.AgentVersion != "v9.9.9" {
		t.Fatalf("expected non-WG metadata AgentVersion to still update, got %q", after.AgentVersion)
	}
}

func setupQuotaTestEnv(t *testing.T) (*wgPairCoordinator, *wgFake, WGPairDTO) {
	t.Helper()
	oldLog := logger.Log
	if logger.Log == nil {
		logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c, f := newWGTest(t)
	must23(t, c.db.AutoMigrate(&database.PortForward{}))
	oldDB, oldWG := database.DB, wgDefault
	database.DB = c.db
	wgDefault = c
	hubOnce.Do(func() { globalHub = &TrafficHub{} })
	oldHub := globalHub
	globalHub = &TrafficHub{
		nodes:         map[string]*NodeLiveState{},
		idCache:       map[string]string{},
		subscribers:   map[string]map[chan FrontendPushMsg]struct{}{},
		agentConns:    map[string]*websocket.Conn{},
		agentSessions: map[*websocket.Conn]agentSession{},
		cmdResults:    map[string]chan AgentCommandResult{},
		cmdOwners:     map[string]commandOwner{},
		cmdLogs:       map[string]*CommandLog{},
	}
	trafficThresholdMu.Lock()
	oldCache := trafficThresholdCache
	trafficThresholdCache = make(map[string]*trafficThresholdRuntimeConfig)
	trafficThresholdMu.Unlock()
	t.Cleanup(func() {
		logger.Log = oldLog
		globalHub = oldHub
		database.DB = oldDB
		wgDefault = oldWG
		trafficThresholdMu.Lock()
		trafficThresholdCache = oldCache
		trafficThresholdMu.Unlock()
	})

	p := createWG(t, c)
	wgSteps(t, c, p.ID, 8)
	if row := wgStored(t, c, p.ID); row.Status != "active" {
		t.Fatalf("expected active pair, got %s", row.Status)
	}
	return c, f, p
}

func assertPairExcludedFromSubscriptions(t *testing.T, msg string) {
	t.Helper()
	yaml1, err := GenerateRawNodesYAML(1, false)
	if err != nil {
		t.Fatalf("%s: GenerateRawNodesYAML(1): %v", msg, err)
	}
	if strings.Contains(yaml1, "198.51.100.1") {
		t.Fatalf("%s: Clash raw direct subscription still includes quota-exceeded WG pair:\n%s", msg, yaml1)
	}
	v2, err := GenerateV2RaySubBase64(false)
	if err != nil {
		t.Fatalf("%s: GenerateV2RaySubBase64: %v", msg, err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(v2))
	if strings.Contains(string(decoded), "198.51.100.1") {
		t.Fatalf("%s: V2Ray/Shadowrocket subscription still includes quota-exceeded WG pair:\n%s", msg, string(decoded))
	}
}

func TestTrafficThresholdBlocksWGPairEntryExceeds(t *testing.T) {
	c, f, p := setupQuotaTestEnv(t)

	// Configure threshold on Entry A (100 bytes limit, 80% threshold).
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]interface{}{
		"traffic_limit":             100,
		"traffic_threshold_enabled": true,
		"traffic_threshold_percent": 80,
		"traffic_up":                50,
		"traffic_down":              40,
	}).Error; err != nil {
		t.Fatal(err)
	}
	var entry database.NodePool
	if err := c.db.First(&entry, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}

	if !CheckAndHandleNodeTrafficThreshold(&entry, 90, "test-entry-exceeds") {
		t.Fatal("expected threshold reached for entry A")
	}

	// 1. Immediately persisted and excluded from Clash + V2Ray subscriptions BEFORE cleanup completes.
	var persisted database.NodePool
	c.db.First(&persisted, "uuid = ?", "entry")
	if !persisted.TrafficThresholdReached || !persisted.TrafficThresholdActionPending {
		t.Fatalf("expected persisted reached=true pending=true, got %+v", persisted)
	}
	assertPairExcludedFromSubscriptions(t, "entry A exceeded before cleanup")

	// 2. Pair transitioned into safe cleanup (never sent reset-links).
	row := wgStored(t, c, p.ID)
	if row.Status != "cleanup_pending" || row.Phase != "block_a" || row.AutoRecover {
		t.Fatalf("expected WG pair cleanup_pending/block_a after A quota breach, got status=%s phase=%s auto_recover=%v", row.Status, row.Phase, row.AutoRecover)
	}

	// 3. Complete WG coordinator cleanup -> clears TrafficThresholdActionPending while keeping Reached=true.
	wgSteps(t, c, p.ID, 5)
	row = wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Phase != "blocked" || row.Enabled {
		t.Fatalf("expected WG pair disabled/blocked after cleanup, got status=%s phase=%s enabled=%v (%s)", row.Status, row.Phase, row.Enabled, row.Error)
	}
	c.db.First(&persisted, "uuid = ?", "entry")
	if !persisted.TrafficThresholdReached || persisted.TrafficThresholdActionPending {
		t.Fatalf("expected reached=true pending=false after WG cleanup, got reached=%v pending=%v", persisted.TrafficThresholdReached, persisted.TrafficThresholdActionPending)
	}
	for _, call := range f.calls {
		if strings.Contains(call, "reset-links") {
			t.Fatalf("WG pair node must never receive reset-links, saw %s", call)
		}
	}
	assertPairExcludedFromSubscriptions(t, "entry A exceeded after cleanup")
}

func TestTrafficThresholdBlocksWGPairLandingExceeds(t *testing.T) {
	c, f, p := setupQuotaTestEnv(t)

	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "landing").Updates(map[string]interface{}{
		"traffic_limit":             100,
		"traffic_threshold_enabled": true,
		"traffic_threshold_percent": 80,
		"traffic_up":                90,
		"traffic_down":              0,
	}).Error; err != nil {
		t.Fatal(err)
	}
	var landing database.NodePool
	if err := c.db.First(&landing, "uuid = ?", "landing").Error; err != nil {
		t.Fatal(err)
	}

	if !CheckAndHandleNodeTrafficThreshold(&landing, 90, "test-landing-exceeds") {
		t.Fatal("expected threshold reached for landing B")
	}
	assertPairExcludedFromSubscriptions(t, "landing B exceeded")

	row := wgStored(t, c, p.ID)
	if row.Status != "cleanup_pending" || row.Phase != "block_a" || row.AutoRecover {
		t.Fatalf("expected WG pair cleanup_pending/block_a after B quota breach, got status=%s phase=%s auto_recover=%v", row.Status, row.Phase, row.AutoRecover)
	}
	wgSteps(t, c, p.ID, 5)
	row = wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Phase != "blocked" || row.Enabled {
		t.Fatalf("expected disabled/blocked after B quota cleanup, got status=%s phase=%s enabled=%v", row.Status, row.Phase, row.Enabled)
	}
	var persisted database.NodePool
	c.db.First(&persisted, "uuid = ?", "landing")
	if !persisted.TrafficThresholdReached || persisted.TrafficThresholdActionPending {
		t.Fatalf("expected landing reached=true pending=false, got reached=%v pending=%v", persisted.TrafficThresholdReached, persisted.TrafficThresholdActionPending)
	}
	for _, call := range f.calls {
		if strings.Contains(call, "reset-links") {
			t.Fatalf("WG landing node must never receive reset-links, saw %s", call)
		}
	}
	assertPairExcludedFromSubscriptions(t, "landing B exceeded after cleanup")
}

func TestTrafficThresholdBlocksWGPairWhenEntryOfflineThenConverges(t *testing.T) {
	c, f, p := setupQuotaTestEnv(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }

	// Entry A goes offline when quota is exceeded.
	f.offline["aaaaaaaaaaaa"] = true
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]interface{}{
		"traffic_limit":             100,
		"traffic_threshold_enabled": true,
		"traffic_threshold_percent": 80,
		"traffic_up":                100,
	}).Error; err != nil {
		t.Fatal(err)
	}
	var entry database.NodePool
	c.db.First(&entry, "uuid = ?", "entry")

	if !CheckAndHandleNodeTrafficThreshold(&entry, 100, "test-offline-a") {
		t.Fatal("expected threshold reached")
	}

	// Subscriptions exclude pair immediately even though A is offline.
	assertPairExcludedFromSubscriptions(t, "entry A offline at quota breach")

	// Stepping while A is offline keeps pending state intact and does not lose cleanup intent.
	wgSteps(t, c, p.ID, 2)
	var persisted database.NodePool
	c.db.First(&persisted, "uuid = ?", "entry")
	if !persisted.TrafficThresholdReached || !persisted.TrafficThresholdActionPending {
		t.Fatalf("expected reached=true pending=true while A offline, got reached=%v pending=%v", persisted.TrafficThresholdReached, persisted.TrafficThresholdActionPending)
	}
	if row := wgStored(t, c, p.ID); row.Status == "active" || row.Status == "disabled" {
		t.Fatalf("expected pending cleanup while A offline, got %s", row.Status)
	}

	// Repeated quota reports while A is offline remain idempotent and keep pending state.
	if !CheckAndHandleNodeTrafficThreshold(&persisted, 120, "test-repeat-offline") {
		t.Fatal("expected repeated report to remain reached")
	}

	// Entry A comes back online and backoff elapses -> retries converge cleanup to disabled and clear pending flag.
	f.offline["aaaaaaaaaaaa"] = false
	now = now.Add(2 * time.Minute)
	wgSteps(t, c, p.ID, 6)
	row := wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Phase != "blocked" || row.Enabled {
		t.Fatalf("expected convergence to disabled/blocked when A returns online, got status=%s phase=%s enabled=%v (%s)", row.Status, row.Phase, row.Enabled, row.Error)
	}
	c.db.First(&persisted, "uuid = ?", "entry")
	if !persisted.TrafficThresholdReached || persisted.TrafficThresholdActionPending {
		t.Fatalf("expected reached=true pending=false after convergence, got reached=%v pending=%v", persisted.TrafficThresholdReached, persisted.TrafficThresholdActionPending)
	}
}

func TestTrafficThresholdRepeatedReportsAndCycleResetDoesNotAutoRestoreWG(t *testing.T) {
	c, _, p := setupQuotaTestEnv(t)

	lastMonth := time.Date(2026, 11, 1, 0, 0, 0, 0, time.Local)
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]interface{}{
		"traffic_limit":             100,
		"traffic_threshold_enabled": true,
		"traffic_threshold_percent": 80,
		"traffic_up":                95,
		"traffic_reset_mode":        TrafficResetModeCalendarMonth,
		"traffic_reset_at":          &lastMonth,
	}).Error; err != nil {
		t.Fatal(err)
	}
	var entry database.NodePool
	c.db.First(&entry, "uuid = ?", "entry")

	CheckAndHandleNodeTrafficThreshold(&entry, 95, "first-report")
	wgSteps(t, c, p.ID, 5)
	if row := wgStored(t, c, p.ID); row.Status != "disabled" {
		t.Fatalf("expected disabled after first breach, got %s", row.Status)
	}

	// Repeated report after cleanup finished: stays reached=true, pending=false, pair disabled.
	c.db.First(&entry, "uuid = ?", "entry")
	CheckAndHandleNodeTrafficThreshold(&entry, 105, "repeat-report")
	c.db.First(&entry, "uuid = ?", "entry")
	if !entry.TrafficThresholdReached || entry.TrafficThresholdActionPending {
		t.Fatalf("repeated report mutated settled state: reached=%v pending=%v", entry.TrafficThresholdReached, entry.TrafficThresholdActionPending)
	}

	// Traffic cycle reset clears threshold flags, but MUST NOT auto-restore old WG authorization!
	handleTrafficAutoResetTick(time.Date(2026, 12, 1, 0, 5, 0, 0, time.Local))

	c.db.First(&entry, "uuid = ?", "entry")
	if entry.TrafficThresholdReached || entry.TrafficThresholdActionPending || entry.TrafficUp != 0 || entry.TrafficDown != 0 {
		t.Fatalf("cycle reset did not clear traffic/threshold flags: up=%d down=%d reached=%v pending=%v", entry.TrafficUp, entry.TrafficDown, entry.TrafficThresholdReached, entry.TrafficThresholdActionPending)
	}
	row := wgStored(t, c, p.ID)
	if row.Status != "disabled" || row.Enabled || row.AutoRecover {
		t.Fatalf("cycle reset must NOT auto-restore WG pair: status=%s enabled=%v auto_recover=%v", row.Status, row.Enabled, row.AutoRecover)
	}
}

func TestTrafficThresholdOrdinaryNodeStillUsesResetLinks(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)

	ordinary := database.NodePool{
		UUID:                    "ordinary-node",
		InstallID:               "cccccccccccc",
		Name:                    "Ordinary",
		RoutingType:             1,
		IPV4:                    "198.51.100.33",
		Links:                   map[string]string{"reality": "vless://22222222-2222-4333-8444-555555555555@198.51.100.33:8443?security=reality#Ordinary"},
		TrafficLimit:            100,
		TrafficThresholdEnabled: true,
		TrafficThresholdPercent: 80,
		TrafficUp:               90,
	}
	if err := c.db.Create(&ordinary).Error; err != nil {
		t.Fatal(err)
	}

	// Connect a mock WS agent for ordinary node so FireCommandToNode("cccccccccccc", "reset-links", ...) succeeds.
	receivedAction := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var cmd AgentCommand
		if json.Unmarshal(data, &cmd) == nil {
			receivedAction <- cmd.Action
		}
	}))
	defer srv.Close()

	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.Dial(dialCtx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial mock ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	hubOnce.Do(func() { globalHub = &TrafficHub{} })
	oldHub := globalHub
	h := &TrafficHub{
		agentConns:    map[string]*websocket.Conn{"cccccccccccc": conn},
		agentSessions: map[*websocket.Conn]agentSession{conn: {installID: "cccccccccccc"}},
		cmdResults:    map[string]chan AgentCommandResult{},
		cmdOwners:     map[string]commandOwner{},
		cmdLogs:       map[string]*CommandLog{},
	}
	globalHub = h
	t.Cleanup(func() { globalHub = oldHub })

	if !CheckAndHandleNodeTrafficThreshold(&ordinary, 90, "test-ordinary") {
		t.Fatal("expected threshold reached for ordinary node")
	}

	select {
	case action := <-receivedAction:
		if action != "reset-links" {
			t.Fatalf("expected reset-links for ordinary node, got %q", action)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reset-links command on ordinary node")
	}

	var persisted database.NodePool
	c.db.First(&persisted, "uuid = ?", ordinary.UUID)
	if !persisted.TrafficThresholdReached || !persisted.TrafficThresholdActionPending || persisted.ThresholdCommandID == "" {
		t.Fatalf("expected reached=true pending=true until reset-links succeeds, got reached=%v pending=%v", persisted.TrafficThresholdReached, persisted.TrafficThresholdActionPending)
	}
}
