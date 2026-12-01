package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nhooyr.io/websocket"
	"wirearc/internal/agent/singbox"
	"wirearc/internal/agent/wgrelay"
)

func TestWGCommandRequiresValidConfigBeforeInitializing(t *testing.T) {
	validToken := strings.Repeat("a", 64)
	for _, cfg := range []*Config{
		nil,
		{},
		{InstallID: "aaaaaaaaaaaa", PanelURL: "http://panel.test", WSURL: "ws://panel.test/api/callback/traffic/ws"},
		{InstallID: "aaaaaaaaaaaa", PanelURL: "https://panel.test", WSURL: "wss://panel.test/api/callback/traffic/ws"},
		{InstallID: "aaaaaaaaaaaa", AgentToken: validToken, PanelURL: "http://panel.test", WSURL: "ws://panel.test/api/callback/traffic/ws"},
		{InstallID: "aaaaaaaaaaaa", AgentToken: "short", PanelURL: "https://panel.test", WSURL: "wss://panel.test/api/callback/traffic/ws"},
	} {
		rt := &Runtime{cfg: cfg}
		var results []CommandResult
		rt.handleCommand(ServerCommand{Action: "wg-prepare", Payload: json.RawMessage(`{}`)}, func(r CommandResult) { results = append(results, r) })
		if len(results) != 1 || results[0].Status != "error" {
			t.Fatalf("unexpected results for %+v: %#v", cfg, results)
		}
		if rt.wgManager != nil || rt.singboxMgr != nil {
			t.Fatal("unsafe command initialized services")
		}
	}

	// Bound Agent with valid 64-hex token and matching HTTPS/WSS URLs passes the config gate.
	rt := &Runtime{cfg: &Config{InstallID: "aaaaaaaaaaaa", AgentToken: validToken, PanelURL: "https://panel.test", WSURL: "wss://panel.test/api/callback/traffic/ws"}}
	var boundResults []CommandResult
	rt.handleCommand(ServerCommand{Action: "wg-v2-status", Payload: json.RawMessage(`{}`)}, func(r CommandResult) { boundResults = append(boundResults, r) })
	if len(boundResults) != 1 || boundResults[0].Status != "error" || boundResults[0].Message != "WG REALITY→SS 操作失败；保持阻断，请检查阶段状态及双端配置" {
		t.Fatalf("bound agent config gate rejected valid HTTPS/WSS credentials: %#v", boundResults)
	}
}

func TestReporterRejectsUnboundWGCommandsOverWS(t *testing.T) {
	dispatched := make(chan ServerCommand, 1)
	replyCh := make(chan CommandResult, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-WireArc-Capabilities") != "" {
			t.Errorf("unbound agent advertised WG capabilities: %q", r.Header.Get("X-WireArc-Capabilities"))
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"wirearc-agent"}})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		cmdBytes, _ := json.Marshal(ServerCommand{
			Type:      "command",
			CommandID: "wg-unbound-test-1",
			Action:    "wg-v2-guard",
			Payload:   json.RawMessage(`{"pair_id":"0123456789abcdef","revision":1}`),
		})
		if err := conn.Write(ctx, websocket.MessageText, cmdBytes); err != nil {
			return
		}
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var res CommandResult
		if json.Unmarshal(data, &res) == nil {
			replyCh <- res
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	rep := NewReporter(&Config{
		InstallID: "aaaaaaaaaaaa",
		PanelURL:  srv.URL,
		WSURL:     wsURL,
		// AgentToken empty: must NOT execute wg-* commands.
	})
	rep.SetCommandHandler(func(cmd ServerCommand, reply func(CommandResult)) {
		dispatched <- cmd
		reply(CommandResult{Type: "result", Status: "ok"})
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rep.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer rep.Close()

	select {
	case res := <-replyCh:
		if res.Status != "error" || res.CommandID != "wg-unbound-test-1" {
			t.Fatalf("expected error reply for unbound WG command, got: %#v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for error reply")
	}
	select {
	case cmd := <-dispatched:
		t.Fatalf("unbound WG command should not reach CommandHandler: %#v", cmd)
	default:
	}
}

type fakeLeaseTimer struct {
	mu       sync.Mutex
	deadline time.Time
	fn       func()
	stopped  bool
	fired    bool
}

func (t *fakeLeaseTimer) Stop() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped || t.fired {
		return false
	}
	t.stopped = true
	return true
}

func (t *fakeLeaseTimer) fireIfActive() bool {
	t.mu.Lock()
	if t.stopped || t.fired {
		t.mu.Unlock()
		return false
	}
	t.fired = true
	fn := t.fn
	t.mu.Unlock()
	fn()
	return true
}

type fakeLeaseClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeLeaseTimer
}

func newFakeLeaseClock(start time.Time) *fakeLeaseClock {
	return &fakeLeaseClock{now: start}
}

func (c *fakeLeaseClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeLeaseClock) AfterFunc(d time.Duration, fn func()) wgLeaseTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	tm := &fakeLeaseTimer{deadline: c.now.Add(d), fn: fn}
	c.timers = append(c.timers, tm)
	return tm
}

func (c *fakeLeaseClock) Advance(d time.Duration) int {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	due := make([]*fakeLeaseTimer, 0)
	for _, tm := range c.timers {
		tm.mu.Lock()
		if !tm.stopped && !tm.fired && !tm.deadline.After(now) {
			due = append(due, tm)
		}
		tm.mu.Unlock()
	}
	c.mu.Unlock()

	fired := 0
	for _, tm := range due {
		if tm.fireIfActive() {
			fired++
		}
	}
	return fired
}

type fakeWGRelay struct {
	mu           sync.Mutex
	statusPhase  string
	statusRev    uint64
	verifyErr    error
	device       string
	server       string
	port         int
	verifyCalled int
}

func (f *fakeWGRelay) Execute(_ context.Context, action string, raw json.RawMessage) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var req struct {
		PairID   string `json:"pair_id"`
		Revision uint64 `json:"revision"`
	}
	_ = json.Unmarshal(raw, &req)
	switch action {
	case "wg-verify":
		f.verifyCalled++
		if f.verifyErr != nil {
			return nil, f.verifyErr
		}
		return json.Marshal(wgrelay.Status{PairID: req.PairID, Revision: req.Revision, Role: "entry", Phase: "verified", TargetTCPVerified: true})
	case "wg-status":
		rev := f.statusRev
		if rev == 0 {
			rev = req.Revision
		}
		return json.Marshal(wgrelay.Status{PairID: req.PairID, Revision: rev, Role: "entry", Phase: f.statusPhase})
	default:
		return json.Marshal(wgrelay.Status{PairID: req.PairID, Revision: req.Revision, Role: "entry", Phase: "ok"})
	}
}

func (f *fakeWGRelay) RouteTarget(_ string, _ uint64) (string, string, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.device, f.server, f.port, nil
}

func (f *fakeWGRelay) Close() error { return nil }

func newWGV2TestRuntime(t *testing.T) (*Runtime, *fakeLeaseClock, *fakeWGRelay, string) {
	t.Helper()
	dir := t.TempDir()
	failCheckFile := filepath.Join(dir, "fail-check")
	fakeBin := filepath.Join(dir, "fake-sing-box")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"check\" ]; then\n" +
		"  if [ -f \"" + failCheckFile + "\" ]; then exit 3; fi\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"run\" ]; then\n" +
		"  trap 'exit 0' TERM INT\n" +
		"  while true; do sleep 1; done\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	cm := singbox.NewConfigManagerWithPaths(filepath.Join(dir, "config.json"), filepath.Join(dir, "protocols.json"), dir)
	cm.Protocols.SetEnabled(singbox.ProtoReality, true)
	cm.Protocols.Reality = singbox.RealityConfig{
		Port:       8443,
		UUID:       "11111111-2222-4333-8444-555555555555",
		PrivateKey: "priv-key",
		PublicKey:  "pub-key",
		SNI:        "example.com",
		ShortID:    "aabb",
	}
	cm.Protocols.SetEnabled(singbox.ProtoSS, true)
	cm.Protocols.SS = singbox.SSConfig{Port: 443, Method: "aes-128-gcm", Password: "ss-secret-password"}

	mgr := singbox.NewManagerWithConfig(cm, singbox.NewInstaller(fakeBin))
	mgr.SetRuntimePaths(filepath.Join(dir, "singbox.log"), filepath.Join(dir, "singbox.pid"))
	t.Cleanup(func() { _ = mgr.Stop() })

	clk := newFakeLeaseClock(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	relay := &fakeWGRelay{statusPhase: "configured", device: "wg-test0", server: "10.202.0.2", port: 443}
	rt := &Runtime{
		cfg: &Config{
			InstallID:  "aaaaaaaaaaaa",
			AgentToken: strings.Repeat("a", 64),
			PanelURL:   "https://panel.test",
			WSURL:      "wss://panel.test/api/callback/traffic/ws",
		},
		singboxMgr: mgr,
		wgManager:  relay,
		nowFn:      clk.Now,
		afterFunc:  clk.AfterFunc,
	}
	return rt, clk, relay, failCheckFile
}

func activateWGV2Revision(t *testing.T, rt *Runtime, pairID string, rev uint64) {
	t.Helper()
	ctx := context.Background()
	guardRaw, _ := json.Marshal(wgV2Request{PairID: pairID, Revision: rev})
	if _, err := rt.executeWGV2(ctx, ServerCommand{Action: "wg-v2-guard", Payload: guardRaw}); err != nil {
		t.Fatalf("wg-v2-guard rev %d: %v", rev, err)
	}
	digest := rt.singboxMgr.GetConfigManager().RealityConfigDigest()
	routeRaw, _ := json.Marshal(wgV2Request{
		PairID:                pairID,
		Revision:              rev,
		Method:                "aes-128-gcm",
		Password:              "landing-secret",
		Port:                  443,
		SSDigest:              "ss-digest-1",
		ExpectedRealityDigest: digest,
	})
	if _, err := rt.executeWGV2(ctx, ServerCommand{Action: "wg-v2-route", Payload: routeRaw}); err != nil {
		t.Fatalf("wg-v2-route rev %d: %v", rev, err)
	}
}

func TestWGV2StaleCommandPreservesActiveLeaseAndFencesAtDeadline(t *testing.T) {
	rt, clk, _, _ := newWGV2TestRuntime(t)
	const pairID = "0123456789abcdef"
	activateWGV2Revision(t, rt, pairID, 5)

	cm := rt.singboxMgr.GetConfigManager()
	origDeadline := rt.wgLeaseDeadline
	origGen := rt.wgLeaseGeneration
	if origDeadline.IsZero() || !cm.WGRouteAuthorized(pairID, 5) {
		t.Fatalf("expected active revision 5 with lease deadline, got deadline=%v", origDeadline)
	}

	// Deliver stale revision N-1 commands (guard, block, direct) AND mismatched pair_id.
	for _, tc := range []struct {
		action string
		pair   string
		rev    uint64
	}{
		{action: "wg-v2-guard", pair: pairID, rev: 4},
		{action: "wg-v2-block", pair: pairID, rev: 4},
		{action: "wg-v2-direct", pair: pairID, rev: 4},
		{action: "wg-v2-guard", pair: "fedcba9876543210", rev: 99},
		{action: "wg-v2-block", pair: "fedcba9876543210", rev: 99},
		{action: "wg-v2-direct", pair: "fedcba9876543210", rev: 99},
	} {
		raw, _ := json.Marshal(wgV2Request{PairID: tc.pair, Revision: tc.rev})
		if _, err := rt.executeWGV2(context.Background(), ServerCommand{Action: tc.action, Payload: raw}); err == nil {
			t.Fatalf("expected stale/mismatched %s (pair=%s rev=%d) to fail", tc.action, tc.pair, tc.rev)
		}
	}

	// Route, authorization, and lease timer must remain completely intact.
	route, err := cm.GetWGRoute()
	if err != nil || route == nil || route.Mode != "active" || route.Revision != 5 {
		t.Fatalf("stale commands mutated active route: %+v err=%v", route, err)
	}
	if !cm.WGRouteAuthorized(pairID, 5) {
		t.Fatal("stale commands revoked active route authorization")
	}
	if !rt.wgLeaseDeadline.Equal(origDeadline) || rt.wgLeaseGeneration != origGen || rt.wgRouteLease == nil {
		t.Fatalf("stale commands modified lease timer: deadline=%v gen=%d", rt.wgLeaseDeadline, rt.wgLeaseGeneration)
	}

	// Simulate panel disconnect and advance clock up to just before deadline: still active.
	if fired := clk.Advance(wgRouteLeaseDuration - time.Second); fired != 0 {
		t.Fatalf("timer fired prematurely: %d", fired)
	}
	if route, _ := cm.GetWGRoute(); route == nil || route.Mode != "active" {
		t.Fatalf("route fenced before deadline: %+v", route)
	}

	// Advance clock to original revision 5 deadline: entry MUST enter blocked/reject (or stop).
	if fired := clk.Advance(time.Second); fired != 1 {
		t.Fatalf("expected active revision 5 lease timer to fire once at deadline, fired=%d", fired)
	}
	route, err = cm.GetWGRoute()
	if err != nil || route == nil || route.Mode != "blocked" {
		t.Fatalf("expected entry to fence into blocked mode at revision 5 deadline, got %+v err=%v", route, err)
	}
	if cm.WGRouteAuthorized(pairID, 5) {
		t.Fatal("route remained authorized after lease expiry")
	}
}

func TestWGV2DirectIncompleteCleanupPreservesActiveLease(t *testing.T) {
	rt, clk, relay, _ := newWGV2TestRuntime(t)
	const pairID = "0123456789abcdef"
	activateWGV2Revision(t, rt, pairID, 5)

	// wg-status reports cleanup is NOT yet removed; wg-v2-direct must fail WITHOUT canceling lease.
	relay.statusPhase = "configured"
	raw, _ := json.Marshal(wgV2Request{PairID: pairID, Revision: 5})
	if _, err := rt.executeWGV2(context.Background(), ServerCommand{Action: "wg-v2-direct", Payload: raw}); err == nil {
		t.Fatal("expected wg-v2-direct to fail while wg-status is not removed")
	}
	if rt.wgRouteLease == nil || rt.wgLeaseDeadline.IsZero() {
		t.Fatal("failed wg-v2-direct cleared active lease")
	}
	if fired := clk.Advance(wgRouteLeaseDuration); fired != 1 {
		t.Fatalf("expected original lease timer to fire after failed wg-v2-direct, fired=%d", fired)
	}
	route, _ := rt.singboxMgr.GetConfigManager().GetWGRoute()
	if route == nil || route.Mode != "blocked" {
		t.Fatalf("expected lease expiry to fence entry into blocked mode, got %+v", route)
	}
}

func TestWGV2SameRevisionIdempotencyAndOldTimerCannotFenceNewRevision(t *testing.T) {
	rt, clk, relay, _ := newWGV2TestRuntime(t)
	const pairID = "0123456789abcdef"
	ctx := context.Background()

	// 1. Same-revision wg-v2-guard is idempotent.
	guard5, _ := json.Marshal(wgV2Request{PairID: pairID, Revision: 5})
	for i := 0; i < 2; i++ {
		if _, err := rt.executeWGV2(ctx, ServerCommand{Action: "wg-v2-guard", Payload: guard5}); err != nil {
			t.Fatalf("guard rev 5 attempt %d failed: %v", i+1, err)
		}
	}

	// 2. Same-revision wg-v2-route is idempotent and keeps route active.
	digest := rt.singboxMgr.GetConfigManager().RealityConfigDigest()
	route5, _ := json.Marshal(wgV2Request{
		PairID: pairID, Revision: 5, Method: "aes-128-gcm", Password: "landing-secret",
		Port: 443, SSDigest: "ss-digest-1", ExpectedRealityDigest: digest,
	})
	for i := 0; i < 2; i++ {
		if _, err := rt.executeWGV2(ctx, ServerCommand{Action: "wg-v2-route", Payload: route5}); err != nil {
			t.Fatalf("route rev 5 attempt %d failed: %v", i+1, err)
		}
	}

	// Capture revision 5's timer callback before legitimately activating revision 6.
	clk.mu.Lock()
	staleRev5Callback := clk.timers[len(clk.timers)-1].fn
	clk.mu.Unlock()

	activateWGV2Revision(t, rt, pairID, 6)

	// Simulate an already-queued old rev 5 timer callback running late: must NOT fence rev 6!
	staleRev5Callback()
	cm := rt.singboxMgr.GetConfigManager()
	route, err := cm.GetWGRoute()
	if err != nil || route == nil || route.Mode != "active" || route.Revision != 6 || !cm.WGRouteAuthorized(pairID, 6) {
		t.Fatalf("old revision 5 timer fenced active revision 6: route=%+v err=%v", route, err)
	}

	// 3. Same-revision wg-v2-block and wg-v2-direct are idempotent.
	block6, _ := json.Marshal(wgV2Request{PairID: pairID, Revision: 6})
	for i := 0; i < 2; i++ {
		if _, err := rt.executeWGV2(ctx, ServerCommand{Action: "wg-v2-block", Payload: block6}); err != nil {
			t.Fatalf("block rev 6 attempt %d failed: %v", i+1, err)
		}
	}
	relay.statusPhase = "removed"
	direct6, _ := json.Marshal(wgV2Request{PairID: pairID, Revision: 6})
	for i := 0; i < 2; i++ {
		if _, err := rt.executeWGV2(ctx, ServerCommand{Action: "wg-v2-direct", Payload: direct6}); err != nil {
			t.Fatalf("direct rev 6 attempt %d failed: %v", i+1, err)
		}
	}
}

func TestWGV2MidFlightApplyFailureStopsForwarding(t *testing.T) {
	rt, _, _, failCheckFile := newWGV2TestRuntime(t)
	const pairID = "0123456789abcdef"
	activateWGV2Revision(t, rt, pairID, 5)
	if !rt.singboxMgr.Status().Running {
		t.Fatal("expected fake sing-box to be running while active")
	}

	// Inject check failure so applying a valid rev 6 block fails mid-flight.
	if err := os.WriteFile(failCheckFile, []byte("fail"), 0600); err != nil {
		t.Fatal(err)
	}
	block6, _ := json.Marshal(wgV2Request{PairID: pairID, Revision: 6})
	if _, err := rt.executeWGV2(context.Background(), ServerCommand{Action: "wg-v2-block", Payload: block6}); err == nil {
		t.Fatal("expected wg-v2-block to fail when sing-box check fails")
	}

	// Must not leave active forwarding running without protection: either blocked or stopped.
	cm := rt.singboxMgr.GetConfigManager()
	route, _ := cm.GetWGRoute()
	running := rt.singboxMgr.Status().Running
	if running && (route == nil || route.Mode != "blocked" || cm.WGRouteAuthorized(pairID, 6)) {
		t.Fatalf("mid-flight failure left entry running unprotected: running=%v route=%+v", running, route)
	}
}
