package service

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"nhooyr.io/websocket"
	"wirearc/internal/database"
	"wirearc/internal/ddns"
	"wirearc/internal/logger"
)

func TestChooseForwardCandidateAllEightStrategies(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	oldSwitch := now.Add(-10 * time.Minute)
	recentSwitch := now.Add(-10 * time.Second)

	cA := ForwardCandidate{RouteID: "rA", EntryName: "A", EntryIP: "198.51.100.1", Priority: 10, Weight: 1, Healthy: true, LatencyMs: 45, ActiveConns: 12, HasTrafficLimit: true, TrafficLimit: 100 << 30, TrafficUsed: 85 << 30, TrafficRemaining: 15 << 30, UsedPercent: 85, DaysUntilReset: 16}
	cB := ForwardCandidate{RouteID: "rB", EntryName: "B", EntryIP: "198.51.100.2", Priority: 20, Weight: 3, Healthy: true, LatencyMs: 20, ActiveConns: 3, HasTrafficLimit: true, TrafficLimit: 100 << 30, TrafficUsed: 20 << 30, TrafficRemaining: 80 << 30, UsedPercent: 20, DaysUntilReset: 3}
	cC := ForwardCandidate{RouteID: "rC", EntryName: "C-Unknown", EntryIP: "198.51.100.3", Priority: 30, Weight: 1, Healthy: true, LatencyMs: 80, ActiveConns: 0, HasTrafficLimit: false, DaysUntilReset: -1}

	// 1. Failover: immediate switch when active is down (bypasses cooldown), switchback respects flag.
	gFail := database.ForwardGroup{Strategy: ForwardStrategyFailover, Switchback: true, CooldownSec: 120, ActiveRouteID: "rA", LastSwitchAt: &recentSwitch}
	downA := cA
	downA.Healthy = false
	d, _ := ChooseForwardCandidate(gFail, []ForwardCandidate{downA, cB}, now, 0)
	if !d.Switched || d.Selected == nil || d.Selected.RouteID != "rB" {
		t.Fatalf("failover did not bypass cooldown when active failed: %+v", d)
	}
	// When A recovers with Switchback=false, stay on B.
	gNoBack := database.ForwardGroup{Strategy: ForwardStrategyFailover, Switchback: false, CooldownSec: 120, ActiveRouteID: "rB", LastSwitchAt: &oldSwitch}
	d, _ = ChooseForwardCandidate(gNoBack, []ForwardCandidate{cA, cB}, now, 0)
	if d.Switched || d.Selected.RouteID != "rB" {
		t.Fatalf("switchback=false unexpectedly switched back: %+v", d)
	}
	// When Switchback=true and past cooldown, switch back to A.
	gBack := gNoBack
	gBack.Switchback = true
	d, _ = ChooseForwardCandidate(gBack, []ForwardCandidate{cA, cB}, now, 0)
	if !d.Switched || d.Selected.RouteID != "rA" {
		t.Fatalf("switchback=true did not switch back to A: %+v", d)
	}

	// 2. Lowest latency: switches from 45ms -> 20ms (diff 25ms > 15ms and > 15%), resists tiny 5ms diff.
	gLat := database.ForwardGroup{Strategy: ForwardStrategyLowestLatency, CooldownSec: 120, ActiveRouteID: "rA", LastSwitchAt: &oldSwitch}
	d, _ = ChooseForwardCandidate(gLat, []ForwardCandidate{cA, cB}, now, 0)
	if !d.Switched || d.Selected.RouteID != "rB" {
		t.Fatalf("lowest_latency should switch A(45ms)->B(20ms): %+v", d)
	}
	closeB := cB
	closeB.LatencyMs = 40
	d, _ = ChooseForwardCandidate(gLat, []ForwardCandidate{cA, closeB}, now, 0)
	if d.Switched {
		t.Fatalf("lowest_latency flapped on 5ms difference: %+v", d)
	}

	// 3. Remaining traffic: picks B (80 GiB remaining) over A (15 GiB) and C (unknown).
	gRem := database.ForwardGroup{Strategy: ForwardStrategyRemainingTraffic, CooldownSec: 120, ActiveRouteID: "rA", LastSwitchAt: &oldSwitch}
	d, _ = ChooseForwardCandidate(gRem, []ForwardCandidate{cA, cB, cC}, now, 0)
	if !d.Switched || d.Selected.RouteID != "rB" {
		t.Fatalf("remaining_traffic should pick B (80GiB), got %+v", d)
	}

	// 4. Reset cycle: picks B (3 days until reset) ahead of A (16 days until reset) and C (-1).
	gCycle := database.ForwardGroup{Strategy: ForwardStrategyResetCycle, CooldownSec: 120, ActiveRouteID: "rA", LastSwitchAt: &oldSwitch}
	d, _ = ChooseForwardCandidate(gCycle, []ForwardCandidate{cA, cB, cC}, now, 0)
	if !d.Switched || d.Selected.RouteID != "rB" {
		t.Fatalf("reset_cycle should pick earliest expiring quota B(3d), got %+v", d)
	}

	// 5. Quota relay: A is at 85% >= 80% threshold -> relays immediately to B even inside cooldown!
	gRelay := database.ForwardGroup{Strategy: ForwardStrategyQuotaRelay, QuotaRelayPercent: 80, CooldownSec: 120, ActiveRouteID: "rA", LastSwitchAt: &recentSwitch}
	d, _ = ChooseForwardCandidate(gRelay, []ForwardCandidate{cA, cB, cC}, now, 0)
	if !d.Switched || d.Selected.RouteID != "rB" {
		t.Fatalf("quota_relay should relay immediately at 85%%>=80%%, got %+v", d)
	}

	// 6. Least conn: picks C (0 conns) / B (3 conns) over A (12 conns).
	gConn := database.ForwardGroup{Strategy: ForwardStrategyLeastConn, CooldownSec: 120, ActiveRouteID: "rA", LastSwitchAt: &oldSwitch}
	d, _ = ChooseForwardCandidate(gConn, []ForwardCandidate{cA, cB}, now, 0)
	if !d.Switched || d.Selected.RouteID != "rB" {
		t.Fatalf("least_conn should pick B(3) over A(12), got %+v", d)
	}

	// 7 & 8. Round-robin & Weighted rotate when past cooldown.
	gRR := database.ForwardGroup{Strategy: ForwardStrategyRoundRobin, CooldownSec: 60, ActiveRouteID: "rA", LastSwitchAt: &oldSwitch}
	d, cur := ChooseForwardCandidate(gRR, []ForwardCandidate{cA, cB}, now, 1)
	if !d.Switched || d.Selected.RouteID != "rB" || cur != 0 {
		t.Fatalf("round_robin unexpected: d=%+v cur=%d", d, cur)
	}
	gW := database.ForwardGroup{Strategy: ForwardStrategyWeighted, CooldownSec: 60, ActiveRouteID: "rA", LastSwitchAt: &oldSwitch}
	d, _ = ChooseForwardCandidate(gW, []ForwardCandidate{cA, cB}, now, 0)
	if !d.Switched || d.Selected.RouteID != "rB" {
		t.Fatalf("weighted should pick weight=3 candidate B first, got %+v", d)
	}
}

type fakeDDNSProvider struct {
	mu      sync.Mutex
	updates []string
	creds   ddns.Credentials
}

func (f *fakeDDNSProvider) Name() string { return "fake" }
func (f *fakeDDNSProvider) UpsertRecord(_ context.Context, rec ddns.RecordConfig, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, rec.Domain+"="+ip)
	return nil
}

func TestForwardGroupDDNSFailoverAllDownAndRecovery(t *testing.T) {
	oldLog := logger.Log
	if logger.Log == nil {
		logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	t.Cleanup(func() { logger.Log = oldLog })
	c, _ := newWGTest(t)
	prevDB := database.DB
	prevFactory := ddnsProviderFactory
	database.DB = c.db

	var fake *fakeDDNSProvider
	ddnsProviderFactory = func(creds ddns.Credentials) (ddns.Provider, error) {
		if fake == nil {
			fake = &fakeDDNSProvider{}
		}
		fake.creds = creds
		return fake, nil
	}

	hubOnce.Do(func() { globalHub = &TrafficHub{} })
	oldHub := globalHub
	connA := &websocket.Conn{}
	connB := &websocket.Conn{}
	globalHub = &TrafficHub{
		agentConns: map[string]*websocket.Conn{"aaaaaaaaaaaa": connA, "cccccccccccc": connB},
		agentSessions: map[*websocket.Conn]agentSession{
			connA: {installID: "aaaaaaaaaaaa", secretHash: strings.Repeat("a", 64), authenticated: true, wg: true, wgV2: true, forwarding: true},
			connB: {installID: "cccccccccccc", secretHash: strings.Repeat("c", 64), authenticated: true, wg: true, wgV2: true, forwarding: true},
		},
		cmdResults: map[string]chan AgentCommandResult{},
		cmdOwners:  map[string]commandOwner{},
		cmdLogs:    map[string]*CommandLog{},
	}

	t.Cleanup(func() {
		database.DB = prevDB
		ddnsProviderFactory = prevFactory
		globalHub = oldHub
	})

	if err := c.db.AutoMigrate(&database.ForwardGroup{}, &database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	// Seed global CF API key to verify Cloudflare DDNS automatically reuses it when group secret is blank.
	if err := c.db.Create(&database.SysConfig{Key: "cf_api_key", Value: "global-cf-token"}).Error; err != nil {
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
	entry2 := database.NodePool{
		UUID: "entry2", InstallID: "cccccccccccc", Name: "Entry2", RoutingType: 1,
		IPV4: "198.51.100.3", Links: map[string]string{}, LinkPorts: map[string]int{},
	}
	if err := c.db.Create(&entry2).Error; err != nil {
		t.Fatal(err)
	}
	if err := c.db.Create(&database.AgentIdentity{NodeUUID: entry2.UUID, InstallID: entry2.InstallID, Bound: true, SecretHash: strings.Repeat("c", 64)}).Error; err != nil {
		t.Fatal(err)
	}

	grp, err := CreateForwardGroup(ForwardGroupRequest{
		Name:         "香港主力中转",
		PeerUUID:     "landing",
		Protocol:     "reality",
		EntryPort:    19443,
		Strategy:     ForwardStrategyFailover,
		DDNSEnabled:  true,
		DDNSProvider: ddns.ProviderCloudflare,
		DDNSDomain:   "hk-relay.example.com",
		DDNSTTL:      60,
	})
	if err != nil {
		t.Fatalf("CreateForwardGroup: %v", err)
	}
	if err := CreateForward(ForwardRequest{GroupID: grp.ID, EntryUUID: "entry", Mode: "public", Priority: 10}); err != nil {
		t.Fatalf("add member 1: %v", err)
	}
	if err := CreateForward(ForwardRequest{GroupID: grp.ID, EntryUUID: "entry2", Mode: "public", Priority: 20}); err != nil {
		t.Fatalf("add member 2: %v", err)
	}

	var members []database.PortForward
	c.db.Where("group_id = ?", grp.ID).Order("priority ASC").Find(&members)
	t.Cleanup(func() {
		for _, m := range members {
			forwardHealth.Delete(m.ID)
		}
	})

	now := time.Now()
	seedHealthy := func(m database.PortForward, lat int64) {
		target, err := forwardNodes(c.db, m)
		if err != nil {
			t.Fatal(err)
		}
		forwardHealth.Store(m.ID, forwardObservation{
			at:          now,
			confirmedAt: now,
			link:        wgHash(forwardedLink(target, m)),
			specHash:    forwardSpecHash(m, target),
			activeRev:   1,
			latencyMs:   lat,
		})
	}
	seedHealthy(members[0], 25)
	seedHealthy(members[1], 40)

	// 1. Initial reconcile selects priority #1 (198.51.100.1) and updates DDNS reusing global CF token.
	reconcileOneForwardGroup(context.Background(), grp, now)
	c.db.First(&grp, "id = ?", grp.ID)
	if grp.ActiveIP != "198.51.100.1" || fake == nil || fake.creds.KeySecret != "global-cf-token" {
		t.Fatalf("expected initial DDNS to 198.51.100.1 with global CF token, got ip=%s creds=%+v", grp.ActiveIP, fake)
	}

	// Verify Clash provider and V2Ray sub export unified DDNS domain hk-relay.example.com:19443!
	provYAML, err := ForwardProvider(managedGroupKey(grp.ID))
	if err != nil || !strings.Contains(string(provYAML), "hk-relay.example.com") || !strings.Contains(string(provYAML), "19443") {
		t.Fatalf("expected unified DDNS domain in Clash provider, got:\n%s err=%v", string(provYAML), err)
	}
	v2, err := GenerateV2RaySubBase64(false)
	if err != nil {
		t.Fatal(err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(v2))
	if !strings.Contains(string(decoded), "hk-relay.example.com:19443") {
		t.Fatalf("expected unified DDNS link in V2Ray sub, got:\n%s", string(decoded))
	}

	// 2. Entry 1 fails -> immediate failover + DDNS updates to 198.51.100.3.
	forwardHealth.Store(members[0].ID, forwardObservation{at: now, message: "probe failed"})
	reconcileOneForwardGroup(context.Background(), grp, now.Add(5*time.Second))
	c.db.First(&grp, "id = ?", grp.ID)
	if grp.ActiveIP != "198.51.100.3" || grp.AllDown {
		t.Fatalf("expected failover to 198.51.100.3, got ip=%s all_down=%v", grp.ActiveIP, grp.AllDown)
	}

	// 3. Both entries fail -> AllDown=true, DNS NOT overwritten with landing IP, Clash returns reject!
	forwardHealth.Store(members[1].ID, forwardObservation{at: now, message: "probe failed"})
	updatesBeforeAllDown := len(fake.updates)
	reconcileOneForwardGroup(context.Background(), grp, now.Add(10*time.Second))
	c.db.First(&grp, "id = ?", grp.ID)
	if !grp.AllDown || len(fake.updates) != updatesBeforeAllDown {
		t.Fatalf("expected AllDown=true with preserved DNS record, got all_down=%v updates=%v", grp.AllDown, fake.updates)
	}
	provDown, err := ForwardProvider(managedGroupKey(grp.ID))
	if err != nil || !strings.Contains(string(provDown), "reject") || strings.Contains(string(provDown), "198.51.100.2") {
		t.Fatalf("all-down provider must fail closed to reject without landing IP:\n%s", string(provDown))
	}

	// 4. Verify RenderClashConfig produces valid YAML containing ForwardGroup in both proxy-groups and &proxy_groups.
	clashYAML, err := RenderClashConfig("https://panel.test/sub/raw/2?token=t", "https://panel.test/sub/raw/1?token=t", "https://panel.test", "t")
	if err != nil {
		t.Fatalf("RenderClashConfig failed: %v", err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(clashYAML), &parsed); err != nil {
		t.Fatalf("rendered Clash YAML is invalid: %v\n%s", err, clashYAML)
	}
	if !strings.Contains(clashYAML, `"香港主力中转"`) {
		t.Fatalf("rendered Clash YAML missing ForwardGroup name")
	}
}

func TestQuotaRelayWhenAllRoutesAboveThreshold(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	group := database.ForwardGroup{Strategy: ForwardStrategyQuotaRelay, ActiveRouteID: "A", QuotaRelayPercent: 80, CooldownSec: 120, LastSwitchAt: &start}
	routes := []ForwardCandidate{
		{RouteID: "A", Healthy: true, EntryIP: "192.0.2.1", HasTrafficLimit: true, UsedPercent: 81},
		{RouteID: "B", Healthy: true, EntryIP: "192.0.2.2", HasTrafficLimit: true, UsedPercent: 80.5},
	}
	check := func(seconds int, want string, switched bool) {
		t.Helper()
		got, _ := ChooseForwardCandidate(group, routes, start.Add(time.Duration(seconds)*time.Second), 0)
		if got.Selected == nil || got.Selected.RouteID != want || got.Switched != switched {
			t.Fatalf("at %ds: got %+v, want route %s, switched=%t", seconds, got, want, switched)
		}
	}
	for seconds := 0; seconds < 120; seconds += 10 {
		check(seconds, "A", false)
	}
	check(120, "B", true)
	routes[1].UsedPercent = 79
	check(10, "B", true)
	routes[1].UsedPercent = 80
	routes[0].Healthy = false
	check(10, "B", true)
}
