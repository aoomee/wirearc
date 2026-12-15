package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"
	"wirearc/internal/ddns"
)

func failoverFixture(t *testing.T) (database.ForwardGroup, []database.PortForward, *blockingDDNSProvider) {
	t.Helper()
	db := openAuditSQLite(t)
	peer := database.NodePool{UUID: "dst", InstallID: "dest", RoutingType: 2, IPV4: "198.51.100.3", Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.3:443?security=reality"}}
	if err := db.Create(&peer).Error; err != nil {
		t.Fatal(err)
	}
	g, err := CreateForwardGroup(ForwardGroupRequest{Name: "test", PeerUUID: peer.UUID, Protocol: "reality", EntryPort: 10001, DDNSEnabled: true, DDNSDomain: "test.example.org", DDNSProvider: "cloudflare", DDNSKeySecret: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	prevReady, prevProvider := forwardReadyCheckFn, ddnsProviderFactory
	mock := &blockingDDNSProvider{}
	forwardReadyCheckFn = func(string, string) bool { return true }
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return mock, nil }
	t.Cleanup(func() {
		forwardReadyCheckFn, ddnsProviderFactory = prevReady, prevProvider
		forwardGroupCursorMu.Lock()
		delete(forwardGroupCursors, g.ID)
		forwardGroupCursorMu.Unlock()
	})
	for i, id := range []string{"a", "b"} {
		n := database.NodePool{UUID: id, Name: id, InstallID: strings.Repeat(id, 12), RoutingType: 1, IPV4: []string{"198.51.100.1", "198.51.100.2"}[i]}
		if err := db.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
		seedBoundAgent(t, db, n)
		if err := CreateForward(ForwardRequest{GroupID: g.ID, EntryUUID: id, Mode: "public", Priority: i + 1}); err != nil {
			t.Fatal(err)
		}
	}
	var routes []database.PortForward
	if err := db.Where("group_id = ?", g.ID).Order("priority").Find(&routes).Error; err != nil || len(routes) != 2 {
		t.Fatal("routes", err)
	}
	for _, r := range routes {
		target, err := forwardNodes(db, r)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, activeRev: r.Revision, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target)})
		t.Cleanup(func() { forwardHealth.Delete(r.ID) })
	}
	if err := ForceSwitchForwardGroup(context.Background(), g.ID, routes[0].ID); err != nil {
		t.Fatal(err)
	}
	return readFailoverGroup(t, g.ID), routes, mock
}

func readFailoverGroup(t *testing.T, id string) database.ForwardGroup {
	t.Helper()
	var g database.ForwardGroup
	if err := database.DB.First(&g, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return g
}

func TestFailoverFailedWriteDoesNotClaimSwitch(t *testing.T) {
	for _, mode := range []string{"manual", "auto"} {
		t.Run(mode, func(t *testing.T) {
			g, rs, mock := failoverFixture(t)
			mock.fail = true
			if mode == "manual" {
				if err := ForceSwitchForwardGroup(context.Background(), g.ID, rs[1].ID); err == nil {
					t.Fatal("provider failure hidden")
				}
			} else {
				forwardHealth.Delete(rs[0].ID)
				reconcileOneForwardGroup(context.Background(), g, time.Now())
			}
			after := readFailoverGroup(t, g.ID)
			if after.ActiveRouteID != g.ActiveRouteID || after.ActiveIP != g.ActiveIP || !after.LastSwitchAt.Equal(*g.LastSwitchAt) || after.LastDDNSError == "" || after.DDNSSyncedSpec != "" {
				t.Error("failed DNS write changed selection, consumed cooldown or retained stale confirmation")
			}
			if len(managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, after)) != 0 {
				t.Error("published unconfirmed record")
			}
			mock.fail = false
			forwardHealth.Delete(rs[0].ID)
			reconcileOneForwardGroup(context.Background(), after, time.Now())
			final := readFailoverGroup(t, g.ID)
			if final.ActiveRouteID != rs[1].ID || final.LastDDNSError != "" || len(managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, final)) != 1 {
				t.Error("retry did not restore subscription")
			}
		})
	}
}

func TestFailoverRejectsStaleReply(t *testing.T) {
	g, rs, mock := failoverFixture(t)
	mock.entered = make(chan struct{})
	mock.blockCh = make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- ForceSwitchForwardGroup(ctx, g.ID, rs[1].ID) }()
	select {
	case <-mock.entered:
	case <-ctx.Done():
		t.Fatal("provider did not start")
	}
	pending := readFailoverGroup(t, g.ID)
	if len(managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, pending)) != 0 {
		t.Error("old confirmation still published during write")
	}
	off := false
	err := UpdateForwardMember(ForwardMemberUpdate{ID: rs[1].ID, Enabled: &off})
	close(mock.blockCh)
	reply := <-result
	if err != nil {
		t.Fatal(err)
	}
	after := readFailoverGroup(t, g.ID)
	if reply == nil || after.ActiveRouteID != rs[0].ID || after.DDNSSyncedSpec != "" {
		t.Error("confirmed a disabled destination")
	}
	reconcileOneForwardGroup(context.Background(), after, time.Now())
	if mock.calls != 3 || !strings.HasSuffix(mock.domains[2], g.ActiveIP) {
		t.Error("did not repair uncertain DNS record")
	}
}

func TestFailoverSyncOnlyHealthyMembers(t *testing.T) {
	g, rs, mock := failoverFixture(t)
	forwardHealth.Delete(rs[0].ID)
	if _, err := TestForwardGroupDDNS(context.Background(), g.ID); err != nil {
		t.Fatal(err)
	}
	if mock.calls != 2 || !strings.HasSuffix(mock.domains[1], "198.51.100.2") || readFailoverGroup(t, g.ID).ActiveRouteID != rs[1].ID {
		t.Error("sync preferred an unverified entry")
	}
	forwardHealth.Delete(rs[1].ID)
	if _, err := TestForwardGroupDDNS(context.Background(), g.ID); err == nil || mock.calls != 2 {
		t.Error("wrote DNS without a healthy member")
	}
}

func TestFailoverRemainingAndDueReset(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 5, 0, time.Local)
	previous := now.AddDate(0, 0, -30)
	for _, mode := range []string{TrafficResetModeCalendarMonth, TrafficResetModeIntervalDays, TrafficResetModeFixedDay} {
		node := database.NodePool{TrafficResetMode: mode, ResetDay: 1, TrafficResetIntervalDays: 30, TrafficResetAnchorAt: &previous, TrafficResetAt: &previous}
		if d := DaysUntilTrafficReset(node, now); d != 0 {
			t.Errorf("%s due now, got %d days", mode, d)
		}
		node.TrafficResetAt = &now
		if d := DaysUntilTrafficReset(node, now); d <= 0 {
			t.Errorf("%s still due after reset", mode)
		}
	}
	raw, _ := json.Marshal(ForwardView{DaysUntilReset: 0})
	if !strings.Contains(string(raw), `"days_until_reset":0`) {
		t.Error("zero days absent from API")
	}
	g := database.ForwardGroup{Strategy: ForwardStrategyRemainingTraffic, ActiveRouteID: "a", LastSwitchAt: &now}
	a := ForwardCandidate{Healthy: true, RouteID: "a", EntryIP: "198.51.100.1", HasTrafficLimit: true, TrafficLimit: 1000}
	b := ForwardCandidate{Healthy: true, RouteID: "b", EntryIP: "198.51.100.2"}
	for _, limited := range []bool{false, true} {
		b.HasTrafficLimit = limited
		if limited {
			b.TrafficLimit = 1000
			b.TrafficRemaining = 300
		}
		for _, strategy := range []string{ForwardStrategyRemainingTraffic, ForwardStrategyResetCycle} {
			g.Strategy = strategy
			decision, _ := ChooseForwardCandidate(g, []ForwardCandidate{a, b}, now, 0)
			if decision.Selected == nil || decision.Selected.RouteID != "b" {
				t.Errorf("%s exhausted route preferred to available fallback (limited=%t)", strategy, limited)
			}
		}
	}
}

func TestFailoverMissingDomainWithholdsMembers(t *testing.T) {
	g, _, _ := failoverFixture(t)
	g.DDNSDomain = ""
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 0 {
		t.Error("missing domain exposed raw member links")
	}
}

func TestFailoverMissingProviderStopsWrite(t *testing.T) {
	g, _, mock := failoverFixture(t)
	if err := database.DB.Model(&g).Update("ddns_provider_id", "missing").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := TestForwardGroupDDNS(context.Background(), g.ID); err == nil || mock.calls != 1 {
		t.Error("missing provider used unrelated inline credentials")
	}
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, readFailoverGroup(t, g.ID)); len(links) != 0 {
		t.Error("missing provider still publishes group")
	}
}

func TestFailoverRotationRetriesSameSlot(t *testing.T) {
	g, rs, mock := failoverFixture(t)
	if err := database.DB.Model(&g).Updates(map[string]any{"strategy": ForwardStrategyRoundRobin, "last_switch_at": time.Now().Add(-time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	forwardGroupCursorMu.Lock()
	forwardGroupCursors[g.ID] = 1
	forwardGroupCursorMu.Unlock()
	mock.fail = true
	reconcileOneForwardGroup(context.Background(), g, time.Now())
	mock.fail = false
	reconcileOneForwardGroup(context.Background(), g, time.Now())
	if mock.calls != 3 || mock.domains[1] != mock.domains[2] || readFailoverGroup(t, g.ID).ActiveRouteID != rs[1].ID {
		t.Error("failed rotation skipped the pending member")
	}
}
