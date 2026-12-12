package service

import (
	"math"
	"testing"
	"time"

	"wirearc/internal/database"
)

func TestPanelQuotaSubscriptionKeepsPending(t *testing.T) {
	db := setupTrafficTestDB(t)
	n := database.NodePool{UUID: "queued", InstallID: "queued-id", TrafficThresholdReached: true, TrafficThresholdActionPending: true, TrafficThresholdEnabled: true, TrafficThresholdPercent: 80, TrafficLimit: 100, TrafficUp: 40}
	if err := db.Create(&n).Error; err != nil {
		t.Fatal(err)
	}
	defer DeleteNodeTrafficThresholdConfig(n.InstallID)
	if !shouldExcludeNodeByTrafficThreshold(&n) {
		t.Error("stale sampled bytes reopened a stopped node")
	}
	var stored database.NodePool
	if err := db.First(&stored).Error; err != nil || !stored.TrafficThresholdReached || !stored.TrafficThresholdActionPending {
		t.Fatalf("subscription read lost pending stop: %v", err)
	}
}

func TestPanelQuotaStaleFlushCannotRestoreTotals(t *testing.T) {
	db := setupTrafficTestDB(t)
	now := time.Now().Truncate(time.Second)
	n := database.NodePool{UUID: "reset", InstallID: "reset-id", TrafficUpdateAt: &now}
	if err := db.Create(&n).Error; err != nil {
		t.Fatal(err)
	}
	older := now.Add(-time.Minute)
	if err := SaveNodeTrafficTotalsBatch([]TrafficBatchItem{{InstallID: n.InstallID, RXBytes: 100, TXBytes: 200}}, older); err != nil {
		t.Fatal(err)
	}
	var stored database.NodePool
	if err := db.First(&stored).Error; err != nil || stored.TrafficUp != 0 || stored.TrafficDown != 0 {
		t.Errorf("batch restored prior cycle: %v", err)
	}
	if ok, err := SaveNodeTrafficTotalOnly(n.InstallID, 101, 202, older); err != nil || ok {
		t.Errorf("stale fallback written: %v %v", ok, err)
	}
	if ok, err := SaveNodeTrafficTotalOnly(n.InstallID, 4, 7, now.Add(time.Second)); err != nil || !ok {
		t.Fatalf("valid sample lost: %v %v", ok, err)
	}
}

func TestPanelQuotaStaleResetRule(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	db := c.db
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_up": 42, "traffic_reset_mode": "fixed_day", "reset_day": 1}).Error; err != nil {
		t.Fatal(err)
	}
	var n database.NodePool
	if err := db.First(&n, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", n.UUID).Update("traffic_reset_mode", "off").Error; err != nil {
		t.Fatal(err)
	}
	if err := resetNodeTrafficCycle(&n, "fixed_day", 1, 30, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&n).Error; err != nil || n.TrafficUp != 42 {
		t.Errorf("old scheduler snapshot reset a disabled rule: %v", err)
	}
}

func TestPanelQuotaWGSettledCache(t *testing.T) {
	c, _, p := setupQuotaTestEnv(t)
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_limit": 100, "traffic_threshold_enabled": true, "traffic_threshold_percent": 80, "traffic_up": 85}).Error; err != nil {
		t.Fatal(err)
	}
	var entry database.NodePool
	if err := c.db.First(&entry, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	if !CheckAndHandleNodeTrafficThreshold(&entry, 85, "test") {
		t.Fatal("expected threshold")
	}
	wgSteps(t, c, p.ID, 5)
	if wgStored(t, c, p.ID).Status != "disabled" {
		t.Fatal("cleanup incomplete")
	}
	if cfg := getOrLoadTrafficThresholdConfig(entry.InstallID); cfg == nil || !cfg.Reached || cfg.ActionPending {
		t.Fatal("completed WG action still pending in live cache")
	}
}

func TestPanelQuotaOverflow(t *testing.T) {
	if ComputeTrafficUsedByLimitType(math.MaxInt64, 1, "total") != math.MaxInt64 {
		t.Error("total wrapped around")
	}
}

func TestPanelHistoryClearCounterRollback(t *testing.T) {
	db := setupTrafficTestDB(t)
	count := int64(1)
	n := database.NodePool{UUID: "history", InstallID: "hist-id", TrafficUp: 21, TrafficHistoryCount: &count}
	if err := db.Create(&n).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.NodeTrafficStat{NodeUUID: n.UUID, ReportedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER fail_count BEFORE UPDATE OF traffic_history_count ON node_pool BEGIN SELECT RAISE(ABORT, 'counter failed'); END").Error; err != nil {
		t.Fatal(err)
	}
	if deleted, err := ClearNodeTrafficHistory(n.UUID); err == nil || deleted != 0 {
		t.Errorf("counter failure reported %d, %v", deleted, err)
	}
	var actual int64
	if err := db.Model(&database.NodeTrafficStat{}).Count(&actual).Error; err != nil || actual != 1 {
		t.Fatalf("uncommitted batch lost: %d %v", actual, err)
	}
	if err := db.Exec("DROP TRIGGER fail_count").Error; err != nil {
		t.Fatal(err)
	}
	if deleted, err := ClearNodeTrafficHistory(n.UUID); err != nil || deleted != 1 {
		t.Fatalf("retry: %d %v", deleted, err)
	}
	if err := db.First(&n).Error; err != nil || n.TrafficUp != 21 || n.TrafficHistoryCount == nil || *n.TrafficHistoryCount != 0 {
		t.Fatal("inconsistent history after retry")
	}
}

func TestPanelQuotaExactUnits(t *testing.T) {
	for input, want := range map[string]int64{"0 B": 0, "0": 0, "1.5 GB": 1610612736, "1025 MB": 1074790400, "9007199254740993 B": 9007199254740993, "9223372036854775807 B": math.MaxInt64, "0.0001 MB": 104} {
		if got, err := ResolveTrafficLimit(input, 0); err != nil || got != want {
			t.Errorf("%s: %d %v", input, got, err)
		}
	}
	for _, input := range []string{"1", "2 GBB", "-1 B", "0.1 B", "9223372036854775808 B"} {
		if _, err := ResolveTrafficLimit(input, 10); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if quotaThresholdBytes(math.MaxInt64, 100) != math.MaxInt64 {
		t.Error("threshold overflow")
	}
}

func TestPanelQuotaLiveBreachSurvivesReload(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_limit": 100, "traffic_threshold_enabled": true, "traffic_threshold_percent": 80, "traffic_up": 10}).Error; err != nil {
		t.Fatal(err)
	}
	var n database.NodePool
	if err := c.db.First(&n, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	if !CheckAndHandleNodeTrafficThresholdRealtime(n.InstallID, 60, 30) {
		t.Fatal("expected a breach")
	}
	if err := c.db.First(&n).Error; err != nil || !n.TrafficThresholdReached || n.TrafficUp != 60 || n.TrafficDown != 30 || n.TrafficUpdateAt == nil {
		t.Fatalf("reload lost the live totals: %d/%d %v", n.TrafficUp, n.TrafficDown, err)
	}
}

func TestPanelLiveSignalConcurrentRead(t *testing.T) {
	setupQuotaTestEnv(t)
	h := GetTrafficHub()
	st := &NodeLiveState{InstallID: "live-test", LastLiveAt: time.Now()}
	h.nodes[st.InstallID] = st
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 1000; i++ {
			h.mu.Lock()
			st.LastLiveAt = time.Now()
			h.mu.Unlock()
		}
	}()
	for i := 0; i < 1000; i++ {
		if !HasRecentNodeTrafficSignal(st.InstallID) {
			t.Error("active signal lost")
			break
		}
	}
	<-done
}

func TestPanelQuotaFailedBreachRetried(t *testing.T) {
	c, _, p := setupQuotaTestEnv(t)
	db := c.db
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_limit": 100, "traffic_threshold_enabled": true, "traffic_threshold_percent": 80}).Error; err != nil {
		t.Fatal(err)
	}
	var n database.NodePool
	if err := db.First(&n, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER reject_flag BEFORE UPDATE OF traffic_threshold_reached ON node_pool BEGIN SELECT RAISE(ABORT,'write failed'); END").Error; err != nil {
		t.Fatal(err)
	}
	if !CheckAndHandleNodeTrafficThresholdRealtime(n.InstallID, 90, 1) {
		t.Fatal("quota ignored on storage error")
	}
	if wgStored(t, c, p.ID).Status != "cleanup_pending" {
		t.Fatal("storage failure suppressed protective cleanup")
	}
	if cfg := getOrLoadTrafficThresholdConfig(n.InstallID); cfg == nil || cfg.Reached {
		t.Fatal("uncommitted flag cached")
	}
	if err := db.Exec("DROP TRIGGER reject_flag").Error; err != nil {
		t.Fatal(err)
	}
	if !CheckAndHandleNodeTrafficThresholdRealtime(n.InstallID, 90, 2) {
		t.Fatal("retry ignored")
	}
	if err := db.First(&n).Error; err != nil || !n.TrafficThresholdReached || !n.TrafficThresholdActionPending || n.TrafficDown != 2 {
		t.Fatal("retry did not persist the breach")
	}
}
