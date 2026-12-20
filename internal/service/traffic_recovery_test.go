package service

import (
	"context"
	"testing"
	"time"

	"wirearc/internal/database"

	"gorm.io/gorm"
)

func TestSubscriptionSnapshotCannotStopNewTrafficCycle(t *testing.T) {
	c, _, p := setupQuotaTestEnv(t)
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_limit": 100, "traffic_threshold_enabled": true, "traffic_threshold_percent": 80, "traffic_up": 90, "traffic_reset_mode": "calendar_month"}).Error; err != nil {
		t.Fatal(err)
	}
	var snap database.NodePool
	if err := c.db.First(&snap, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	if err := resetNodeTrafficCycle(&snap, "calendar_month", 0, 30, time.Now()); err != nil {
		t.Fatal(err)
	}
	var now database.NodePool
	if err := c.db.First(&now, "uuid = ?", "entry").Error; err != nil || now.TrafficUp != 0 || now.TrafficThresholdReached {
		t.Fatal("reset failed", err)
	}
	shouldExcludeNodeByTrafficThreshold(&snap)
	if err := c.db.First(&now, "uuid = ?", "entry").Error; err != nil {
		t.Fatal(err)
	}
	if now.TrafficThresholdReached || now.TrafficThresholdActionPending || wgStored(t, c, p.ID).Status != "active" {
		t.Fatal("stale subscription stopped the new cycle")
	}
	// An unchanged snapshot must still trigger enforcement.
	if err := c.db.Model(&now).Update("traffic_up", 90).Error; err != nil {
		t.Fatal(err)
	}
	now.TrafficUp = 90
	if !shouldExcludeNodeByTrafficThreshold(&now) || wgStored(t, c, p.ID).Status != "cleanup_pending" {
		t.Fatal("current subscription breach ignored")
	}
}

func TestSQLiteResetAcceptsEquivalentTimestampEncodings(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	tick := time.Date(2020, 11, 1, 1, 0, 0, 0, time.Local)
	for _, v := range []any{tick.AddDate(0, -1, 0), "2020-10-01 00:00:00", "2020-10-01T00:00:00+08:00"} {
		if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{
			"traffic_up": 90, "traffic_reset_mode": TrafficResetModeCalendarMonth, "traffic_reset_at": v, "traffic_reset_anchor_at": v,
		}).Error; err != nil {
			t.Fatal(err)
		}
		handleTrafficAutoResetTick(tick)
		var now database.NodePool
		if err := c.db.First(&now, "uuid = ?", "entry").Error; err != nil {
			t.Fatal(err)
		}
		if now.TrafficUp != 0 || !sameResetTime(now.TrafficResetAt, &tick) {
			t.Errorf("input %v up after reset=%v", v, now.TrafficUp)
		}
	}
}

func TestTrafficBaseReadFailureRetriesBeforeFlush(t *testing.T) {
	db := setupTrafficTestDB(t)
	n := database.NodePool{UUID: "counter", InstallID: "counter-id", TrafficUp: 900, TrafficDown: 250}
	if err := db.Create(&n).Error; err != nil {
		t.Fatal(err)
	}
	hub := &TrafficHub{nodes: map[string]*NodeLiveState{}, idCache: map[string]string{n.InstallID: n.UUID}}
	// Simulate one failed initial SELECT followed by recovery before the next report.
	fail := true
	if err := db.Callback().Query().Before("gorm:query").Register("audit:one_failure", func(q *gorm.DB) {
		if fail {
			fail = false
			q.AddError(context.DeadlineExceeded)
		}
	}); err != nil {
		t.Fatal(err)
	}
	hub.ensureNodeLiveState(n.InstallID)
	if fail || hub.nodes[n.InstallID] != nil {
		t.Fatal("failed read must leave live state uninitialized")
	}
	hub.ensureNodeLiveState(n.InstallID)
	st := hub.nodes[n.InstallID]
	if st == nil {
		t.Fatal("no live state after recovery")
	}
	// Model a subsequent report adding 7 bytes before the periodic flush.
	st.TotalTXBytes += 7
	st.Dirty = true
	hub.flushDirtyNodeTrafficTotal()
	var saved database.NodePool
	if err := db.First(&saved).Error; err != nil {
		t.Fatal(err)
	}
	if saved.TrafficUp != 907 || saved.TrafficDown != 250 {
		t.Errorf("expected 907/250, persisted %d/%d", saved.TrafficUp, saved.TrafficDown)
	}
}
