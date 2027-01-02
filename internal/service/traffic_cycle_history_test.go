package service

import (
	"testing"
	"time"

	"wirearc/internal/database"
)

func TestHistoryAcrossBillingReset(t *testing.T) {
	for _, mode := range []string{"retained", "clear-before", "clear-after", "clear-both", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			db := setupTrafficTestDB(t)
			localLog(t)
			tick := time.Date(2026, 6, 1, 0, 0, 0, 0, time.Local)
			n := database.NodePool{UUID: "cycle", InstallID: "cycle-agent", TrafficUp: 100, TrafficDown: 70, TrafficResetMode: "calendar_month"}
			must23(t, db.Create(&n).Error)
			save := func(at time.Time, up, down int64) {
				t.Helper()
				ok, err := SaveNodeTrafficPointOnly(n.InstallID, down, up, at)
				must23(t, err)
				if !ok {
					t.Fatal("missing sample")
				}
			}
			save(tick.Add(-time.Minute), 100, 70)
			clear := func() {
				t.Helper()
				_, err := ClearNodeTrafficHistory(n.UUID)
				must23(t, err)
			}
			if mode == "clear-before" || mode == "clear-both" {
				clear()
			}
			must23(t, resetNodeTrafficCycle(&n, n.TrafficResetMode, 0, 30, tick))
			if mode == "clear-after" || mode == "clear-both" {
				clear()
			}
			if mode == "expiry" {
				must23(t, cleanupExpiredTrafficStats(db, tick.AddDate(0, 0, 30), 30))
			}
			// Neither direction decreased. Comparing the counters cannot detect the reset.
			must23(t, SaveNodeTrafficPointsBatch([]TrafficBatchItem{{InstallID: n.InstallID, TXBytes: 140, RXBytes: 70}}, tick.Add(time.Minute)))
			save(tick.Add(2*time.Minute), 150, 85)
			checkHistoryUsage(t, n.UUID, tick, 150, 85)
			// Retention must remember the new cycle, too.
			must23(t, cleanupExpiredTrafficStats(db, tick.AddDate(0, 0, 31), 30))
			next := tick.AddDate(0, 0, 1)
			save(next, 160, 97)
			checkHistoryUsage(t, n.UUID, next, 10, 12)
		})
	}
}

func checkHistoryUsage(t *testing.T, uuid string, day time.Time, up, down int64) {
	t.Helper()
	date := day.Format("2006-01-02")
	rank, err := GetTrafficConsumptionRank(10, date)
	must23(t, err)
	if rank.TotalUp != up || rank.TotalDown != down {
		t.Errorf("%s rank got %d/%d, want %d/%d", date, rank.TotalUp, rank.TotalDown, up, down)
	}
	for _, raw := range []bool{true, false} {
		series, err := QueryTrafficSeries(TrafficSeriesOptions{NodeUUID: uuid, Date: date, Mode: "increment", Raw: raw})
		must23(t, err)
		var u, d int64
		for _, p := range series.Points {
			u += p.UpBytes
			d += p.DownBytes
		}
		if u != up || d != down {
			t.Errorf("%s series raw=%t got %d/%d, want %d/%d", date, raw, u, d, up, down)
		}
	}
}

func TestClearWithoutSamplesPreservesCurrentCycleBaseline(t *testing.T) {
	db := setupTrafficTestDB(t)
	localLog(t)
	at := time.Date(2026, 7, 1, 10, 0, 0, 0, time.Local)
	n := database.NodePool{UUID: "clear", InstallID: "clear-agent", TrafficUp: 30, TrafficDown: 10}
	must23(t, db.Create(&n).Error)
	save := func(at time.Time, up, down int64) {
		t.Helper()
		must23(t, SaveNodeTrafficPointsBatch([]TrafficBatchItem{{InstallID: n.InstallID, TXBytes: up, RXBytes: down}}, at))
	}
	// A sampling interval can be much shorter than the totals flush interval.
	save(at, 100, 80)
	for i := 0; i < 2; i++ {
		_, err := ClearNodeTrafficHistory(n.UUID)
		must23(t, err)
	}
	save(at.Add(time.Minute), 102, 85)
	checkHistoryUsage(t, n.UUID, at, 2, 5)
}
