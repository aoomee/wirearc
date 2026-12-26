package server

import (
	"context"
	"testing"
	"wirearc/internal/database"
)

func TestAirportStopTargetsOriginalJob(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	job := &airportSpeedJob{HistoryID: "new", SubID: "demo", Cancel: cancel}
	airportSpeedJobsMu.Lock()
	airportSpeedJobsBySub[job.SubID] = job
	airportSpeedJobsByID[job.HistoryID] = job
	airportSpeedJobsMu.Unlock()
	defer func() {
		airportSpeedJobsMu.Lock()
		delete(airportSpeedJobsByID, job.HistoryID)
		delete(airportSpeedJobsBySub, job.SubID)
		airportSpeedJobsMu.Unlock()
	}()
	for _, body := range []string{`{"record_id":"old","sub_id":"demo"}`, `{"record_id":"new","sub_id":"other"}`} {
		panelWrite(t, apiStopAirportSpeedTest, body)
		if ctx.Err() != nil {
			t.Fatal("stop request canceled unrelated job")
		}
	}
	panelWrite(t, apiStopAirportSpeedTest, `{"record_id":"new","sub_id":"demo"}`)
	if ctx.Err() == nil {
		t.Fatal("matching stop ignored")
	}
}

func TestInterruptedSpeedHistoryOnRestart(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	check23(t, db.AutoMigrate(&database.AirportSub{}, &database.AirportSpeedTestHistory{}, &database.AirportSpeedTestResult{}))
	check23(t, db.Create(&database.AirportSub{ID: "demo", Name: "demo", URL: "https://example.test/"}).Error)
	for _, state := range []string{"completed", "running"} {
		check23(t, db.Create(&database.AirportSpeedTestHistory{ID: state, SubID: "demo", Status: state, ResultCount: 2}).Error)
	}
	check23(t, recoverAirportSpeedTests())
	for id, want := range map[string]string{"completed": "completed", "running": "stopped"} {
		var row database.AirportSpeedTestHistory
		check23(t, db.First(&row, "id=?", id).Error)
		if row.Status != want || row.ResultCount != 2 || (row.FinishedAt == nil) != (want == "completed") {
			t.Fatal("wrong recovered job", row)
		}
	}
}

func TestSpeedShutdownWaitsForCleanup(t *testing.T) {
	var group speedWorkers
	early, _, end := group.begin(context.Background())
	end()
	if early.Err() == nil {
		t.Fatal("finished worker context not released")
	}
	ctx, _, finish := group.begin(context.Background())
	pending := group.stop()
	if len(pending) != 1 || ctx.Err() == nil {
		t.Fatal("missing shutdown cancellation")
	}
	if _, _, done := group.begin(context.Background()); done != nil {
		t.Fatal("late worker admitted")
	}
	select {
	case <-pending[0]:
		t.Fatal("cancellation mistaken for process exit")
	default:
	}
	finish()
	select {
	case <-pending[0]:
	default:
		t.Fatal("cleanup did not unblock shutdown")
	}
}

func TestDatabaseSwitchExcludesAllSpeedWorkers(t *testing.T) {
	var workers speedWorkers
	_, cancel, finish := workers.begin(context.Background())
	cancel()
	if workers.reserveIdle() != nil {
		t.Fatal("cutover before worker cleanup")
	}
	finish()
	release := workers.reserveIdle()
	if release == nil {
		t.Fatal("cutover blocked after cleanup")
	}
	if workers.reserveIdle() != nil {
		t.Fatal("two simultaneous cutovers")
	}
	release()
	workers.stop()
	if workers.reserveIdle() != nil {
		t.Fatal("cutover allowed during shutdown")
	}
}
