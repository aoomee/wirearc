package service

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"

	"gorm.io/gorm"
	"nhooyr.io/websocket"
)

func TestAudit26PanelRebind(t *testing.T) {
	initCF24(t)
	for key, value := range map[string]string{"cf_tunnel_name": "replacement", "cf_tunnel_subdomain": "new.example.org", "cf_account_id": "another"} {
		if err := SaveCFTunnelSettings(map[string]string{key: value}); err == nil {
			t.Fatalf("bound panel accepted change to %s", key)
		}
	}
	mockAPI24(t, func(r *http.Request) string {
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/cfd_tunnel") {
			t.Fatalf("unexpected request %s", r.URL.Path)
		}
		return `{"success":true,"result":[{"id":"different","name":"test"}]}`
	})
	if _, err := CreateCFTunnel(); err == nil || getCFConfig("cf_tunnel_id") != "previous" || getCFConfig("cf_tunnel_token") != "fake-previous" || getCFConfig("cf_tunnel_name") != "test" {
		t.Fatal("same-name replacement must not take over an existing binding")
	}
}

func TestAudit26GroupRemoval(t *testing.T) {
	g, rs, _ := failoverFixture(t)
	db := database.DB
	must23(t, db.Exec("CREATE TRIGGER skip_one BEFORE UPDATE ON port_forwards WHEN NEW.removing=1 AND OLD.priority=1 BEGIN SELECT RAISE(IGNORE); END").Error)
	err := DeleteForwardGroup(g.ID)
	var groups, live int64
	must23(t, db.Model(&database.ForwardGroup{}).Where("id = ?", g.ID).Count(&groups).Error)
	must23(t, db.Model(&database.PortForward{}).Where("group_id = ? AND enabled = ? AND removing = ?", g.ID, true, false).Count(&live).Error)
	if err == nil || groups != 1 || live != int64(len(rs)) {
		t.Errorf("partial member update did not roll back, %d of %d enabled members remain", live, len(rs))
	}
}

func TestAudit26TrafficBaseline(t *testing.T) {
	db := openAuditSQLite(t)
	localLog(t)
	must23(t, db.Create(&database.NodePool{UUID: "n", Name: "n", InstallID: "fixture"}).Error)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)
	for i, offset := range []int{-5, 5, 10} {
		at := start.Add(time.Duration(offset) * time.Minute)
		must23(t, db.Create(&database.NodeTrafficStat{NodeUUID: "n", ReportedAt: at.In(time.FixedZone("legacy", -8*3600)), DayKey: dayKey(at), HourKey: hourKey(at), TwoHourKey: twoHourKey(at), TXBytes: int64(100 + 10*i)}).Error)
	}
	rank, err := GetTrafficConsumptionRank(10, "2026-12-01")
	must23(t, err)
	series, err := QueryTrafficSeries(TrafficSeriesOptions{NodeUUID: "n", Date: "2026-12-01", Mode: "increment"})
	must23(t, err)
	if rank.TotalUp != 20 || series.Points[0].UpBytes != 20 {
		t.Errorf("mixed timezone timestamps with local day/hour keys, actual delta 20, daily rank %d chart %d", rank.TotalUp, series.Points[0].UpBytes)
	}
}

func TestAudit26OneClickRetry(t *testing.T) {
	t.Chdir(t.TempDir())
	db := openAuditSQLite(t)
	localLog(t)
	for k, v := range map[string]string{"cf_account_id": "acct", "cf_api_key": "dummy", "cf_tunnel_id": "old", "cf_tunnel_token": "original", "cf_domain": "example.org", "cf_tunnel_subdomain": "panel.example.org", "cf_tunnel_name": "wirearc-1111"} {
		must23(t, db.Create(&database.SysConfig{Key: k, Value: v}).Error)
	}
	must23(t, os.MkdirAll(cfTunnelBinDir, 0700))
	must23(t, os.WriteFile(cfTunnelBinaryPath(), []byte("#!/bin/sh\necho 'cloudflared version 2026.1.0'\n"), 0700))
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	target := "old"
	visible := false
	created := 0
	http.DefaultTransport = auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		var result string
		switch {
		case strings.HasSuffix(r.URL.Path, "/verify"):
			result = `{"status":"active"}`
		case strings.HasSuffix(r.URL.Path, "/accounts"):
			result = `[{"id":"acct","name":"test"}]`
		case strings.HasSuffix(r.URL.Path, "/user"):
			result = `{}`
		case strings.HasSuffix(r.URL.Path, "/cfd_tunnel") && r.Method == "POST":
			created++
			result = fmt.Sprintf(`{"id":"new%d"}`, created)
		case strings.HasSuffix(r.URL.Path, "/cfd_tunnel") && r.URL.Query().Get("per_page") == "1":
			result = `[]` // account permission check, not a name lookup
		case strings.HasSuffix(r.URL.Path, "/cfd_tunnel"):
			if r.URL.Query().Get("name") != "wirearc-1111" {
				t.Fatal("retry looked up a different tunnel")
			}
			result = `[]`
			if visible {
				result = `[{"id":"old","name":"wirearc-1111"}]`
			}
		case strings.HasSuffix(r.URL.Path, "/token"):
			result = `"opaque"`
		case strings.HasSuffix(r.URL.Path, "/zones"):
			result = `[{"id":"zone","name":"example.org"}]`
		case strings.HasSuffix(r.URL.Path, "/dns_records"):
			result = `[{"id":"rd","name":"panel.example.org","type":"CNAME","content":"` + target + `.cfargotunnel.com","proxied":true}]`
		case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/rd"):
			target = fmt.Sprintf("new%d", created)
			result = `{}`
		case strings.HasSuffix(r.URL.Path, "/configurations"):
			// End the comparison once the DNS step completes. Do not launch a process.
			return nil, fmt.Errorf("end of DNS fixture")
		default:
			t.Fatalf("unexpected call %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"success":true,"result":` + result + "}"))}, nil
	})
	for i, name := range []string{"wirearc-2222", "wirearc-3333"} {
		step := 0
		err := OneClickSetupCFTunnel("dummy", "panel", "example.org", name, func(p OneClickSetupProgress) { step = p.Step })
		if err == nil || step != 4 || target != "old" || created != 0 || getCFConfig("cf_tunnel_id") != "old" || getCFConfig("cf_tunnel_token") != "original" {
			t.Fatalf("retry %d did not preserve binding: step %d, created %d, err %v", i, step, created, err)
		}
	}
	visible = true
	id, err := CreateCFTunnel()
	if err != nil || id != "old" || created != 0 || getCFConfig("cf_tunnel_token") != "original" {
		t.Fatalf("verified binding was not reused: %v", err)
	}
	must23(t, BindTunnelDNS())
}

func TestAudit26HistoryClear(t *testing.T) {
	db := openAuditSQLite(t)
	localLog(t)
	now := time.Now()
	y, m, d := now.Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, time.Local)
	must23(t, db.Create(&database.NodePool{UUID: "daily", Name: "daily", InstallID: "counter", TrafficUp: 900}).Error)
	write := func(at time.Time, v int64) {
		ok, err := SaveNodeTrafficPointOnly("counter", 0, v, at)
		must23(t, err)
		if !ok {
			t.Fatal("missing sample")
		}
	}
	write(start.Add(-time.Minute), 900)
	write(start.Add(2*time.Minute), 900)
	rank := func() int64 {
		r, e := GetTrafficConsumptionRank(10, start.Format("2006-01-02"))
		must23(t, e)
		return r.TotalUp
	}
	if rank() != 0 {
		t.Fatal("nonzero usage before clear")
	}
	deleted, err := ClearNodeTrafficHistory("daily")
	must23(t, err)
	if deleted != 2 {
		t.Fatal("not cleared")
	}
	write(start.Add(4*time.Minute), 900)
	if got := rank(); got != 0 {
		t.Errorf("zero changes to cumulative count, daily usage 0 -> %d after clear and resampling", got)
	}
	write(start.Add(6*time.Minute), 925)
	if got := rank(); got != 25 {
		t.Fatalf("post-clear usage = %d, want 25", got)
	}
	for _, raw := range []bool{false, true} {
		series, err := QueryTrafficSeries(TrafficSeriesOptions{NodeUUID: "daily", Date: start.Format("2006-01-02"), Mode: "increment", Raw: raw})
		must23(t, err)
		var total int64
		for _, p := range series.Points {
			total += p.UpBytes
		}
		if total != 25 {
			t.Fatalf("chart raw=%v total=%d, want 25", raw, total)
		}
	}
}

func TestAudit26ClearWithPendingTraffic(t *testing.T) {
	db := openAuditSQLite(t)
	localLog(t)
	must23(t, db.Create(&database.NodePool{UUID: "pending", InstallID: "lag", TrafficUp: 50}).Error)
	now := time.Now().Truncate(time.Hour)
	save := func(at time.Time, rx, tx int64) {
		ok, err := SaveNodeTrafficPointOnly("lag", rx, tx, at)
		must23(t, err)
		if !ok {
			t.Fatal("point not saved")
		}
	}
	save(now, 100, 60)
	hub := &TrafficHub{nodes: map[string]*NodeLiveState{"lag": {NodeUUID: "pending", InstallID: "lag", TotalRXBytes: 110, TotalTXBytes: 80, LastLiveAt: now}}}
	old := globalHubPtr.Swap(hub)
	t.Cleanup(func() { globalHubPtr.Store(old) })
	_, err := ClearNodeTrafficHistory("pending")
	must23(t, err)
	save(now.Add(time.Minute), 115, 84)
	rank, err := GetTrafficConsumptionRank(10, now.Format("2006-01-02"))
	must23(t, err)
	if rank.TotalUp != 4 || rank.TotalDown != 5 {
		t.Fatalf("pending baseline: up %d down %d", rank.TotalUp, rank.TotalDown)
	}
	// Automatic retention must advance the baseline beyond the manual clear.
	next := now.AddDate(0, 0, 40)
	save(next, 125, 90)
	must23(t, cleanupExpiredTrafficStats(db, next, 30))
	rank, err = GetTrafficConsumptionRank(10, next.Format("2006-01-02"))
	must23(t, err)
	if rank.TotalUp != 6 || rank.TotalDown != 10 {
		t.Fatalf("retention baseline: up %d down %d", rank.TotalUp, rank.TotalDown)
	}
}

func TestAudit26ClearDuringLiveSampling(t *testing.T) {
	db := openAuditSQLite(t)
	localLog(t)
	must23(t, db.Create(&database.NodePool{UUID: "n", InstallID: "agent", TrafficUp: 900}).Error)
	hub := &TrafficHub{
		agentConns: map[string]*websocket.Conn{"agent": nil},
		nodes:      map[string]*NodeLiveState{"agent": {NodeUUID: "n", TotalTXBytes: 900, LastLiveAt: time.Now()}},
	}
	old := globalHubPtr.Swap(hub)
	t.Cleanup(func() { globalHubPtr.Store(old) })

	// Start a sampler while clear owns the history lock, then advance the
	// live counter before clear reads it. Only the new value may survive.
	done := make(chan struct{})
	started := false
	must23(t, db.Callback().Query().Before("gorm:query").Register("test:sample_during_clear", func(tx *gorm.DB) {
		if started || tx.Statement.Table != "node_pool" {
			return
		}
		started = true
		go func() {
			defer close(done)
			hub.flushNodeTrafficPoint()
		}()
		time.Sleep(30 * time.Millisecond)
		hub.mu.Lock()
		hub.nodes["agent"].TotalTXBytes = 925
		hub.mu.Unlock()
	}))
	_, err := ClearNodeTrafficHistory("n")
	must23(t, err)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sampler blocked after clear")
	}
	var point database.NodeTrafficStat
	must23(t, db.First(&point, "node_uuid = ?", "n").Error)
	if point.TXBytes != 925 {
		t.Fatalf("pre-clear snapshot %d persisted after baseline advanced to 925", point.TXBytes)
	}
}
