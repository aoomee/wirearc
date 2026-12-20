package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"wirearc/internal/database"
	"wirearc/internal/service"
)

func TestRecheckRulesPartial(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	for k, v := range map[string]string{"clash_custom_direct_raw": "old.example.org", "clash_custom_direct_icon": "old", "clash_custom_proxy_rules": "[]"} {
		check23(t, db.Create(&database.SysConfig{Key: k, Value: v}).Error)
	}
	check23(t, db.Exec("CREATE TRIGGER reject_update BEFORE UPDATE ON sys_config WHEN OLD.key='clash_custom_direct_raw' BEGIN SELECT RAISE(ABORT,'simulated rule write failure'); END").Error)
	status := panelWrite(t, apiSaveCustomRules, `{"direct":"new.example.org","direct_icon":"new","proxy":[]}`)
	direct, icon := service.GetCustomDirectRules(), service.GetCustomDirectIcon()
	if status == "success" || icon != "old" {
		t.Errorf("direct write rejected, response=%s persisted direct=%s icon=%s", status, direct, icon)
	}
}

func TestRecheckSpeedConcurrency(t *testing.T) {
	t.Chdir(t.TempDir())
	wgTestDB(t)
	db := database.DB
	check23(t, db.AutoMigrate(&database.AirportSub{}, &database.AirportSpeedTestHistory{}, &database.AirportSpeedTestResult{}))
	check23(t, db.Create(&database.AirportSub{ID: "sub", Name: "fixture", URL: "https://example.test/"}).Error)
	check23(t, db.Create(&database.AirportNode{ID: "n", SubID: "sub", Name: "fixture", Link: "not-a-link"}).Error)
	old := service.GlobalMihomo
	defer func() { service.GlobalMihomo = old }()
	service.InitMihomo()
	check23(t, os.WriteFile("data/mihomo/mihomo", []byte("inert placeholder"), 0600))
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	holdResults := make(chan struct{})
	check23(t, db.Callback().Create().Before("gorm:begin_transaction").Register("test:overlap", func(q *gorm.DB) {
		switch q.Statement.Table {
		case "airport_speed_test_histories":
			arrived <- struct{}{}
			<-release
		case "airport_speed_test_results":
			<-holdResults
		}
	}))
	start := func(done chan<- string) {
		w := httptest.NewRecorder()
		apiStartAirportSpeedTest(w, httptest.NewRequest(http.MethodPost, "https://panel.test/", strings.NewReader(`{"sub_id":"sub"}`)))
		done <- w.Body.String()
	}
	done := make(chan string, 2)
	go start(done)
	go start(done)
	// One request is paused at the history write. The second should see
	// the reservation without needing a second database connection.
	<-arrived
	var a string
	select {
	case a = <-done:
	case <-arrived:
	case <-time.After(3 * time.Second):
		close(release)
		close(holdResults)
		t.Fatal("overlapping start blocked")
	}
	close(release)
	if a == "" {
		a = <-done
	}
	b := <-done
	airportSpeedJobsMu.Lock()
	active := len(airportSpeedJobsByID)
	indexed := len(airportSpeedJobsBySub)
	for _, job := range airportSpeedJobsByID {
		job.Cancel()
	}
	airportSpeedJobsMu.Unlock()
	close(holdResults)
	until := time.Now().Add(3 * time.Second)
	for {
		airportSpeedJobsMu.Lock()
		left := len(airportSpeedJobsByID)
		airportSpeedJobsMu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("worker timeout")
		}
		time.Sleep(time.Millisecond)
	}
	if active != 1 || indexed != 1 || (strings.Contains(a, "success") == strings.Contains(b, "success")) {
		t.Errorf("same subscription active jobs=%d subscription index=%d, responses both success=%v", active, indexed, strings.Contains(a, "success") && strings.Contains(b, "success"))
	}
}
