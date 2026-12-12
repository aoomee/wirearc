package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wirearc/internal/database"
	"wirearc/internal/service"
)

func nodeWriteStatus(t *testing.T, handler http.HandlerFunc, body string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	var result struct{ Status string }
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result.Status
}

func TestNodeCreateAtomicSettings(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	if err := db.Create(&database.SysConfig{Key: "pref_default_install_protocols", Value: `["ss","reality"]`}).Error; err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"INSERT", "UPDATE"} {
		if err := db.Exec("CREATE TRIGGER fail_limits_" + op + " BEFORE " + op + " ON node_pool WHEN NEW.traffic_limit > 0 BEGIN SELECT RAISE(ABORT, 'limit write failed'); END").Error; err != nil {
			t.Fatal(err)
		}
	}
	const body = `{"name":"demo","routing_type":2,"traffic_limit_raw":"2 GB","traffic_reset_mode":"fixed_day","reset_day":18}`
	if got := nodeWriteStatus(t, apiAddNode, body); got != "error" {
		t.Errorf("failed quota write returned %s", got)
	}
	var count int64
	if err := db.Model(&database.NodePool{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("partial node creation: %d rows, %v", count, err)
	}
	if err := db.Exec("DROP TRIGGER fail_limits_INSERT").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("DROP TRIGGER fail_limits_UPDATE").Error; err != nil {
		t.Fatal(err)
	}
	if got := nodeWriteStatus(t, apiAddNode, body); got != "success" {
		t.Fatalf("retry: %s", got)
	}
	var node database.NodePool
	if err := db.First(&node).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		service.DeleteNodeNotifyConfig(node.InstallID)
		service.DeleteNodeTrafficThresholdConfig(node.InstallID)
	})
	if node.TrafficLimit != 2<<30 || node.ResetDay != 18 || node.TrafficResetAt == nil || node.RoutingType != 2 || len(node.Links) != 2 {
		t.Fatal("incomplete settings on retry")
	}
}

func TestAirportRoutingRejectsInvalidOrStaleNode(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	if err := db.AutoMigrate(&database.AirportSub{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.AirportSub{ID: "source"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.AirportNode{ID: "old", SubID: "source", RoutingType: 1}).Error; err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"id":"old","routing_type":3}`, `{"id":"old"}`} {
		if got := nodeWriteStatus(t, apiAirportNodeRouting, body); got != "error" {
			t.Errorf("invalid routing update returned %s", got)
		}
	}
	if err := db.Exec("CREATE TRIGGER stale_route BEFORE UPDATE ON airport_nodes BEGIN SELECT RAISE(IGNORE); END").Error; err != nil {
		t.Fatal(err)
	}
	if got := nodeWriteStatus(t, apiAirportNodeRouting, `{"id":"old","routing_type":2}`); got != "error" {
		t.Errorf("zero updated rows returned %s", got)
	}
	if err := db.Exec("DROP TRIGGER stale_route").Error; err != nil {
		t.Fatal(err)
	}
	if got := nodeWriteStatus(t, apiAirportNodeRouting, `{"id":"old","routing_type":0}`); got != "success" {
		t.Errorf("explicit disable returned %s", got)
	}
}
