package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gorm.io/gorm"
	"wirearc/internal/database"
	"wirearc/internal/service"
)

func panelWrite(t *testing.T, handler http.HandlerFunc, body string) string {
	t.Helper()
	r := httptest.NewRecorder()
	handler(r, httptest.NewRequest(http.MethodPost, "https://panel.test/", strings.NewReader(body)))
	var out struct{ Status string }
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Status
}
func panelNode(t *testing.T) *gorm.DB {
	t.Helper()
	wgTestDB(t)
	db := database.DB
	if err := db.AutoMigrate(&database.WGPairNode{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&database.NodePool{UUID: "test", InstallID: "test-node", Name: "old", TrafficLimit: 321, TrafficThresholdEnabled: true, TrafficThresholdPercent: 70, TrafficThresholdReached: true, TrafficThresholdActionPending: true}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.DeleteNodeTrafficThresholdConfig("test-node") })
	return db
}
func TestPanelQuotaInvalidInput(t *testing.T) {
	db := panelNode(t)
	for _, body := range []string{`{"uuid":"test","traffic_limit_raw":"20 GG"}`, `{"uuid":"test","traffic_limit":-1}`, `{"uuid":"test","traffic_limit_raw":"9999999999999999999 TB"}`} {
		for _, handler := range []http.HandlerFunc{apiAddNode, apiUpdateNode} {
			if panelWrite(t, handler, body) != "error" {
				t.Errorf("accepted %s", body)
			}
		}
	}
	var rows []database.NodePool
	if err := db.Find(&rows).Error; err != nil || len(rows) != 1 || rows[0].TrafficLimit != 321 {
		t.Errorf("invalid input mutated rows: %v, count=%d", err, len(rows))
	}
	if panelWrite(t, apiUpdateNode, `{"uuid":"test","name":"renamed","traffic_limit_raw":"0 B","routing_type":1}`) != "success" {
		t.Error("explicit zero rejected")
	}
	var n database.NodePool
	if err := db.First(&n, "uuid = ?", "test").Error; err != nil || n.TrafficLimit != 0 || n.TrafficThresholdReached || n.TrafficThresholdActionPending {
		t.Error("explicit zero did not clear obsolete quota state")
	}
}
func TestPanelQuotaDisablePending(t *testing.T) {
	db := panelNode(t)
	if panelWrite(t, apiUpdateOfflineNotifySetting, `{"uuid":"test","traffic_threshold_percent":0}`) != "success" {
		t.Fatal("update failed")
	}
	var n database.NodePool
	if err := db.First(&n).Error; err != nil || n.TrafficThresholdReached || n.TrafficThresholdActionPending {
		t.Error("disabled threshold retained pending action")
	}
}
func TestPanelEditPreservesConcurrentCounters(t *testing.T) {
	db := panelNode(t)
	var injected bool
	if err := db.Callback().Update().Before("gorm:update").Register("test:agent-report", func(tx *gorm.DB) {
		if injected || tx.Statement.Table != "node_pool" {
			return
		}
		injected = true
		tx.AddError(tx.Session(&gorm.Session{NewDB: true}).Exec("UPDATE node_pool SET traffic_up=9876, traffic_history_count=31, agent_version='new' WHERE uuid='test'").Error)
	}); err != nil {
		t.Fatal(err)
	}
	if panelWrite(t, apiUpdateNode, `{"uuid":"test","name":"renamed","routing_type":1,"links":{"ss":"demo"}}`) != "success" {
		t.Fatal("save failed")
	}
	var n database.NodePool
	if err := db.First(&n).Error; err != nil || !injected || n.Name != "renamed" || n.Links["ss"] != "demo" || n.TrafficLimit != 321 || n.TrafficUp != 9876 || n.AgentVersion != "new" || n.TrafficHistoryCount == nil || *n.TrafficHistoryCount != 31 {
		t.Errorf("concurrent update lost: injected=%v up=%d version=%s", injected, n.TrafficUp, n.AgentVersion)
	}
}

func TestPanelQuotaRelaxationClearsStoppedState(t *testing.T) {
	db := panelNode(t)
	// Node currently used 90 bytes (up=80, down=10) with limit=100, percent=80 (threshold=80) -> reached.
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]interface{}{
		"traffic_up": 80, "traffic_down": 10, "traffic_limit": 100, "traffic_limit_type": "total",
		"traffic_threshold_enabled": true, "traffic_threshold_percent": 80,
		"traffic_threshold_reached": true, "traffic_threshold_action_pending": true,
	}).Error; err != nil {
		t.Fatal(err)
	}

	// Raising limit to 105 (80% = 84) still leaves 90 >= 84 -> must stay reached.
	if panelWrite(t, apiUpdateNode, `{"uuid":"test","name":"old","routing_type":1,"traffic_limit":105,"traffic_limit_type":"total"}`) != "success" {
		t.Fatal("update to 105 failed")
	}
	var n database.NodePool
	if err := db.First(&n, "uuid = ?", "test").Error; err != nil || !n.TrafficThresholdReached {
		t.Fatalf("node still over raised limit should remain reached: %+v", n)
	}

	// Raising limit to 200 (80% = 160) drops 90 < 160 -> must clear stopped state.
	if panelWrite(t, apiUpdateNode, `{"uuid":"test","name":"old","routing_type":1,"traffic_limit":200,"traffic_limit_type":"total"}`) != "success" {
		t.Fatal("update to 200 failed")
	}
	if err := db.First(&n, "uuid = ?", "test").Error; err != nil || n.TrafficThresholdReached || n.TrafficThresholdActionPending {
		t.Fatalf("raising limit below threshold should clear reached/pending: %+v", n)
	}

	// Re-arm stopped state (threshold=80% of 100, down=10, up=80), then switch limit type to "down" -> 10 < 80 clears it.
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]interface{}{
		"traffic_limit": 100, "traffic_limit_type": "total",
		"traffic_threshold_reached": true, "traffic_threshold_action_pending": false,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if panelWrite(t, apiUpdateNode, `{"uuid":"test","name":"old","routing_type":1,"traffic_limit":100,"traffic_limit_type":"down"}`) != "success" {
		t.Fatal("limit type switch failed")
	}
	if err := db.First(&n, "uuid = ?", "test").Error; err != nil || n.TrafficThresholdReached {
		t.Fatalf("changing limit_type to non-exceeded direction should clear reached: %+v", n)
	}

	// Re-arm stopped state (total=90, limit=100, percent=80), then raise percent to 95 -> 90 < 95 clears it.
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]interface{}{
		"traffic_limit": 100, "traffic_limit_type": "total", "traffic_threshold_percent": 80,
		"traffic_threshold_reached": true, "traffic_threshold_action_pending": false,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if panelWrite(t, apiUpdateOfflineNotifySetting, `{"uuid":"test","traffic_threshold_percent":95}`) != "success" {
		t.Fatal("percent update failed")
	}
	if err := db.First(&n, "uuid = ?", "test").Error; err != nil || n.TrafficThresholdReached {
		t.Fatalf("raising threshold percent above current usage should clear reached: %+v", n)
	}
}
