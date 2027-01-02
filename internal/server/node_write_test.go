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

func TestNodeAndCustomNodeRoutingValidation(t *testing.T) {
	wgTestDB(t)
	db := database.DB

	// 1. NodePool create rejects omitted/0/out-of-range routing_type, accepts 1 and 2.
	for _, body := range []string{
		`{"name":"ghost0","routing_type":0}`,
		`{"name":"ghostOmitted"}`,
		`{"name":"ghost3","routing_type":3}`,
		`{"name":"ghostNeg","routing_type":-1}`,
	} {
		if got := nodeWriteStatus(t, apiAddNode, body); got != "error" {
			t.Fatalf("expected apiAddNode to reject %s, got %s", body, got)
		}
	}
	var nodeCount int64
	if err := db.Model(&database.NodePool{}).Count(&nodeCount).Error; err != nil || nodeCount != 0 {
		t.Fatalf("expected 0 nodes after invalid creates, got %d (err=%v)", nodeCount, err)
	}

	if got := nodeWriteStatus(t, apiAddNode, `{"name":"direct-ok","routing_type":1}`); got != "success" {
		t.Fatalf("expected apiAddNode routing_type=1 to succeed, got %s", got)
	}
	var node database.NodePool
	if err := db.First(&node).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		service.DeleteNodeNotifyConfig(node.InstallID)
		service.DeleteNodeTrafficThresholdConfig(node.InstallID)
	})

	// 2. NodePool update rejects explicit 0/out-of-range routing_type, preserves existing on omitted routing_type, accepts 2.
	for _, body := range []string{
		`{"uuid":"` + node.UUID + `","routing_type":0}`,
		`{"uuid":"` + node.UUID + `","routing_type":3}`,
		`{"uuid":"` + node.UUID + `","routing_type":-1}`,
	} {
		if got := nodeWriteStatus(t, apiUpdateNode, body); got != "error" {
			t.Fatalf("expected apiUpdateNode to reject %s, got %s", body, got)
		}
	}
	if got := nodeWriteStatus(t, apiUpdateNode, `{"uuid":"`+node.UUID+`","name":"direct-partial"}`); got != "success" {
		t.Fatalf("expected partial apiUpdateNode without routing_type to succeed, got %s", got)
	}
	if err := db.First(&node, "uuid = ?", node.UUID).Error; err != nil || node.RoutingType != 1 || node.Name != "direct-partial" {
		t.Fatalf("expected routing_type=1 preserved after partial update, got routing=%d name=%q err=%v", node.RoutingType, node.Name, err)
	}
	if got := nodeWriteStatus(t, apiUpdateNode, `{"uuid":"`+node.UUID+`","routing_type":2}`); got != "success" {
		t.Fatalf("expected apiUpdateNode routing_type=2 to succeed, got %s", got)
	}

	// 3. CustomNode add/update rejects omitted or out-of-range routing_type, supports 0 (block)/1 (direct)/2 (landing) and socks:// recognition.
	for _, body := range []string{
		`{"link":"socks://1.2.3.4:1080#S"}`,
		`{"link":"socks://1.2.3.4:1080#S","routing_type":-1}`,
		`{"link":"socks://1.2.3.4:1080#S","routing_type":3}`,
	} {
		if got := nodeWriteStatus(t, apiCustomNodesAdd, body); got != "error" {
			t.Fatalf("expected apiCustomNodesAdd to reject %s, got %s", body, got)
		}
	}
	if got := nodeWriteStatus(t, apiCustomNodesAdd, `{"link":"socks://1.2.3.4:1080#SocksAlias","routing_type":1}`); got != "success" {
		t.Fatalf("expected apiCustomNodesAdd routing_type=1 to succeed, got %s", got)
	}
	var cn database.CustomNode
	if err := db.First(&cn).Error; err != nil || cn.Protocol != "socks5" || cn.RoutingType != 1 {
		t.Fatalf("unexpected custom node: proto=%q routing=%d err=%v", cn.Protocol, cn.RoutingType, err)
	}

	for _, body := range []string{
		`{"id":"` + cn.ID + `","link":"socks://1.2.3.4:1080#S"}`,
		`{"id":"` + cn.ID + `","link":"socks://1.2.3.4:1080#S","routing_type":-1}`,
		`{"id":"` + cn.ID + `","link":"socks://1.2.3.4:1080#S","routing_type":3}`,
	} {
		if got := nodeWriteStatus(t, apiCustomNodesUpdate, body); got != "error" {
			t.Fatalf("expected apiCustomNodesUpdate to reject %s, got %s", body, got)
		}
	}
	for _, rt := range []string{"2", "0", "1"} {
		if got := nodeWriteStatus(t, apiCustomNodesUpdate, `{"id":"`+cn.ID+`","link":"socks://1.2.3.4:1080#SocksAlias","routing_type":`+rt+`}`); got != "success" {
			t.Fatalf("expected apiCustomNodesUpdate routing_type=%s to succeed, got %s", rt, got)
		}
	}
}
