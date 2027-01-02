package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"wirearc/internal/database"
)

func TestReorderNodesValidatesTypeAndGuardsActiveBindings(t *testing.T) {
	wgTestDB(t)
	_ = database.DB.AutoMigrate(&database.PortForward{}, &database.ForwardGroup{}, &database.WGPairNode{})

	landing := database.NodePool{UUID: "u-land-guard", InstallID: "inst-lg-0001", Name: "Land", RoutingType: 2}
	direct := database.NodePool{UUID: "u-dir-guard", InstallID: "inst-dg-0001", Name: "Dir", RoutingType: 1}
	wgLand := database.NodePool{UUID: "u-wg-guard", InstallID: "inst-wg-0001", Name: "WGLand", RoutingType: 2}
	if err := database.DB.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Create(&direct).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Create(&wgLand).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Create(&database.PortForward{
		ID: "pf-guard-1", EntryUUID: direct.UUID, PeerUUID: landing.UUID, Protocol: "reality", EntryPort: 14443, Enabled: true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Create(&database.WGPairNode{PairID: "wg-pair-1", NodeUUID: wgLand.UUID}).Error; err != nil {
		t.Fatal(err)
	}

	// 1. Invalid target_routing_type (0) must be rejected.
	if status := panelWrite(t, apiReorderNodes, `{"target_routing_type":0,"node_uuids":["u-land-guard"]}`); status == "success" {
		t.Fatal("expected invalid target_routing_type=0 to be rejected")
	}

	// 2. Active WGPair node must still block cross-group routing_type changes.
	if status := panelWrite(t, apiReorderNodes, `{"target_routing_type":1,"node_uuids":["u-wg-guard"]}`); status == "success" {
		t.Fatal("expected moving active WGPair node across groups to be rejected")
	}
	var afterWG database.NodePool
	_ = database.DB.First(&afterWG, "uuid = ?", wgLand.UUID).Error
	if afterWG.RoutingType != 2 {
		t.Fatalf("expected WGPair landing routing_type to remain 2, got %d", afterWG.RoutingType)
	}

	// 3. PortForward / ForwardGroup nodes have decoupled roles and may move freely between groups 1 and 2.
	if status := panelWrite(t, apiReorderNodes, `{"target_routing_type":1,"node_uuids":["u-land-guard"]}`); status != "success" {
		t.Fatalf("expected moving PortForward node across groups 2->1 to succeed, got %s", status)
	}
	var after database.NodePool
	_ = database.DB.First(&after, "uuid = ?", landing.UUID).Error
	if after.RoutingType != 1 {
		t.Fatalf("expected landing routing_type updated to 1, got %d", after.RoutingType)
	}
	if status := panelWrite(t, apiReorderNodes, `{"target_routing_type":2,"node_uuids":["u-land-guard"]}`); status != "success" {
		t.Fatalf("expected moving PortForward node back 1->2 to succeed, got %s", status)
	}
}

func TestTunnelEndpointsGuardActiveWGAndPortForwardNodes(t *testing.T) {
	wgTestDB(t)
	_ = database.DB.AutoMigrate(&database.PortForward{})

	node := database.NodePool{
		UUID: "u-wg-tun", InstallID: "inst-wgt-001", Name: "WGLand", RoutingType: 2,
		Links: map[string]string{"vless_wst": "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:25000?type=ws&security=tls#V"},
	}
	if err := database.DB.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Create(&database.WGPairNode{PairID: "pair-1", NodeUUID: node.UUID}).Error; err != nil {
		t.Fatal(err)
	}

	if status := panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"u-wg-tun","tunnel_enabled":true}`); status == "success" {
		t.Fatal("expected apiUpdateTunnelNodeSetting to block active WG pair node")
	}
	if status := panelWrite(t, apiNodeControlTunnelStart, `{"uuid":"u-wg-tun"}`); status == "success" {
		t.Fatal("expected apiNodeControlTunnelStart to block active WG pair node")
	}

	// Replace WG reservation with PortForward reservation: enabling tunnel must still be blocked.
	_ = database.DB.Where("node_uuid = ?", node.UUID).Delete(&database.WGPairNode{}).Error
	_ = database.DB.Create(&database.PortForward{
		ID: "pf-tun-1", EntryUUID: "u-other", PeerUUID: node.UUID, Protocol: "reality", EntryPort: 14444, Enabled: true,
	}).Error
	if status := panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"u-wg-tun","tunnel_enabled":true}`); status == "success" {
		t.Fatal("expected apiUpdateTunnelNodeSetting to block active PortForward node")
	}
}

func TestCFCertSettingsSeparatesCertDomainFromZone(t *testing.T) {
	wgTestDB(t)
	_ = database.DB.Create(&database.SysConfig{Key: "cf_domain", Value: "example.com"}).Error

	if status := panelWrite(t, apiCFCertSettings, `{"cf_domain":"panel.example.com"}`); status != "success" {
		t.Fatalf("expected save cert settings success, got %s", status)
	}

	var zoneCfg database.SysConfig
	_ = database.DB.First(&zoneCfg, "key = ?", "cf_domain").Error
	if zoneCfg.Value != "example.com" {
		t.Fatalf("expected cf_domain root zone preserved as example.com, got %q", zoneCfg.Value)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/cf/cert/settings", bytes.NewReader(nil))
	rec := httptest.NewRecorder()
	apiCFCertSettings(rec, req)
	var resp struct {
		Status string            `json:"status"`
		Data   map[string]string `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Data["cf_domain"] != "panel.example.com" {
		t.Fatalf("expected cert settings GET to return panel.example.com, got %q", resp.Data["cf_domain"])
	}
}
