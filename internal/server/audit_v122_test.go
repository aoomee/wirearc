package server

import (
	"slices"
	"testing"

	"gorm.io/gorm"

	"wirearc/internal/database"
	"wirearc/internal/service"
)

func TestV122ReverseTunnelDomain(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	if err := db.AutoMigrate(&database.PortForward{}, &database.ForwardGroup{}); err != nil {
		t.Fatal(err)
	}
	peer := database.NodePool{UUID: "peer", InstallID: "peer-node-id", Name: "landing", RoutingType: 2, IPV4: "198.51.100.2", Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.2:443?security=reality"}}
	node := database.NodePool{UUID: "tunnel", InstallID: "tunnel000001", Name: "tunnel", RoutingType: 1, TunnelEnabled: true, TunnelDomain: "old.example.org", Links: map[string]string{"vmess_wst": "fixture"}}
	if err := db.Create(&peer).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	g, err := service.CreateForwardGroup(service.ForwardGroupRequest{Name: "active", PeerUUID: peer.UUID, EntryPort: 23451, Protocol: "reality", DDNSEnabled: true, DDNSDomain: "edge-vmess-wst.example.org", DDNSKeySecret: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	status := panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"tunnel","tunnel_domain":"edge.example.org"}`)
	if err := db.First(&node, "uuid = ?", "tunnel").Error; err != nil {
		t.Fatal(err)
	}
	hosts := getNodeTunnelHosts(node)
	if status == "success" || node.TunnelDomain != "old.example.org" || slices.Contains(hosts, g.DDNSDomain) {
		t.Errorf("node update assigned existing DDNS hostname %s to tunnel", g.DDNSDomain)
	}
	if panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"tunnel","tunnel_domain":"EDGE-VMESS-WST.EXAMPLE.ORG."}`) == "success" {
		t.Fatal("base hostname conflict was ignored")
	}
	if panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"tunnel","tunnel_domain":"safe.example.org"}`) != "success" {
		t.Fatal("unrelated tunnel assignment rejected")
	}
}

func TestV122LastConfigWins(t *testing.T) {
	db := panelNode(t)
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]any{"traffic_up": 0, "traffic_limit": 100, "traffic_threshold_reached": false, "traffic_threshold_action_pending": false}).Error; err != nil {
		t.Fatal(err)
	}
	ran := false
	if err := db.Callback().Query().After("gorm:query").Register("audit:config", func(q *gorm.DB) {
		if q.Statement.Table != "node_pool" || !slices.Contains(q.Statement.Selects, "offline_notify_enabled") || ran {
			return
		}
		ran = true
		if panelWrite(t, apiUpdateOfflineNotifySetting, `{"uuid":"test","traffic_threshold_percent":80}`) != "success" {
			t.Fatal("new setting failed")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if panelWrite(t, apiUpdateOfflineNotifySetting, `{"uuid":"test","traffic_threshold_percent":95}`) != "success" || !ran {
		t.Fatal("earlier setting failed or hook missing")
	}
	stopped := false
	for i := 0; i < 5; i++ {
		if service.CheckAndHandleNodeTrafficThresholdRealtime("test-node", 90, 0) {
			stopped = true
		}
	}
	var cur database.NodePool
	if err := db.First(&cur, "uuid = ?", "test").Error; err != nil || cur.TrafficThresholdPercent != 80 {
		t.Fatal("wrong persisted settings", err)
	}
	if !stopped && !cur.TrafficThresholdReached {
		t.Errorf("five reports at 90%% ignored after overlapping config requests; committed threshold=%d%%", cur.TrafficThresholdPercent)
	}
}
