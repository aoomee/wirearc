package server

import (
	"fmt"
	"slices"
	"testing"

	"wirearc/internal/database"
)

func TestProtocolVisibilityPersistsAcrossRequests(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	n := database.NodePool{UUID: "node", InstallID: "node00000001", Links: map[string]string{"ss": "fixture", "hy2": "fixture"}}
	check23(t, db.Create(&n).Error)
	for _, step := range []struct {
		action, proto string
		want          []string
	}{
		{"disable", "ss", []string{"ss"}}, {"disable", "hy2", []string{"hy2", "ss"}}, {"enable", "ss", []string{"hy2"}}, {"enable", "hy2", nil},
	} {
		body := fmt.Sprintf(`{"install_id":%q,"action":%q,"protocols":[%q]}`, n.InstallID, step.action, step.proto)
		if panelWrite(t, apiResetProtocol, body) != "success" {
			t.Fatalf("%s %s failed", step.action, step.proto)
		}
		var got database.NodePool
		check23(t, db.First(&got, "uuid=?", n.UUID).Error)
		slices.Sort(got.DisabledLinks)
		if !slices.Equal(got.DisabledLinks, step.want) || len(got.Links) != 2 {
			t.Fatal("unexpected protocol state", got.DisabledLinks)
		}
	}
}

func TestAutosavePreservesNewAgentReports(t *testing.T) {
	db := panelNode(t)
	current := database.NodePool{
		IPV4: "198.51.100.2", IPV6: "2001:db8::2",
		Links:         map[string]string{"ss": "rotated", "hy2": "new", "trojan": "old"},
		LinkPorts:     map[string]int{"ss": 8443, "hy2": 8444, "trojan": 9000},
		LinkIPModes:   map[string]int{"ss": 2, "hy2": 1, "trojan": 3},
		DisabledLinks: []string{"hy2", "trojan"},
	}
	check23(t, db.Model(&database.NodePool{}).Where("uuid=?", "test").Select("IPV4", "IPV6", "Links", "LinkIPModes", "LinkPorts", "DisabledLinks").Updates(&current).Error)
	save := func(body string) database.NodePool {
		t.Helper()
		if panelWrite(t, apiUpdateNode, body) != "success" {
			t.Fatal("autosave failed")
		}
		var got database.NodePool
		check23(t, db.First(&got, "uuid=?", "test").Error)
		return got
	}
	n := save(`{"uuid":"test","name":"renamed","ipv4":"198.51.100.1","ipv6":"","links":{"ss":"obsolete","trojan":"old"},"link_ports":{"ss":443},"link_ip_modes":{"ss":3},"disabled_links":[],"protocol_edits":{}}`)
	if n.Name != "renamed" || n.IPV4 != current.IPV4 || n.IPV6 != current.IPV6 || n.Links["ss"] != "rotated" || n.Links["hy2"] != "new" || n.LinkPorts["ss"] != 8443 || n.LinkIPModes["ss"] != 2 || !slices.Equal(n.DisabledLinks, current.DisabledLinks) {
		t.Fatal("unrelated edit overwrote a newer report")
	}
	n = save(`{"uuid":"test","ipv4":"192.0.2.4","links":{"ss":"obsolete","socks5":""},"link_ports":{"ss":443,"socks5":1080},"link_ip_modes":{"ss":1,"socks5":3},"disabled_links":["ss"],"protocol_edits":{"links":["trojan","socks5"],"ports":["socks5"],"modes":["trojan","ss","socks5"],"disabled":["trojan","ss"],"ipv4":true}}`)
	draft, added := n.Links["socks5"]
	if n.IPV4 != "192.0.2.4" || n.IPV6 != current.IPV6 || !added || draft != "" || len(n.Links) != 3 || n.Links["ss"] != "rotated" || n.Links["hy2"] != "new" || n.LinkPorts["ss"] != 8443 || n.LinkPorts["socks5"] != 1080 || n.LinkPorts["trojan"] != 9000 || n.LinkIPModes["ss"] != 1 || n.LinkIPModes["trojan"] != 0 || !slices.Equal(n.DisabledLinks, []string{"hy2", "ss"}) {
		t.Fatal("partial edit lost unrelated protocols or failed to apply requested changes")
	}
	n = save(`{"uuid":"test","name":"partial"}`)
	if len(n.Links) != 3 || len(n.DisabledLinks) != 2 || n.LinkIPModes["ss"] != 1 || n.LinkPorts["ss"] != 8443 {
		t.Fatal("omitted protocols cleared")
	}
	n = save(`{"uuid":"test","links":{},"disabled_links":[]}`)
	if len(n.Links) != 0 || len(n.DisabledLinks) != 0 || len(n.LinkIPModes) != 0 || n.LinkPorts["ss"] != 8443 {
		t.Fatal("legacy explicit clear or remembered port regressed")
	}
}

func TestPartialNodeEditDoesNotUnblockOrResetBilling(t *testing.T) {
	db := panelNode(t)
	check23(t, db.Model(&database.NodePool{}).Where("uuid=?", "test").Updates(map[string]any{
		"is_blocked": true, "routing_type": 2, "ipv4": "198.51.100.2", "ip_mode": 1, "traffic_reset_mode": "fixed_day", "reset_day": 16, "traffic_limit_type": "up",
	}).Error)
	if panelWrite(t, apiUpdateNode, `{"uuid":"test","links":{"ss":"manual"}}`) != "success" {
		t.Fatal("partial save failed")
	}
	var n database.NodePool
	check23(t, db.First(&n, "uuid=?", "test").Error)
	if !n.IsBlocked || n.Name != "old" || n.RoutingType != 2 || n.IPV4 != "198.51.100.2" || n.IPMode != 1 || n.ResetDay != 16 || n.TrafficResetMode != "fixed_day" || n.TrafficLimitType != "up" {
		t.Fatalf("partial edit changed settings: blocked=%t, route=%d, reset=%s/%d, type=%s", n.IsBlocked, n.RoutingType, n.TrafficResetMode, n.ResetDay, n.TrafficLimitType)
	}
	if panelWrite(t, apiUpdateNode, `{"uuid":"test","is_blocked":false,"ipv4":"","ip_mode":0,"reset_day":0}`) != "success" {
		t.Fatal("explicit clear failed")
	}
	var cleared database.NodePool
	check23(t, db.First(&cleared, "uuid=?", "test").Error)
	if cleared.IsBlocked || cleared.IPV4 != "" || cleared.IPMode != 0 || cleared.ResetDay != 0 || cleared.TrafficResetMode != "off" {
		t.Fatal("explicit empty settings ignored")
	}
}
