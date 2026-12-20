package server

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"wirearc/internal/database"
	"wirearc/internal/service"
)

type mockCF23 func(*http.Request) (*http.Response, error)

func (f mockCF23) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func check23(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func mockTunnel23(t *testing.T, shared, fail bool) *int {
	db := panelNode(t)
	check23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]any{"tunnel_id": "fixture", "tunnel_name": "old-name", "tunnel_token": "local-placeholder", "tunnel_enabled": true}).Error)
	if shared {
		check23(t, db.Create(&database.NodePool{UUID: "other", InstallID: "other-node", TunnelID: "fixture", TunnelEnabled: true}).Error)
	}
	for _, k := range []string{"cf_account_id", "cf_api_key"} {
		check23(t, db.Create(&database.SysConfig{Key: k, Value: "local-test"}).Error)
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	calls := 0
	http.DefaultTransport = mockCF23(func(r *http.Request) (*http.Response, error) {
		if r.Method != "DELETE" || !strings.Contains(r.URL.Path, "/cfd_tunnel/fixture") {
			return nil, errors.New("unexpected request")
		}
		if strings.HasSuffix(r.URL.Path, "/fixture") {
			calls++
		}
		text := `{"success":true}`
		if fail {
			text = `{"success":false,"errors":[{"message":"simulated failure"}]}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(text))}, nil
	})
	return &calls
}

func TestRecheckSharedTunnel(t *testing.T) {
	calls := mockTunnel23(t, true, false)
	db := database.DB
	if shared, err := isTunnelUsedByOtherNodes("test", "fixture"); err != nil || !shared {
		t.Fatal("missing other tunnel")
	}
	failed := false
	check23(t, db.Callback().Query().Before("gorm:query").Register("local:count", func(q *gorm.DB) {
		if q.Statement.Table == "node_pool" && !failed {
			if _, ok := q.Statement.Dest.(*int64); ok {
				failed = true
				q.AddError(errors.New("reference read failure"))
			}
		}
	}))
	status := panelWrite(t, apiDeleteTunnelNode, `{"uuid":"test"}`)
	if !failed {
		t.Fatal("read error not triggered")
	}
	if *calls != 0 || status == "success" {
		t.Errorf("shared tunnel delete requested despite failed count; mock remote deletes=%d response=%s", *calls, status)
	}
}

func TestRecheckFailedDelete(t *testing.T) {
	calls := mockTunnel23(t, false, true)
	status := panelWrite(t, apiDeleteTunnelNode, `{"uuid":"test"}`)
	var node database.NodePool
	check23(t, database.DB.First(&node, "uuid = ?", "test").Error)
	if *calls != 1 {
		t.Fatal("delete attempt missing")
	}
	if status == "success" || node.TunnelID != "fixture" || node.TunnelToken == "" {
		t.Errorf("remote delete failed, status=success, local id cleared; old token retained=%v, old name retained=%v", node.TunnelToken != "", node.TunnelName != "")
	}
}

func TestRecheckNodeDeleteGroup(t *testing.T) {
	db := panelNode(t)
	check23(t, db.AutoMigrate(&database.ForwardGroup{}, &database.PortForward{}, &database.NodeTrafficStat{}))
	n := database.NodePool{UUID: "target", InstallID: "landing", RoutingType: 2, IPV4: "198.51.100.2", Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.2:443?security=reality"}}
	check23(t, db.Create(&n).Error)
	done := make(chan error, 1)
	fired := false
	check23(t, db.Callback().Query().After("gorm:query").Register("local:create", func(q *gorm.DB) {
		if fired || q.Statement.Table != "forward_groups" {
			return
		}
		if _, ok := q.Statement.Dest.(*int64); !ok {
			return
		}
		fired = true
		go func() {
			_, e := service.CreateForwardGroup(service.ForwardGroupRequest{Name: "new", PeerUUID: "target", Protocol: "reality", EntryPort: 12345})
			done <- e
		}()
		select {
		case e := <-done:
			done <- e
		case <-time.After(100 * time.Millisecond):
		}
	}))
	status := panelWrite(t, apiDeleteNode, `{"uuid":"target"}`)
	if !fired {
		t.Fatal("did not overlap")
	}
	createErr := <-done
	var parents, groups int64
	check23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "target").Count(&parents).Error)
	check23(t, db.Model(&database.ForwardGroup{}).Where("peer_uuid = ?", "target").Count(&groups).Error)
	if parents != 0 || groups != 0 || createErr == nil || status != "success" {
		t.Errorf("node deletion status=%s, group creation succeeded, remaining groups=%d peer count=%d", status, groups, parents)
	}
}

func TestRecheckDuplicateTunnelDomain(t *testing.T) {
	db := panelNode(t)
	check23(t, db.AutoMigrate(&database.ForwardGroup{}))
	for _, id := range []string{"first", "second"} {
		n := database.NodePool{UUID: id, InstallID: id, RoutingType: 1, TunnelID: id, TunnelEnabled: true, TunnelDomain: id + ".example.org", Links: map[string]string{"vmess_wst": "fixture"}}
		check23(t, db.Create(&n).Error)
		status := panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"`+id+`","tunnel_domain":"same.example.org"}`)
		if (status == "success") != (id == "first") {
			t.Fatalf("unexpected domain result for %s: %s", id, status)
		}
	}
	var nodes []database.NodePool
	check23(t, db.Where("tunnel_domain = ?", "same.example.org").Find(&nodes).Error)
	if len(nodes) != 1 || nodes[0].UUID != "first" {
		t.Error("two separate active tunnels assigned the same protocol hostname")
	}
}

func TestTunnelUnbindClearsOnlyLocalOwner(t *testing.T) {
	calls := mockTunnel23(t, true, false)
	if status := panelWrite(t, apiDeleteTunnelNode, `{"uuid":"test"}`); status != "success" || *calls != 0 {
		t.Fatalf("shared tunnel cleanup: %s deletes=%d", status, *calls)
	}
	var n, other database.NodePool
	check23(t, database.DB.First(&n, "uuid = ?", "test").Error)
	check23(t, database.DB.First(&other, "uuid = ?", "other").Error)
	if n.TunnelID != "" || n.TunnelEnabled || n.TunnelName != "" || n.TunnelToken != "" || other.TunnelID != "fixture" || !other.TunnelEnabled {
		t.Fatal("incorrect tunnel owner state")
	}
}

func TestPanelTunnelDeletionHonorsNodeReferences(t *testing.T) {
	calls := mockTunnel23(t, false, false)
	check23(t, database.DB.Create(&database.SysConfig{Key: "cf_tunnel_id", Value: "fixture"}).Error)
	if service.DeleteCFTunnelByID("fixture") == nil || service.DeleteCFTunnel() == nil || *calls != 0 {
		t.Fatal("panel deletion ignored a node reference")
	}
}
