package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"
)

func TestAudit26DeleteHistory(t *testing.T) {
	db := panelNode(t)
	check23(t, db.AutoMigrate(&database.NodeTrafficStat{}, &database.PortForward{}, &database.ForwardGroup{}))
	check23(t, db.Exec("PRAGMA foreign_keys=ON").Error)
	for i := range 3 {
		check23(t, db.Create(&database.NodeTrafficStat{NodeUUID: "test", ReportedAt: time.Now().Add(time.Duration(i) * time.Minute), TXBytes: int64(i + 1)}).Error)
	}
	check23(t, db.Exec("CREATE TRIGGER deny_parent BEFORE DELETE ON node_pool BEGIN SELECT RAISE(ABORT,'parent unavailable');END").Error)
	s := panelWrite(t, apiDeleteNode, `{"uuid":"test"}`)
	var n database.NodePool
	check23(t, db.First(&n, "uuid = ?", "test").Error)
	var count int64
	check23(t, db.Model(&database.NodeTrafficStat{}).Where("node_uuid = ?", "test").Count(&count).Error)
	if s != "error" {
		t.Fatal("setup: expected failed delete")
	}
	if count != 3 {
		t.Errorf("node retained after failed delete, history rows 3 -> %d", count)
	}
	check23(t, db.Exec("DROP TRIGGER deny_parent").Error)
	check23(t, db.Exec("CREATE TRIGGER skip_sample BEFORE DELETE ON node_traffic_stats WHEN OLD.tx_bytes=2 BEGIN SELECT RAISE(IGNORE);END").Error)
	if panelWrite(t, apiDeleteNode, `{"uuid":"test"}`) != "error" {
		t.Fatal("partial history deletion succeeded")
	}
	check23(t, db.Model(&database.NodeTrafficStat{}).Where("node_uuid = ?", "test").Count(&count).Error)
	if count != 3 {
		t.Fatal("partial history deletion was not rolled back")
	}
	check23(t, db.Exec("DROP TRIGGER skip_sample").Error)
	if panelWrite(t, apiDeleteNode, `{"uuid":"test"}`) != "success" {
		t.Fatal("retry failed")
	}
	check23(t, db.Model(&database.NodeTrafficStat{}).Where("node_uuid = ?", "test").Count(&count).Error)
	if count != 0 {
		t.Fatal("orphaned history after retry")
	}
}

func TestAudit26TunnelRename(t *testing.T) {
	db := panelNode(t)
	check23(t, db.AutoMigrate(&database.ForwardGroup{}))
	for k, v := range map[string]string{"cf_domain": "example.org", "cf_api_key": "fixture", "cf_account_id": "acct"} {
		check23(t, db.Create(&database.SysConfig{Key: k, Value: v}).Error)
	}
	check23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]any{"tunnel_domain": "before.example.org", "tunnel_id": "fixture", "tunnel_token": "opaque", "links": `{"vmess_ws":"vmess://sample"}`}).Error)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	dns := true
	var queries []string
	http.DefaultTransport = mockCF23(func(r *http.Request) (*http.Response, error) {
		body := `{"success":true,"result":[]}`
		if strings.HasSuffix(r.URL.Path, "/zones") {
			body = `{"success":true,"result":[{"id":"zone"}]}`
		}
		if strings.HasSuffix(r.URL.Path, "/dns_records") {
			host := r.URL.Query().Get("name")
			queries = append(queries, host)
			if host == "before-vmess-ws.example.org" && dns {
				body = fmt.Sprintf(`{"success":true,"result":[{"id":"rd","type":"CNAME","name":"%s","content":"fixture.cfargotunnel.com"}]}`, host)
			}
		}
		if r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/dns_records/rd") {
			dns = false
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	a := panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"test","tunnel_domain":"after.example.org"}`)
	var saved database.NodePool
	check23(t, db.First(&saved, "uuid = ?", "test").Error)
	if a != "error" || saved.TunnelDomain != "before.example.org" || !dns {
		t.Fatal("rename must leave the old domain bound until explicit unbind")
	}
	b := panelWrite(t, apiDeleteTunnelNode, `{"uuid":"test"}`)
	var n database.NodePool
	check23(t, db.First(&n, "uuid = ?", "test").Error)
	if b != "success" || n.TunnelID != "" {
		t.Fatal("setup", a, b)
	}
	if dns {
		t.Errorf("renamed and unbound, previous DNS still present, queried %v", queries)
	}
}

func TestAudit26IncompleteBinding(t *testing.T) {
	db := panelNode(t)
	check23(t, db.AutoMigrate(&database.ForwardGroup{}))
	check23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "test").Update("links", `{"vmess_ws":"vmess://sample"}`).Error)
	s := panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"test","tunnel_domain":"node.example.org","tunnel_id":"fixture","tunnel_enabled":true}`)
	var n database.NodePool
	check23(t, db.First(&n, "uuid = ?", "test").Error)
	if s != "error" || n.TunnelEnabled || n.TunnelID != "" || n.TunnelDomain != "" {
		t.Fatal("incomplete manual binding must be rejected before updating the node")
	}
}

func TestAudit26AutosaveResponse(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	check23(t, db.Create(&database.SysConfig{Key: "cf_tunnel_enabled", Value: "false"}).Error)
	check23(t, db.Exec("CREATE TRIGGER deny_settings BEFORE UPDATE ON sys_config BEGIN SELECT RAISE(ABORT,'write denied'); END").Error)
	r := httptest.NewRecorder()
	apiCFTunnelSettings(r, httptest.NewRequest(http.MethodPost, "https://panel.test/api/cf/tunnel/settings", strings.NewReader(`{"cf_tunnel_enabled":"true"}`)))
	var cfg database.SysConfig
	check23(t, db.First(&cfg, "key = ?", "cf_tunnel_enabled").Error)
	if cfg.Value != "false" || !strings.Contains(r.Body.String(), `"status":"error"`) {
		t.Fatal("storage failure not reproduced")
	}
}
