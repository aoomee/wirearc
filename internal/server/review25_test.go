package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"
	"wirearc/internal/service"
)

func TestReview25DeleteOverlap(t *testing.T) {
	db := panelNode(t)
	check23(t, db.AutoMigrate(&database.ForwardGroup{}, &database.PortForward{}, &database.NodeTrafficStat{}))
	peer := database.NodePool{UUID: "target", Name: "target", InstallID: "landing", RoutingType: 2, IPV4: "198.51.100.2", TunnelEnabled: false, TunnelID: "fixture", Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.2:443?security=reality"}}
	check23(t, db.Create(&peer).Error)
	for _, k := range []string{"cf_account_id", "cf_api_key"} {
		check23(t, db.Create(&database.SysConfig{Key: k, Value: "fixture"}).Error)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = mockCF23(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/connections") {
			close(entered)
			<-release
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true}`)), Header: make(http.Header)}, nil
	})
	deleted := make(chan string, 1)
	go func() { deleted <- panelWrite(t, apiDeleteNode, `{"uuid":"target"}`) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("setup: no CF request")
	}
	added := make(chan error, 1)
	go func() {
		_, err := service.CreateForwardGroup(service.ForwardGroupRequest{Name: "new", PeerUUID: " target ", Protocol: "reality", EntryPort: 12345})
		added <- err
	}()
	select {
	case err := <-added:
		added <- err
	case <-time.After(350 * time.Millisecond):
	}
	close(release)
	status, err := <-deleted, <-added

	var n, g int64
	check23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "target").Count(&n).Error)
	check23(t, db.Model(&database.ForwardGroup{}).Where("peer_uuid = ?", "target").Count(&g).Error)
	if status != "success" || n != 0 || g != 0 || err == nil {
		t.Errorf("delete=%s, nodes=%d groups=%d, group create err=%v", status, n, g, err)
	}
}
func TestReview25CertWrite(t *testing.T) {
	wgTestDB(t)
	db := database.DB
	for _, k := range []string{"cf_cert_domain", "cf_auto_renew"} {
		check23(t, db.Create(&database.SysConfig{Key: k, Value: "original"}).Error)
	}
	check23(t, db.Exec("CREATE TRIGGER second_write BEFORE UPDATE ON sys_config WHEN (SELECT COUNT(*) FROM sys_config WHERE value <> 'original') > 0 BEGIN SELECT RAISE(ABORT,'second write refused'); END").Error)
	status := panelWrite(t, apiCFCertSettings, `{"cf_domain":"new.example.org","cf_auto_renew":"true"}`)
	var changed int64
	check23(t, db.Model(&database.SysConfig{}).Where("value <> ?", "original").Count(&changed).Error)
	if status != "error" || changed != 0 {
		t.Errorf("certificate settings save returned %s; changed keys=%d of 2", status, changed)
	}
}

func TestReview25LostReceipt(t *testing.T) {
	db := panelNode(t)
	check23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]any{"tunnel_id": "fixture", "tunnel_enabled": true}).Error)
	for _, k := range []string{"cf_account_id", "cf_api_key"} {
		check23(t, db.Create(&database.SysConfig{Key: k, Value: "fixture"}).Error)
	}
	check23(t, db.Exec("CREATE TRIGGER deny_receipt BEFORE INSERT ON sys_config WHEN NEW.key LIKE 'cf_deleted_%' BEGIN SELECT RAISE(ABORT,'write unavailable'); END").Error)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	removed := 0
	http.DefaultTransport = mockCF23(func(r *http.Request) (*http.Response, error) {
		code, body := 200, `{"success":true}`
		if r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/fixture") {
			removed++
			if removed > 1 {
				code, body = 404, `{"success":false,"errors":[{"message":"Tunnel not found"}]}`
			}
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	del := func() string { return panelWrite(t, apiDeleteTunnelNode, `{"uuid":"test"}`) }
	a := del()
	if a != "error" || removed != 0 {
		t.Fatalf("delete before durable intent: status=%s deletes=%d", a, removed)
	}
	check23(t, db.Exec("DROP TRIGGER deny_receipt").Error)
	b, c := del(), del()
	var n database.NodePool
	check23(t, db.First(&n, "uuid = ?", "test").Error)
	if b != "success" || c != "success" || removed != 1 || n.TunnelEnabled || n.TunnelID != "" {
		t.Errorf("confirmed remote deletion lost when receipt write failed; status=%s/%s/%s deletes=%d, binding enabled", a, b, c, removed)
	}
}
