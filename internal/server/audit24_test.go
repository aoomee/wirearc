package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirearc/internal/database"
	"wirearc/internal/service"
)

func check24(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type cf24 func(*http.Request) (*http.Response, error)

func (f cf24) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAudit24PanelURL(t *testing.T) {
	db := panelNode(t)
	check24(t, db.AutoMigrate(&database.ForwardGroup{}))
	check24(t, db.Create(&database.ForwardGroup{ID: "group1", Name: "group", DDNSEnabled: true, DDNSDomain: "edge.example.org"}).Error)
	resp := saveSettings(t, map[string]string{"panel_url": "https://edge.example.org:8443"})
	if resp.Code != http.StatusConflict {
		t.Error("settings API saved the existing DDNS group host as panel_url")
	}
}

func TestAudit24DeleteWait(t *testing.T) {
	db := panelNode(t)
	check24(t, db.AutoMigrate(&database.PortForward{}, &database.ForwardGroup{}, &database.NodeTrafficStat{}))
	check24(t, db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]any{"tunnel_id": "fixture", "tunnel_enabled": true}).Error)
	for _, key := range []string{"cf_account_id", "cf_api_key"} {
		check24(t, db.Create(&database.SysConfig{Key: key, Value: "test"}).Error)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = cf24(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/connections") {
			close(entered)
			<-release
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"success":true}`))}, nil
	})
	done := make(chan string, 1)
	go func() {
		w := httptest.NewRecorder()
		apiDeleteNode(w, httptest.NewRequest(http.MethodPost, "https://panel.test", strings.NewReader(`{"uuid":"test"}`)))
		done <- w.Body.String()
	}()
	select {
	case <-entered:
	case resp := <-done:
		t.Fatal("no CF call", resp)
	case <-time.After(3 * time.Second):
		t.Fatal("setup timeout")
	}
	started, acquired := make(chan struct{}), make(chan struct{})
	go func() { close(started); unlock := service.WGAcquireNodeLocks("different"); unlock(); close(acquired) }()
	<-started
	blocked := false
	select {
	case <-acquired:
	case <-time.After(250 * time.Millisecond):
		blocked = true
	}
	close(release)
	<-acquired
	if !strings.Contains(<-done, "success") {
		t.Fatal("delete failed")
	}
	if blocked {
		t.Error("unrelated WG node lock blocked for 250ms until mock Cloudflare replied")
	}
}

func TestAudit24OrphanCreate(t *testing.T) {
	db := panelNode(t)
	check24(t, db.AutoMigrate(&database.ForwardGroup{}))
	check24(t, db.Exec("UPDATE node_pool SET links=? WHERE uuid=?", `{"vmess_wst":"fixture"}`, "test").Error)
	for _, key := range []string{"cf_account_id", "cf_api_key"} {
		check24(t, db.Create(&database.SysConfig{Key: key, Value: "test"}).Error)
	}
	check24(t, db.Exec("CREATE TRIGGER fail_bind BEFORE UPDATE ON node_pool WHEN NEW.tunnel_id='fresh' BEGIN SELECT RAISE(ABORT,'bind error'); END").Error)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	created, removed := 0, 0
	http.DefaultTransport = cf24(func(r *http.Request) (*http.Response, error) {
		body := `{"success":true,"result":"fixture-token"}`
		if r.Method == "POST" {
			created++
			body = `{"success":true,"result":{"id":"fresh"}}`
		}
		if r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/fresh") {
			removed++
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	status := panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"test","tunnel_enabled":true,"tunnel_domain":"test.example.org"}`)
	var n database.NodePool
	check24(t, db.First(&n, "uuid = ?", "test").Error)
	if created != 1 || status != "error" {
		t.Fatal("injection failed")
	}
	if removed != 1 || n.TunnelID != "" {
		t.Errorf("node save refused: remote creates=%d cleanup requests=%d local ID empty", created, removed)
	}
}

func TestAudit24DeleteRetry(t *testing.T) {
	db := panelNode(t)
	check24(t, db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]any{"tunnel_id": "fixture", "tunnel_enabled": true}).Error)
	for _, key := range []string{"cf_account_id", "cf_api_key"} {
		check24(t, db.Create(&database.SysConfig{Key: key, Value: "test"}).Error)
	}
	check24(t, db.Exec("CREATE TRIGGER fail_clear BEFORE UPDATE ON node_pool WHEN NEW.tunnel_id='' BEGIN SELECT RAISE(ABORT,'cleanup error'); END").Error)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	deletes := 0
	http.DefaultTransport = cf24(func(r *http.Request) (*http.Response, error) {
		body, status := `{"success":true}`, 200
		if r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/fixture") {
			deletes++
			if deletes > 1 {
				status = 404
				body = `{"success":false,"errors":[{"message":"Tunnel not found"}]}`
			}
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	del := func() string { return panelWrite(t, apiDeleteTunnelNode, `{"uuid":"test"}`) }
	if del() != "error" || deletes != 1 {
		t.Fatal("missing first deletion")
	}
	check24(t, db.Exec("DROP TRIGGER fail_clear").Error)
	a, b := del(), del()
	var n database.NodePool
	check24(t, db.First(&n, "uuid = ?", "test").Error)
	if a != "success" || b != "success" || deletes != 1 || n.TunnelID != "" || n.TunnelEnabled {
		t.Errorf("remote deletion succeeded before local failure, subsequent remote 404s: retries=%s,%s enabled binding still present", a, b)
	}
}

func TestAudit24UnconfirmedNotFound(t *testing.T) {
	db := panelNode(t)
	check24(t, db.Model(&database.NodePool{}).Where("uuid = ?", "test").Updates(map[string]any{"tunnel_id": "fixture", "tunnel_enabled": true}).Error)
	for _, key := range []string{"cf_account_id", "cf_api_key"} {
		check24(t, db.Create(&database.SysConfig{Key: key, Value: "test"}).Error)
	}
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	calls := 0
	http.DefaultTransport = cf24(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"success":false,"errors":[{"message":"Tunnel not found"}]}`))}, nil
	})
	for range 2 {
		if panelWrite(t, apiDeleteTunnelNode, `{"uuid":"test"}`) != "error" {
			t.Fatal("unverified 404 cleared binding")
		}
	}
	var n database.NodePool
	check24(t, db.First(&n, "uuid = ?", "test").Error)
	if calls == 0 || n.TunnelID != "fixture" || !n.TunnelEnabled {
		t.Fatal("unconfirmed deletion lost local binding")
	}
}
