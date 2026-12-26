package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"nhooyr.io/websocket"
	"strings"
	"sync"
	"testing"
	"time"
	"wirearc/internal/database"
	"wirearc/internal/service"
)

func TestTunnelActivationRequiresDNSAndCurrentAgentResult(t *testing.T) {
	wgTestDB(t)
	if e := database.DB.AutoMigrate(&database.AgentIdentity{}, &database.PortForward{}, &database.ForwardGroup{}, &database.DNSProvider{}); e != nil {
		t.Fatal(e)
	}
	n := database.NodePool{UUID: "tun", Name: "Tunnel", InstallID: "ddddeeeeffff", IPV4: "198.51.100.62", RoutingType: 1, TunnelID: "fixture", TunnelToken: "fixture", TunnelDomain: "abc.example.org", TunnelEnabled: false, LinkPorts: map[string]int{"vless_wst": 20101}, Links: map[string]string{"vless_wst": "vless://11111111-1111-4111-8111-111111111111@198.51.100.62:20101?type=ws&security=tls#V"}}
	if e := database.DB.Create(&n).Error; e != nil {
		t.Fatal(e)
	}
	service.InitNodeNotifyConfigCache()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	done := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { defer close(done); service.HandleAgentWS(w, r) }))
	defer srv.Close()
	c, _, e := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client(), HTTPHeader: http.Header{service.AgentInstallIDHeader: []string{n.InstallID}}})
	if e != nil {
		t.Fatal(e)
	}
	defer func() { c.CloseNow(); <-done }()
	for i := 0; i < 50 && !service.IsNodeOnline(n.InstallID); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !service.IsNodeOnline(n.InstallID) {
		t.Fatal("offline")
	}

	for k, v := range map[string]string{"cf_api_key": "fixture", "cf_domain": "example.org", "cf_account_id": "test"} {
		check23(t, database.DB.Create(&database.SysConfig{Key: k, Value: v}).Error)
	}
	before, e := service.GenerateRawNodesYAML(1, false)
	if e != nil {
		t.Fatal(e)
	}
	orig := http.DefaultTransport
	defer func() { http.DefaultTransport = orig }()
	entered := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	http.DefaultTransport = mockCF23(func(r *http.Request) (*http.Response, error) {
		once.Do(func() {
			close(entered)
			select {
			case <-unblock:
			case <-ctx.Done():
			}
		})
		return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"success":false,"errors":[{"message":"simulated outage"}]}`))}, nil
	})
	response := make(chan string, 1)
	const enable = `{"uuid":"tun","tunnel_enabled":true}`
	const push = `{"uuid":"tun","protocols":["vless_wst"],"ports":{"vless_wst":20102}}`
	go func() {
		w := httptest.NewRecorder()
		apiUpdateTunnelNodeSetting(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(enable)))
		response <- w.Body.String()
	}()
	select {
	case <-entered:
	case res := <-response:
		t.Fatalf("unexpected response %s", res)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	waiting := make(chan bool, 1)
	go func() { waiting <- service.WGRealitySubscriptionAllowed("unrelated-node") }()
	select {
	case <-waiting:
	case <-time.After(time.Second):
		t.Error("Cloudflare request blocked unrelated WG lookup")
	}
	close(unblock)
	var result struct{ Status string }
	check23(t, json.Unmarshal([]byte(<-response), &result))
	if result.Status != "error" {
		t.Fatal("DNS outage was ignored")
	}
	assertEnabled := func(want bool) {
		t.Helper()
		var actual database.NodePool
		check23(t, database.DB.First(&actual, "uuid = ?", "tun").Error)
		if actual.TunnelEnabled != want || actual.TunnelID != n.TunnelID {
			t.Fatalf("enabled=%t, want %t, binding=%q", actual.TunnelEnabled, want, actual.TunnelID)
		}
	}
	assertEnabled(false)
	after, e := service.GenerateRawNodesYAML(1, false)
	check23(t, e)
	if !strings.Contains(before, n.IPV4) || !strings.Contains(after, n.IPV4) || strings.Contains(after, "abc-vless-wst.example.org") {
		t.Fatal("failed activation changed subscription")
	}
	setEnabled := func(b bool) { check23(t, database.DB.Model(&n).Update("tunnel_enabled", b).Error) }
	setEnabled(true)
	if panelWrite(t, apiNodeControlPushConfig, push) != "error" {
		t.Fatal("allowed push with missing tunnel routes")
	}
	setEnabled(false)
	http.DefaultTransport = mockCF23(func(r *http.Request) (*http.Response, error) {
		body := `{"success":true,"result":[{"id":"zone"}]}`
		if strings.Contains(r.URL.Path, "dns_records") {
			body = `{"success":true,"result":[{"id":"rd","type":"CNAME","name":"abc-vless-wst.example.org","content":"fixture.cfargotunnel.com","proxied":true}]}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	read := func(action string) string {
		t.Helper()
		_, raw, e := c.Read(ctx)
		check23(t, e)
		var cmd service.AgentCommand
		check23(t, json.Unmarshal(raw, &cmd))
		if cmd.Action != action || cmd.CommandID == "" {
			t.Fatalf("unexpected command %q", cmd.Action)
		}
		return cmd.CommandID
	}
	send := func(id, status string) {
		t.Helper()
		raw, e := json.Marshal(service.AgentCommandResult{Type: "result", CommandID: id, Status: status})
		check23(t, e)
		check23(t, c.Write(ctx, websocket.MessageText, raw))
	}
	wait := func(id, status string) {
		t.Helper()
		_, ch, _, unsubscribe := service.SubscribeCommandLog(id)
		defer unsubscribe()
		send(id, status)
		select {
		case entry := <-ch:
			if entry.Status != status {
				t.Fatalf("unexpected result %+v", entry)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	start := func() string {
		t.Helper()
		if panelWrite(t, apiUpdateTunnelNodeSetting, enable) != "success" {
			t.Fatal("start not dispatched")
		}
		id := read("tunnel-start")
		assertEnabled(false)
		if panelWrite(t, apiNodeControlPushConfig, push) != "error" {
			t.Fatal("push raced pending activation")
		}
		return id
	}
	wait(start(), "error")
	assertEnabled(false)
	stale := start()
	if panelWrite(t, apiUpdateTunnelNodeSetting, `{"uuid":"tun","tunnel_enabled":false}`) != "success" {
		t.Fatal("disable failed")
	}
	send(stale, "ok")
	wait(read("tunnel-stop"), "ok")
	assertEnabled(false)
	wait(start(), "ok")
	assertEnabled(true)
	setEnabled(false)
	pending := start()
	_, events, _, unsub := service.SubscribeCommandLog(pending)
	defer unsub()
	c.CloseNow()
	select {
	case result := <-events:
		if result.Status != "error" || service.TunnelActivationPending(n.UUID) {
			t.Fatal("disconnect left activation pending")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	assertEnabled(false)
}
