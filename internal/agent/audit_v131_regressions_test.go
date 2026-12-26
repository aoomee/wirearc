package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirearc/internal/agent/api"
	"wirearc/internal/agent/singbox"
	"wirearc/internal/agent/wgrelay"
)

func TestExecutePushConfigAndResetLinksKeepSingboxAlive(t *testing.T) {
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version 1.12.0\"; exit 0; fi\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexec sleep 60\n"), 0755); err != nil {
		t.Fatal(err)
	}
	cfgMgr := singbox.NewConfigManagerWithPaths(
		filepath.Join(dir, "singbox-config.json"),
		filepath.Join(dir, "protocols.json"),
		filepath.Join(dir, "certs"),
	)
	mgr := singbox.NewManagerWithConfig(cfgMgr, singbox.NewInstaller(fakeBin))
	mgr.SetRuntimePaths(filepath.Join(dir, "singbox.log"), filepath.Join(dir, "singbox.pid"))
	t.Cleanup(func() { _ = mgr.Stop() })

	rt := &Runtime{
		cfg:        &Config{InstallID: "test-keepalive"},
		lookupIPs:  func(context.Context) (string, string) { return "198.51.100.5", "" },
		reporter:   NewReporter(&Config{InstallID: "test-keepalive"}),
		singboxMgr: mgr,
		commandCtx: context.Background(),
	}

	var pushResult CommandResult
	payload, _ := json.Marshal(map[string]any{
		"protocols": []string{"ss"},
		"ports":     map[string]int{"ss": 49231},
	})
	rt.executePushConfig(ServerCommand{Action: "push-config", Payload: payload}, func(r CommandResult) {
		if r.Type == "result" {
			pushResult = r
		}
	})
	if pushResult.Status != "ok" {
		t.Fatalf("expected push-config ok, got %+v", pushResult)
	}
	time.Sleep(400 * time.Millisecond)
	if st := mgr.Status(); !st.Running {
		t.Fatalf("sing-box died after executePushConfig returned: %+v", st)
	}

	var resetResult CommandResult
	resetPayload, _ := json.Marshal(map[string]any{"protocols": []string{"ss"}})
	rt.executeResetLinks(ServerCommand{Action: "reset-links", Payload: resetPayload}, func(r CommandResult) {
		if r.Type == "result" {
			resetResult = r
		}
	})
	if resetResult.Status != "ok" {
		t.Fatalf("expected reset-links ok, got %+v", resetResult)
	}
	time.Sleep(400 * time.Millisecond)
	if st := mgr.Status(); !st.Running {
		t.Fatalf("sing-box died after executeResetLinks returned: %+v", st)
	}

	var reinstallResult CommandResult
	reinstallPayload, _ := json.Marshal(map[string]any{"protocols": []string{"ss"}})
	rt.executeReinstallSingbox(ServerCommand{Action: "reinstall-singbox", Payload: reinstallPayload}, func(r CommandResult) {
		if r.Type == "result" {
			reinstallResult = r
		}
	})
	if reinstallResult.Status != "ok" {
		t.Fatalf("expected reinstall-singbox ok, got %+v", reinstallResult)
	}
	time.Sleep(400 * time.Millisecond)
	if st := mgr.Status(); !st.Running {
		t.Fatalf("sing-box died after executeReinstallSingbox returned: %+v", st)
	}
}

func TestWGV2GuardNewRevisionAllowsUpdatedEndpointAndLeaseInvalidCode(t *testing.T) {
	dir := t.TempDir()
	cfgMgr := singbox.NewConfigManagerWithPaths(
		filepath.Join(dir, "singbox-config.json"),
		filepath.Join(dir, "protocols.json"),
		filepath.Join(dir, "certs"),
	)
	cfgMgr.Protocols.SetEnabled(singbox.ProtoReality, true)
	cfgMgr.Protocols.Reality.Port = 443
	cfgMgr.Protocols.Reality.UUID = "11111111-1111-1111-1111-111111111111"
	cfgMgr.Protocols.Reality.PrivateKey = "priv"
	cfgMgr.Protocols.Reality.PublicKey = "pub"
	cfgMgr.Protocols.Reality.ShortID = "abcd"
	cfgMgr.Protocols.Reality.SNI = "example.com"

	pairID := "0123456789abcdef0123456789abcdef"
	oldKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	newKey := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))

	if err := cfgMgr.SetWGRoute(singbox.WGRoute{
		PairID:       pairID,
		Revision:     1,
		Mode:         "active",
		Interface:    "wg0",
		Server:       "10.200.0.2",
		Port:         8388,
		Method:       "2022-blake3-aes-128-gcm",
		Password:     oldKey,
		SourceDigest: cfgMgr.RealityConfigDigest(),
	}); err != nil {
		t.Fatal(err)
	}

	fakeBin := filepath.Join(dir, "sing-box")
	_ = os.WriteFile(fakeBin, []byte("#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexec sleep 60\n"), 0755)
	mgr := singbox.NewManagerWithConfig(cfgMgr, singbox.NewInstaller(fakeBin))
	mgr.SetRuntimePaths(filepath.Join(dir, "sb.log"), filepath.Join(dir, "sb.pid"))
	t.Cleanup(func() { _ = mgr.Stop() })

	rt := &Runtime{
		cfg: &Config{
			InstallID:  "entry-1",
			PanelURL:   "https://panel.example.com",
			WSURL:      "wss://panel.example.com/api/callback/traffic/ws",
			AgentToken: strings.Repeat("a", 64),
		},
		singboxMgr: mgr,
		wgManager:  &noopWGManager{},
		commandCtx: context.Background(),
	}

	// Simulate fresh reboot: wgLeaseDeadline is zero while active route exists on disk with matching digest.
	statusPayload, _ := json.Marshal(map[string]any{"pair_id": pairID, "revision": 1})
	var statusRes CommandResult
	rt.executeWGCommand(ServerCommand{Action: "wg-v2-status", Payload: statusPayload}, func(r CommandResult) {
		if r.Type == "result" {
			statusRes = r
		}
	})
	if statusRes.ErrorCode != wgrelay.LeaseInvalidCode {
		t.Fatalf("expected LeaseInvalidCode on uninitialized lease after reboot, got %+v", statusRes)
	}
	fenced, err := cfgMgr.GetWGRoute()
	if err != nil || fenced == nil || fenced.Mode != "blocked" {
		t.Fatalf("expected fail-closed blocked mode after lease invalidation, got %+v err=%v", fenced, err)
	}

	// Advancing to rev 2 via wg-v2-guard must NOT copy rev 1 credentials.
	guardPayload, _ := json.Marshal(map[string]any{"pair_id": pairID, "revision": 2})
	if _, err := rt.executeWGV2(context.Background(), ServerCommand{Action: "wg-v2-guard", Payload: guardPayload}); err != nil {
		t.Fatalf("wg-v2-guard(rev=2) failed: %v", err)
	}
	r, err := cfgMgr.GetWGRoute()
	if err != nil || r.Password != "" || r.Port != 0 {
		t.Fatalf("expected clean empty guard for rev 2, got %+v err=%v", r, err)
	}
	if err := cfgMgr.SetWGRoute(singbox.WGRoute{
		PairID:       pairID,
		Revision:     2,
		Mode:         "active",
		Interface:    "wg0",
		Server:       "10.200.0.2",
		Port:         9388,
		Method:       "2022-blake3-aes-128-gcm",
		Password:     newKey,
		SourceDigest: cfgMgr.RealityConfigDigest(),
	}); err != nil {
		t.Fatalf("SetWGRoute(rev=2, updated endpoint) should succeed: %v", err)
	}
}

type noopWGManager struct{}

func (n *noopWGManager) Execute(context.Context, string, json.RawMessage) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (n *noopWGManager) RouteTarget(string, uint64) (string, string, int, error) {
	return "wg0", "10.200.0.2", 8388, nil
}
func (n *noopWGManager) Close() error { return nil }

func TestHandleCommandGuardsLandingWGPairAndTransparentTunnel(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "wg-relay")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgMgr := singbox.NewConfigManagerWithPaths(
		filepath.Join(dir, "singbox-config.json"),
		filepath.Join(dir, "protocols.json"),
		filepath.Join(dir, "certs"),
	)
	mgr := singbox.NewManagerWithConfig(cfgMgr, singbox.NewInstaller(filepath.Join(dir, "sing-box")))
	rt := &Runtime{
		cfg:        &Config{InstallID: "land-1", Singbox: &SingboxProcessConfig{ConfigPath: filepath.Join(dir, "singbox-config.json")}},
		singboxMgr: mgr,
	}

	// 1. Active WG v2 pair on landing must block reset-links and tunnel-start.
	wgPairRec := `{"config":{"pair_id":"0123456789abcdef0123456789abcdef","revision":1,"role":"landing"},"phase":"configured"}`
	if err := os.WriteFile(filepath.Join(stateDir, "pair.json"), []byte(wgPairRec), 0600); err != nil {
		t.Fatal(err)
	}
	var res CommandResult
	rt.handleCommand(ServerCommand{Action: "tunnel-start"}, func(r CommandResult) {
		if r.Type == "result" {
			res = r
		}
	})
	if res.Status != "error" || !strings.Contains(res.Message, "WG") {
		t.Fatalf("expected landing WG pair to block tunnel-start, got %+v", res)
	}

	// 2. Transparent PortForward landing must block tunnel-start, while allowing reset-links to reach validation.
	_ = os.Remove(filepath.Join(stateDir, "pair.json"))
	pfRec := `{"config":{"topology":"vless_forward_v1","pair_id":"0123456789abcdef0123456789abcdef","revision":1,"role":"landing"},"phase":"configured"}`
	if err := os.WriteFile(filepath.Join(stateDir, "pf.json"), []byte(pfRec), 0600); err != nil {
		t.Fatal(err)
	}
	res = CommandResult{}
	rt.handleCommand(ServerCommand{Action: "tunnel-start"}, func(r CommandResult) {
		if r.Type == "result" {
			res = r
		}
	})
	if res.Status != "error" || !strings.Contains(res.Message, "端口转发") {
		t.Fatalf("expected transparent landing to block tunnel-start, got %+v", res)
	}
}

func TestValidatePublicIPRejectsHTMLAndNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/429":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("1.2.3.4"))
		case "/html":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>1.2.3.4</body></html>"))
		case "/v6":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("2001:db8::1\n"))
		case "/v4":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("203.0.113.9\n"))
		}
	}))
	defer srv.Close()

	// Exercise the exported package API with a mock server via helper check.
	if got := api.ValidatePublicIPForTest(srv.Client(), []string{srv.URL + "/429", srv.URL + "/html", srv.URL + "/v6", srv.URL + "/v4"}, false); got != "203.0.113.9" {
		t.Fatalf("expected 203.0.113.9, got %q", got)
	}
	if got := api.ValidatePublicIPForTest(srv.Client(), []string{srv.URL + "/429", srv.URL + "/html", srv.URL + "/v4", srv.URL + "/v6"}, true); got != "2001:db8::1" {
		t.Fatalf("expected 2001:db8::1, got %q", got)
	}
}
