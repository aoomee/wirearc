package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"wirearc/internal/agent/singbox"
)

func resetFixture(t *testing.T) (*Runtime, *singbox.ConfigManager) {
	t.Helper()
	d := t.TempDir()
	bin := d + "/sing-box"
	if err := os.WriteFile(bin, []byte(`#!/bin/sh
if [ "$1" = check ]; then exit 0; fi
if ! grep -q original-socks "$3"; then exit 1; fi
exec sleep 60
`), 0700); err != nil {
		t.Fatal(err)
	}
	cm := singbox.NewConfigManagerWithPaths(d+"/core.json", d+"/cache.json", d)
	cm.Protocols.SetEnabled("socks5", true)
	cm.Protocols.Socks5.Port = 39901
	cm.Protocols.Socks5.Username = "fixture"
	cm.Protocols.Socks5.Password = "original-socks"
	cm.Protocols.SetEnabled("trojan", true)
	cm.Protocols.Trojan.Port = 39902
	cm.Protocols.Trojan.Password = "original-trojan"
	if err := cm.GenerateAndSave(); err != nil {
		t.Fatal(err)
	}
	if err := cm.SaveToCache(); err != nil {
		t.Fatal(err)
	}
	mgr := singbox.NewManagerWithConfig(cm, singbox.NewInstaller(bin))
	mgr.SetRuntimePaths(d+"/log", d+"/pid")
	t.Cleanup(func() { mgr.Stop() })
	if err := mgr.StartAndVerify(context.Background(), 80*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{InstallID: "demo", Protocols: cm.Protocols}
	return &Runtime{cfg: cfg, singboxMgr: mgr, reporter: NewReporter(cfg), lookupIPs: func(context.Context) (string, string) { return "192.0.2.1", "" }}, cm
}

func invokeReset(rt *Runtime, body string) CommandResult {
	var res CommandResult
	rt.executeResetLinks(ServerCommand{Action: "reset-links", Payload: []byte(body)}, func(r CommandResult) {
		if r.Type == "result" {
			res = r
		}
	})
	return res
}

func TestManualResetFailurePreservesPreviousService(t *testing.T) {
	rt, cm := resetFixture(t)
	before := rt.singboxMgr.Status().PID
	if invokeReset(rt, `{"protocols":["socks5","invalid"]}`).Status != "error" || rt.singboxMgr.Status().PID != before {
		t.Fatal("invalid batch interrupted service")
	}
	if invokeReset(rt, `{"protocols":["socks5"]}`).Status != "error" {
		t.Fatal("failed child acknowledged")
	}
	if !rt.singboxMgr.IsRunning() || cm.Protocols.Socks5.Password != "original-socks" || rt.cfg.Protocols != cm.Protocols {
		t.Fatal("old service not restored")
	}
	if err := cm.LoadFromCache(); err != nil || cm.Protocols.Socks5.Password != "original-socks" {
		t.Fatal("previous boot cache lost")
	}
}

func TestQuotaResetRotatesLocalProtocolsDespiteStalePanel(t *testing.T) {
	rt, cm := resetFixture(t)
	result := invokeReset(rt, `{"protocols":["trojan"],"reason":"traffic-threshold-stop"}`)
	if err := cm.LoadFromCache(); err != nil {
		t.Fatal(err)
	}
	if cm.Protocols.Socks5.Password == "original-socks" || cm.Protocols.Trojan.Password == "original-trojan" {
		t.Fatal("initial credentials still valid after quota stop")
	}
	if result.Status != "error" || rt.singboxMgr.IsRunning() {
		t.Fatal("failed child must stay stopped and signal retry")
	}
}

func TestBootDoesNotRestoreRotatedCredentials(t *testing.T) {
	d := t.TempDir()
	cm := singbox.NewConfigManagerWithPaths(d+"/core", d+"/cache", d)
	initial := singbox.DefaultProtocolConfig()
	initial.SetEnabled("socks5", true)
	initial.Socks5.Password = "old"
	rt := &Runtime{cfg: &Config{Protocols: initial}}
	if err := rt.loadBootProtocols(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	next := cm.ProtocolCandidate()
	next.Protocols.Socks5.Password = "rotated"
	if err := next.SaveToCache(); err != nil {
		t.Fatal(err)
	}
	if err := rt.loadBootProtocols(context.Background(), cm); err != nil || rt.cfg.Protocols.Socks5.Password != "rotated" {
		t.Fatal("boot restored outdated credentials", err)
	}
}

func TestInvalidBootInventoryRetriesWithoutRestoringSeed(t *testing.T) {
	d := t.TempDir()
	path := d + "/cache"
	cm := singbox.NewConfigManagerWithPaths(d+"/core", path, d)
	initial := singbox.DefaultProtocolConfig()
	initial.SetEnabled("socks5", true)
	initial.Socks5.Password = "obsolete"
	for _, body := range []string{"null", "{}", `{"enabled_protocols":null}`} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if cm.LoadFromCache() == nil {
			t.Fatal("accepted missing inventory")
		}
	}
	for _, port := range []string{"0", "65536", "1080"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"status":"success","data":{"protocols":{"enabled":["ss","socks5"]},"ports":{"ss":8388,"socks5":%s}}}`, port)
		}))
		rt := &Runtime{cfg: &Config{PanelURL: srv.URL, InstallID: "test", Protocols: initial}}
		err := rt.loadBootProtocols(context.Background(), cm)
		srv.Close()
		if port != "1080" {
			if err == nil || cm.LoadFromCache() == nil {
				t.Fatal("partial init persisted")
			}
			continue
		}
		if err != nil || cm.LoadFromCache() != nil || !cm.Protocols.IsEnabled("ss") || cm.Protocols.Socks5.Port != 1080 || cm.Protocols.Socks5.Password == "" || cm.Protocols.Socks5.Password == "obsolete" {
			t.Fatal("corrected inventory did not recover", err)
		}
	}
	cm.Protocols = singbox.DefaultProtocolConfig()
	if cm.SaveToCache() != nil || cm.LoadFromCache() != nil || len(cm.Protocols.EnabledProtocolList()) != 0 {
		t.Fatal("explicit empty inventory must remain disabled")
	}
}
