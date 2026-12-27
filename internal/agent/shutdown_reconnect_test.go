package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"nhooyr.io/websocket"
	"wirearc/internal/agent/singbox"
)

// Exercise real signals only in an isolated subprocess. The first connection
// is dropped, then SIGTERM arrives during the failed reconnect.
func TestAgentShutdownDuringReconnect(t *testing.T) {
	if os.Getenv("WIREARC_TEST_SIGNAL_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAgentShutdownDuringReconnect$")
		c.Env = append(os.Environ(), "WIREARC_TEST_SIGNAL_CHILD=1")
		c.Dir = t.TempDir()
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("reconnect prevented shutdown: %v %s", err, out)
		}
		return
	}
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"wirearc-agent"}})
			if err != nil {
				t.Error(err)
				return
			}
			c.CloseNow()
			return
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Error(err)
		}
		w.WriteHeader(503)
	}))
	defer srv.Close()
	d := t.TempDir()
	if err := os.WriteFile(d+"/counter", []byte("23\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// The fixture intentionally fails local config preflight so no network
	// listeners or external executables are needed for this signal test.
	cm := singbox.NewConfigManagerWithPaths(d+"/core", d+"/cache", d+"/certs")
	cm.Protocols.SetEnabled("socks5", true)
	cm.Protocols.Socks5.Port = 12345
	if err := os.WriteFile(d+"/core.wg-route.json", []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Interface: "test", InstallID: "fixture", WSURL: "ws" + strings.TrimPrefix(srv.URL, "http"), Protocols: cm.Protocols}
	rt := NewRuntime(cfg, nil)
	rt.reporter.onConnect = nil
	rt.collector.openCounterFn = func(string, string) (*os.File, error) { return os.Open(d + "/counter") }
	rt.singboxMgr = singbox.NewManagerWithConfig(cm, singbox.NewInstaller(os.Args[0]))
	rt.singboxMgr.SetRuntimePaths(d+"/log", d+"/pid")
	if err := rt.Run(); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() < 2 || rt.collector.rxFile != nil || rt.reporter.IsConnected() {
		t.Fatal("incomplete disconnect cleanup")
	}
}
