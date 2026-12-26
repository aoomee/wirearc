package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"nhooyr.io/websocket"
	"strings"
	"testing"
	"time"
	"wirearc/internal/agent/singbox"
)

func TestOnlineDiscoveryDoesNotBlockTrafficAndRetriesOnReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	frames := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"wirearc-agent"}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			var msg struct {
				Type    string
				Payload struct{ Links map[string]string }
			}
			if json.Unmarshal(data, &msg) != nil {
				return
			}
			if msg.Type == "node_online" && len(msg.Payload.Links) == 0 {
				frames <- "empty"
			} else {
				frames <- msg.Type
			}
		}
	}))
	defer srv.Close()
	rt := NewRuntime(&Config{WSURL: "ws" + strings.TrimPrefix(srv.URL, "http"), InstallID: "fixture"}, nil)
	defer rt.reporter.Close()
	d := t.TempDir()
	cm := singbox.NewConfigManagerWithPaths(d+"/core.json", "", "")
	cm.Protocols.SetEnabled("socks5", true)
	if e := rt.generateProtocolCredentials(cm.Protocols, "socks5", 31234); e != nil {
		t.Fatal(e)
	}
	rt.singboxMgr = singbox.NewManagerWithConfig(cm, singbox.NewInstaller(d+"/unused"))
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	rt.lookupIPs = func(ctx context.Context) (string, string) {
		started <- struct{}{}
		select {
		case <-ctx.Done():
			return "", ""
		case <-release:
			return "198.51.100.5", ""
		}
	}
	next := func(want string) {
		t.Helper()
		select {
		case got := <-frames:
			if got != want {
				t.Fatalf("frame %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := rt.reporter.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := rt.reporter.SendLiveMessage(ctx, 0, 0, 0, 0, "boot"); err != nil {
		t.Fatal(err)
	}
	next("")
	if err := rt.reporter.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	close(release)
	next("node_online")
}

func TestTunnelCommandsExecuteInWireOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first := make(chan struct{})
	release := make(chan struct{})
	second := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"wirearc-agent"}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		for _, action := range []string{"tunnel-start", "tunnel-stop"} {
			data, _ := json.Marshal(ServerCommand{Type: "command", CommandID: action, Action: action})
			if c.Write(ctx, websocket.MessageText, data) != nil {
				return
			}
		}
		_, _, _ = c.Read(ctx)
	}))
	defer srv.Close()
	rep := NewReporter(&Config{WSURL: "ws" + strings.TrimPrefix(srv.URL, "http"), InstallID: "fixture"})
	defer rep.Close()
	rep.SetCommandHandler(func(cmd ServerCommand, _ func(CommandResult)) {
		switch cmd.Action {
		case "tunnel-start":
			close(first)
			select {
			case <-release:
			case <-ctx.Done():
			}
		case "tunnel-stop":
			close(second)
		}
	})
	if err := rep.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-second:
		t.Fatal("stop overtook pending start")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case <-second:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
