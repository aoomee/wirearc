package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nhooyr.io/websocket"
)

func TestReview25FailedSend(t *testing.T) {
	setupQuotaTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err == nil {
			defer conn.CloseNow()
			_, _, _ = conn.Read(ctx)
		}
	}))
	defer srv.Close()
	client, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client()})
	must23(t, err)
	client.CloseNow()
	h := GetTrafficHub()
	const id = "local-fixture"
	h.agentMu.Lock()
	h.agentConns[id] = client
	h.agentMu.Unlock()
	defer func() { h.agentMu.Lock(); delete(h.agentConns, id); h.agentMu.Unlock() }()
	h.logMu.Lock()
	before := len(h.cmdLogs)
	h.logMu.Unlock()
	for i := 0; i < 3; i++ {
		if _, err := FireCommandToNode(id, "check-agent-update", nil); err == nil {
			t.Fatal("setup: closed connection accepted write")
		}
	}
	h.logMu.Lock()
	defer h.logMu.Unlock()
	if leaked := len(h.cmdLogs) - before; leaked > 0 {
		t.Errorf("3 unsuccessful writes left %d orphan command logs", leaked)
	}
}
