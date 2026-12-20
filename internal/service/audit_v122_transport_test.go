//go:build auditv122

package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nhooyr.io/websocket"

	"wirearc/internal/agent"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

func auditBind(t *testing.T, ctx context.Context, h *TrafficHub, id, identity, secret string, m *wgrelay.Manager) {
	t.Helper()
	ready := make(chan struct{})
	finished := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		defer close(finished)
		sess, e := authenticateAgentRequest(req)
		if e != nil {
			w.WriteHeader(401)
			return
		}
		c, e := websocket.Accept(w, req, nil)
		if e != nil {
			return
		}
		defer c.CloseNow()
		h.agentMu.Lock()
		h.agentConns[id] = c
		h.agentSessions[c] = sess
		h.agentMu.Unlock()
		close(ready)
		for {
			_, data, e := c.Read(req.Context())
			if e != nil {
				return
			}
			var reply AgentCommandResult
			if json.Unmarshal(data, &reply) == nil {
				h.acceptAgentResult(c, id, reply)
			}
		}
	}))
	t.Cleanup(srv.Close)
	headers := requestAgent(id, secret, true).Header
	headers.Set(AgentCapabilityHeader, WGRelayCapability+",vless-forward-v1")
	client, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client(), HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseNow(); <-finished })
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("agent did not connect")
	}
	if !forwardAgentReady(id, identity) {
		t.Fatal("not ready")
	}

	handler := agent.AuditHandler(id, secret, m)
	end := make(chan struct{})
	go func() {
		defer close(end)
		for {
			_, raw, e := client.Read(ctx)
			if e != nil {
				return
			}
			var cmd agent.ServerCommand
			if json.Unmarshal(raw, &cmd) != nil {
				return
			}
			handler(cmd, func(reply agent.CommandResult) {
				reply.CommandID = cmd.CommandID
				data, _ := json.Marshal(reply)
				_ = client.Write(ctx, websocket.MessageText, data)
			})
		}
	}()
	t.Cleanup(func() { client.CloseNow(); <-end })
}

func TestV122WGColdStartRevision(t *testing.T) {
	h := identityTestDB(t)
	secret := enrollTestAgent(t)
	db := database.DB
	if err := db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "node-a").Update("ipv4", "198.51.100.1").Error; err != nil {
		t.Fatal(err)
	}
	landing := database.NodePool{UUID: "target", Name: "landing", InstallID: "cccccccccccc", IPV4: "198.51.100.3", RoutingType: 2, Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.3:443?security=reality"}}
	if err := db.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}

	token, _, err := IssueAgentEnrollment(landing.UUID, false)
	if err != nil {
		t.Fatal(err)
	}
	peerSecret, err := RedeemAgentEnrollment(landing.InstallID, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(ForwardRequest{EntryUUID: "node-a", PeerUUID: landing.UUID, EntryPort: 18421, Mode: "wireguard", Protocol: "reality"}); err != nil {
		t.Fatal(err)
	}
	var r database.PortForward
	if err := db.First(&r).Error; err != nil {
		t.Fatal(err)
	}
	defer forwardHealth.Delete(r.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	a, b := wgrelay.AuditManager(t.TempDir()), wgrelay.AuditManager(t.TempDir())
	t.Cleanup(func() { a.Close(); b.Close() })
	auditBind(t, ctx, h, r.EntryInstallID, r.EntryIdentity, secret, a)
	auditBind(t, ctx, h, r.PeerInstallID, r.PeerIdentity, peerSecret, b)
	orig, err := forwardNodes(db, r)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := forwardPayloads(r, orig)
	entry.PeerPort = 0
	if _, err := forwardCommand(ctx, sendBoundCommand, r.EntryInstallID, r.EntryIdentity, "prepare", entry); err != nil {
		t.Fatal(err)
	}
	// During a panel restart, the landing's target port changes.
	landing.Links["reality"] = strings.Replace(landing.Links["reality"], ":443?", ":8443?", 1)
	if err := db.Model(&landing).Select("Links").Updates(&landing).Error; err != nil {
		t.Fatal(err)
	}
	next, err := forwardNodes(db, r)
	if err != nil || next.port != 8443 {
		t.Fatal("wrong target", err)
	}
	forwardHealth.Delete(r.ID)
	for i := 0; i < 4; i++ {
		runForward(ctx, r)
		if err := db.First(&r).Error; err != nil {
			t.Fatal(err)
		}
		if r.Revision > entry.Revision {
			fresh, _ := forwardPayloads(r, next)
			fresh.PeerPort = 0
			status, err := forwardCommand(ctx, sendBoundCommand, r.EntryInstallID, r.EntryIdentity, "prepare", fresh)
			if err != nil || status.Phase != "prepared" {
				t.Fatalf("new revision was not accepted: %v phase=%s", err, status.Phase)
			}
			return
		}
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	t.Errorf("four real WSS attempts after target port change: revision %d -> %d, stuck on prepare", entry.Revision, r.Revision)
}
