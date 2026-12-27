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
	"wirearc/internal/database"
)

func TestRecheckQuotaRefusal(t *testing.T) {
	for _, state := range []string{"ordinary", "empty-inventory", "disabled-entry", "disabled-landing", "removing"} {
		t.Run(state, func(t *testing.T) { checkQuotaRefusal(t, state) })
	}
}

func checkQuotaRefusal(t *testing.T, state string) {
	c, _, _ := setupQuotaTestEnv(t)
	n := database.NodePool{UUID: "ordinary", InstallID: "cccccccccccc", Name: "ordinary", RoutingType: 1, TrafficLimit: 100, TrafficThresholdEnabled: true, TrafficThresholdPercent: 80, Links: map[string]string{"reality": "fixture"}}
	if state == "empty-inventory" {
		n.Links = nil
	}
	if state == "disabled-landing" {
		n.RoutingType = 2
	}
	must23(t, c.db.Create(&n).Error)
	if state != "ordinary" && state != "empty-inventory" {
		r := database.PortForward{ID: "old", EntryUUID: n.UUID, PeerUUID: "other", EntryPort: 18443, Mode: "public", Protocol: "reality", Removing: state == "removing"}
		if state == "disabled-landing" {
			r.EntryUUID, r.PeerUUID = r.PeerUUID, r.EntryUUID
			r.Mode = "wireguard"
		}
		must23(t, c.db.Create(&r).Error)
		if !r.Removing {
			must23(t, c.db.Model(&r).Update("enabled", false).Error)
		}
		if !PortForwardNodeInUse(n.UUID) {
			t.Fatal("must retain node dependency until removal")
		}
	}
	h := GetTrafficHub()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	accepted := make(chan bool, 1)
	ready := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		defer conn.CloseNow()
		h.agentMu.Lock()
		h.agentConns[n.InstallID] = conn
		h.agentMu.Unlock()
		close(ready)
		for {
			_, data, e := conn.Read(ctx)
			if e != nil {
				return
			}
			var reply AgentCommandResult
			if json.Unmarshal(data, &reply) == nil {
				accepted <- h.acceptAgentResult(conn, n.InstallID, reply)
			}
		}
	}))
	defer srv.Close()
	client, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client()})
	must23(t, err)
	defer client.CloseNow()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !CheckAndHandleNodeTrafficThresholdRealtime(n.InstallID, 90, 0) {
		t.Fatal("breach not detected")
	}
	var stored database.NodePool
	must23(t, c.db.First(&stored, "uuid = ?", n.UUID).Error)
	if !stored.TrafficThresholdActionPending || stored.ThresholdCommandID == "" {
		t.Fatal("direct credential reset skipped before agent confirmation")
	}
	_, data, err := client.Read(ctx)
	must23(t, err)
	var cmd AgentCommand
	must23(t, json.Unmarshal(data, &cmd))
	payload, ok := cmd.Payload.(map[string]any)
	if !ok || payload["reason"] != "traffic-threshold-stop" {
		t.Fatal("missing quota reset reason")
	}
	if cmd.Action != "reset-links" {
		t.Fatal(cmd.Action)
	}
	reply, _ := json.Marshal(AgentCommandResult{CommandID: cmd.CommandID, Status: "error", Type: "result", Message: "simulated operation failure"})
	must23(t, client.Write(ctx, websocket.MessageText, reply))
	select {
	case ok := <-accepted:
		if !ok {
			t.Fatal("agent reply ignored")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for i := 0; i < 5; i++ {
		CheckAndHandleNodeTrafficThresholdRealtime(n.InstallID, int64(91+i), 0)
	}
	must23(t, c.db.First(&stored, "uuid = ?", n.UUID).Error)
	h.logMu.Lock()
	sent := len(h.cmdLogs)
	h.logMu.Unlock()
	if !stored.TrafficThresholdReached || !stored.TrafficThresholdActionPending || sent != 1 || stored.ThresholdRetryAt <= time.Now().Unix() {
		t.Fatalf("refusal must leave a single backed-off stop, pending=%v sent=%d", stored.TrafficThresholdActionPending, sent)
	}
	// Simulate a retry, a timeout, then a late successful reply to the obsolete command.
	retry := func() AgentCommand {
		t.Helper()
		must23(t, c.db.Model(&n).Update("threshold_retry_at", 0).Error)
		CheckAndHandleNodeTrafficThresholdRealtime(n.InstallID, 96, 0)
		_, data, err := client.Read(ctx)
		must23(t, err)
		var next AgentCommand
		must23(t, json.Unmarshal(data, &next))
		return next
	}
	expired, current := retry(), retry()
	for _, r := range []AgentCommand{expired, current} {
		data, err := json.Marshal(AgentCommandResult{CommandID: r.CommandID, Status: "ok", Type: "result"})
		must23(t, err)
		must23(t, client.Write(ctx, websocket.MessageText, data))
		select {
		case ok := <-accepted:
			if !ok {
				t.Fatal("owner rejected")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		must23(t, c.db.First(&stored, "uuid = ?", n.UUID).Error)
		if !stored.TrafficThresholdReached || stored.TrafficThresholdActionPending != (r.CommandID == expired.CommandID) {
			t.Fatal("incorrect command acknowledged")
		}
	}
}

func TestThresholdNotificationAfterDatabaseShutdown(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	notify := currentThresholdNotifier()
	if notify.db != c.db || notify.log == nil {
		t.Fatal("notification did not capture its dependencies")
	}
	original := database.DB
	defer func() { database.DB = original }()
	database.DB = nil
	if currentThresholdNotifier().send("offline", 95, 96, 95, 100) || notify.send("disabled", 95, 96, 95, 100) {
		t.Fatal("unconfigured notification reported success")
	}
}
