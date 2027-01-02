//go:build auditv122

package service

import (
	"context"
	"encoding/json"
	"io"
	"net"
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

func auditForwardAgents(t *testing.T, port int) (context.Context, *TrafficHub, *wgrelay.Manager, database.PortForward) {
	t.Helper()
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
	if err := CreateForward(ForwardRequest{EntryUUID: "node-a", PeerUUID: landing.UUID, EntryPort: port, Mode: "wireguard", Protocol: "reality"}); err != nil {
		t.Fatal(err)
	}
	var r database.PortForward
	if err := db.First(&r).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { forwardHealth.Delete(r.ID); forgetForwardStops(r.ID) })
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	a, b := wgrelay.AuditManager(t.TempDir()), wgrelay.AuditManager(t.TempDir())
	t.Cleanup(func() { a.Close(); b.Close() })
	auditBind(t, ctx, h, r.EntryInstallID, r.EntryIdentity, secret, a)
	auditBind(t, ctx, h, r.PeerInstallID, r.PeerIdentity, peerSecret, b)
	return ctx, h, a, r
}

func TestV122WGColdStartRevision(t *testing.T) {
	t.Run("restore_confirmed_stop", auditRestoredStop)
	ctx, h, a, r := auditForwardAgents(t, 18421)
	db := database.DB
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
	landing := orig.peer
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
			t.Run("cleanup_after_emergency_rebind", func(t *testing.T) {
				// The panel's restored copy predates the last successful prepare.
				fresh.Revision += 7
				status, err := forwardCommand(ctx, sendBoundCommand, r.EntryInstallID, r.EntryIdentity, "prepare", fresh)
				if err != nil || status.Phase != "prepared" {
					t.Fatalf("cannot stage newer agent revision: %v phase=%s", err, status.Phase)
				}
				// Keep the same manager and prepared interface across re-enrollment.
				must23(t, RevokeAgentIdentity(r.EntryUUID))
				token, _, err := IssueAgentEnrollment(r.EntryUUID, true)
				must23(t, err)
				replacement, err := RedeemAgentEnrollment(r.EntryInstallID, token)
				must23(t, err)
				auditBind(t, ctx, h, r.EntryInstallID, wgHash(agentHash(replacement)), replacement, a)
				must23(t, RequestForwardRemoval(r.ID))
				must23(t, db.First(&r).Error)
				runForward(ctx, r)
				if !PortForwardNodeInUse(r.EntryUUID) {
					t.Fatal("cleanup bypassed identity confirmation")
				}
				list, err := ForwardList()
				must23(t, err)
				if len(list) != 1 || list[0].Healthy || list[0].CleanupConfirmation == "" {
					t.Fatal("missing cleanup confirmation")
				}
				must23(t, ConfirmForwardCleanup(r.ID, list[0].CleanupConfirmation))
				must23(t, db.First(&r).Error)
				runForward(ctx, r)
				if PortForwardNodeInUse(r.EntryUUID) {
					t.Fatal("authenticated cleanup did not release the entry")
				}
			})
			return
		}
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	t.Errorf("four real WSS attempts after target port change: revision %d -> %d, stuck on prepare", entry.Revision, r.Revision)
}

// Restore a snapshot taken while disabled, after a later setup opened the
// socket. A genuine removal must release both the TCP port and WG ownership.
func auditRestoredStop(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must23(t, err)
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	must23(t, ln.Close())
	ctx, _, _, route := auditForwardAgents(t, port)
	load := func() database.PortForward {
		var row database.PortForward
		must23(t, database.DB.First(&row).Error)
		return row
	}
	toggle := func(on bool) {
		must23(t, UpdateForwardMember(ForwardMemberUpdate{ID: route.ID, Enabled: &on}))
		runForward(ctx, load())
	}
	checkEcho := func() {
		c, err := net.DialTimeout("tcp4", addr, time.Second)
		must23(t, err)
		defer c.Close()
		must23(t, c.SetDeadline(time.Now().Add(time.Second)))
		_, err = c.Write([]byte("echo"))
		must23(t, err)
		buf := make([]byte, 4)
		_, err = io.ReadFull(c, buf)
		must23(t, err)
		if string(buf) != "echo" {
			t.Fatalf("wrong target response %q", buf)
		}
	}
	runForward(ctx, route)
	toggle(false)
	snapshot := load()
	if !forwardDisabledConfirmed(snapshot) {
		t.Fatal("stop not confirmed before snapshot")
	}
	toggle(true)
	checkEcho()
	forwardHealth.Delete(route.ID)
	must23(t, database.DB.Save(&snapshot).Error)
	if forwardDisabledConfirmed(snapshot) {
		t.Fatal("reused receipts after reactivation")
	}
	runForward(ctx, load())
	if !forwardDisabledConfirmed(load()) {
		t.Fatal("did not confirm both agents again")
	}
	must23(t, RequestForwardRemoval(route.ID))
	runForward(ctx, load())
	if PortForwardNodeInUse(route.EntryUUID) {
		t.Fatal("old route not released")
	}
	if c, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("listener still open after removal")
	}
	must23(t, CreateForward(ForwardRequest{EntryUUID: route.EntryUUID, PeerUUID: route.PeerUUID, EntryPort: port, Mode: route.Mode, Protocol: route.Protocol}))
	next := load()
	defer forwardHealth.Delete(next.ID)
	defer forgetForwardStops(next.ID)
	runForward(ctx, next)
	checkEcho()
}

func TestForwardPreCreationBackup(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must23(t, err)
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	must23(t, ln.Close())
	t.Helper()
	h := identityTestDB(t)
	secret := enrollTestAgent(t)
	db := database.DB
	if err := db.AutoMigrate(&database.PortForward{}, &database.WGPair{}); err != nil {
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

	if err := CreateForward(ForwardRequest{EntryUUID: "node-a", PeerUUID: landing.UUID, EntryPort: port, Mode: "wireguard", Protocol: "reality"}); err != nil {
		t.Fatal(err)
	}
	var r database.PortForward
	if err := db.First(&r).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { forwardHealth.Delete(r.ID); forgetForwardStops(r.ID) })
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	a, b := wgrelay.AuditManager(t.TempDir()), wgrelay.AuditManager(t.TempDir())
	t.Cleanup(func() { a.Close(); b.Close() })
	auditBind(t, ctx, h, r.EntryInstallID, r.EntryIdentity, secret, a)
	auditBind(t, ctx, h, r.PeerInstallID, r.PeerIdentity, peerSecret, b)
	runForward(ctx, r)
	check := func() bool { views, err := ForwardList(); must23(t, err); return len(views) == 1 && views[0].Healthy }
	if !check() {
		t.Fatal("failed to set up healthy original")
	}
	q := ForwardRecoveryRequest{EntryUUID: r.EntryUUID, PeerUUID: r.PeerUUID, EntryPort: port}
	items, err := RecoverForward(ctx, q)
	must23(t, err)
	if len(items) != 0 {
		t.Fatal("live panel route offered for cleanup")
	}
	must23(t, db.Exec("delete from port_forwards").Error)

	forwardHealth.Delete(r.ID)
	forgetForwardStops(r.ID)
	if PortForwardNodeInUse(r.EntryUUID) {
		t.Fatal("old panel did not reload")
	}
	a2, err := wgrelay.AuditReopen(a)
	must23(t, err)
	b2, err := wgrelay.AuditReopen(b)
	must23(t, err)
	t.Cleanup(func() { a2.Close(); b2.Close() })
	auditBind(t, ctx, h, r.EntryInstallID, r.EntryIdentity, secret, a2)
	auditBind(t, ctx, h, r.PeerInstallID, r.PeerIdentity, peerSecret, b2)
	testListen, err := net.Listen("tcp4", addr)
	must23(t, err)
	must23(t, testListen.Close())
	t.Log("after restarting both managers the old TCP port is available")
	must23(t, CreateForward(ForwardRequest{EntryUUID: r.EntryUUID, PeerUUID: r.PeerUUID, Mode: r.Mode, EntryPort: port, Protocol: r.Protocol}))
	var replacement database.PortForward
	must23(t, db.First(&replacement).Error)
	defer forwardHealth.Delete(replacement.ID)
	defer forgetForwardStops(replacement.ID)
	runForward(ctx, replacement)
	if check() {
		t.Fatal("test requires a conflicting agent record")
	}
	items, err = RecoverForward(ctx, q)
	must23(t, err)
	if len(items) != 1 || items[0].ID != r.ID || !items[0].Entry || !items[0].Peer {
		t.Fatalf("wrong candidates: %+v", items)
	}
	q.ID = r.ID
	q.Confirmation = "outdated"
	if _, err = RecoverForward(ctx, q); err == nil {
		t.Fatal("invalid confirmation accepted")
	}
	q.Confirmation = items[0].Confirmation
	// A route restored between inspection and confirmation is protected.
	must23(t, db.Delete(&replacement).Error)
	must23(t, db.Create(&r).Error)
	if _, err = RecoverForward(ctx, q); err == nil {
		t.Fatal("deleted restored route")
	}
	must23(t, db.Delete(&r).Error)
	must23(t, db.Create(&replacement).Error)
	_, err = RecoverForward(ctx, q)
	must23(t, err)
	if _, err = RecoverForward(ctx, q); err == nil {
		t.Fatal("replayed cleanup confirmation")
	}
	must23(t, db.First(&replacement).Error)
	runForward(ctx, replacement)
	if !check() {
		t.Fatal("same-port replacement failed after cleanup")
	}
	c, err := net.DialTimeout("tcp4", addr, time.Second)
	must23(t, err)
	c.Close()

}

func TestForwardQuotaAndDeletionOverWSS(t *testing.T) {
	for _, quotaSide := range []string{"entry", "peer"} {
		for _, after := range []string{"resume", "delete"} {
			t.Run(quotaSide+"/"+after, func(t *testing.T) {
				ln, e := net.Listen("tcp4", "127.0.0.1:0")
				must23(t, e)
				addr := ln.Addr().String()
				port := ln.Addr().(*net.TCPAddr).Port
				must23(t, ln.Close())
				ctx, _, _, r := auditForwardAgents(t, port)
				db := database.DB
				tick := func() { var row database.PortForward; must23(t, db.First(&row).Error); runForward(ctx, row) }
				connected := func() bool {
					c, e := net.DialTimeout("tcp4", addr, time.Second)
					if e != nil {
						return false
					}
					c.Close()
					return true
				}
				tick()
				if !connected() {
					t.Fatal("initial listener missing")
				}
				forwardHealth.Delete(r.ID)
				forgetForwardStops(r.ID)
				must23(t, db.Model(&r).Updates(map[string]any{"entry_removed": true, "peer_removed": true}).Error)
				node := r.EntryUUID
				if quotaSide == "peer" {
					node = r.PeerUUID
				}
				setQuota := func(block bool) {
					must23(t, db.Model(&database.NodePool{}).Where("uuid=?", node).Update("traffic_threshold_reached", block).Error)
				}
				setQuota(true)
				tick()
				v, ok := forwardHealth.Load(r.ID)
				if !ok || v.(forwardObservation).quotaStop == nil {
					t.Fatal("no stop")
				}
				stop := v.(forwardObservation).quotaStop
				stop.mu.Lock()
				done := stop.entryDone && stop.peerDone
				stop.mu.Unlock()
				if !done || connected() || len(forwardSubscriptions(SubscriptionVisibilityConfig{})) != 0 {
					t.Fatal("quota did not revoke forwarding")
				}
				if after == "delete" {
					must23(t, RequestForwardRemoval(r.ID))
				}
				setQuota(false)
				tick()
				if after == "delete" {
					if PortForwardNodeInUse(r.EntryUUID) || connected() {
						t.Fatal("route not deleted")
					}
				} else if !connected() {
					t.Fatal("route not resumed")
				}
			})
		}
	}
}

// A lost reply between the two removals must neither replay the old approval
// nor prevent the administrator from finishing the remaining side.
func TestForwardRecoveryPartial(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must23(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	must23(t, ln.Close())
	ctx, h, _, r := auditForwardAgents(t, port)
	db := database.DB
	must23(t, db.AutoMigrate(&database.WGPair{}))
	runForward(ctx, r)
	must23(t, db.Delete(&r).Error)
	q := ForwardRecoveryRequest{EntryUUID: r.EntryUUID, PeerUUID: r.PeerUUID, EntryPort: port}
	items, err := RecoverForward(ctx, q)
	must23(t, err)
	if len(items) != 1 || !items[0].Entry || !items[0].Peer {
		t.Fatal("missing orphan")
	}
	// A second entry sharing this landing and port must not see its peer record.
	other := database.NodePool{UUID: "other", InstallID: "dddddddddddd", RoutingType: 1, IPV4: "198.51.100.9"}
	must23(t, db.Create(&other).Error)
	token, _, err := IssueAgentEnrollment(other.UUID, false)
	must23(t, err)
	secret, err := RedeemAgentEnrollment(other.InstallID, token)
	must23(t, err)
	mgr := wgrelay.AuditManager(t.TempDir())
	defer mgr.Close()
	auditBind(t, ctx, h, other.InstallID, wgHash(agentHash(secret)), secret, mgr)
	foreign := q
	foreign.EntryUUID = other.UUID
	wrong, err := RecoverForward(ctx, foreign)
	must23(t, err)
	if len(wrong) != 0 {
		t.Fatal("unrelated landing record exposed")
	}
	prev := q
	prev.ID, prev.Confirmation = r.ID, items[0].Confirmation
	_, err = forwardCommand(ctx, sendBoundCommand, r.EntryInstallID, r.EntryIdentity, "remove", wgrelay.Payload{PairID: r.ID, Revision: r.Revision})
	must23(t, err)
	if _, err = RecoverForward(ctx, prev); err == nil {
		t.Fatal("accepted obsolete approval")
	}
	items, err = RecoverForward(ctx, q)
	must23(t, err)
	if len(items) != 1 || items[0].Entry || !items[0].Peer {
		t.Fatal("expected only landing")
	}
	prev.Confirmation = items[0].Confirmation
	_, err = RecoverForward(ctx, prev)
	must23(t, err)
	after, err := RecoverForward(ctx, q)
	must23(t, err)
	if len(after) != 0 {
		t.Fatal("partial cleanup did not converge")
	}
}

func TestScanForwardResidualsAndRetire(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must23(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	must23(t, ln.Close())
	ctx, _, _, r := auditForwardAgents(t, port)
	db := database.DB
	must23(t, db.AutoMigrate(&database.WGPair{}))
	// Add an offline unbound node to verify scan skips it without failing.
	offline := database.NodePool{UUID: "offline-1", Name: "离线节点", RoutingType: 1, IPV4: "198.51.100.88"}
	must23(t, db.Create(&offline).Error)

	runForward(ctx, r)
	cleanScan, err := ScanForwardResiduals(ctx)
	must23(t, err)
	if len(cleanScan.Records) != 0 || cleanScan.Scanned != 2 || !strings.Contains(strings.Join(cleanScan.Skipped, ","), "离线节点（离线或未绑定）") {
		t.Fatalf("unexpected live scan result: %+v", cleanScan)
	}
	// Simulate backup restore losing the port_forwards row.
	must23(t, db.Delete(&r).Error)
	scan, err := ScanForwardResiduals(ctx)
	must23(t, err)
	if len(scan.Records) != 1 {
		t.Fatalf("expected 1 orphan from auto-scan, got %+v", scan)
	}
	item := scan.Records[0]
	if item.ID != r.ID || item.EntryPort != port || item.EntryUUID != r.EntryUUID || item.PeerUUID != r.PeerUUID || !item.Entry || !item.Peer || item.Confirmation == "" {
		t.Fatalf("unexpected scanned item: %+v", item)
	}
	// Retiring with the scanned confirmation works directly through RecoverForward.
	_, err = RecoverForward(ctx, ForwardRecoveryRequest{
		EntryUUID: item.EntryUUID, PeerUUID: item.PeerUUID, EntryPort: item.EntryPort,
		ID: item.ID, Confirmation: item.Confirmation,
	})
	must23(t, err)
	after, err := ScanForwardResiduals(ctx)
	must23(t, err)
	if len(after.Records) != 0 {
		t.Fatalf("expected 0 orphans after retire, got %+v", after)
	}
}

// Use the production proxy and authenticated Agent command path. Only the
// kernel tunnel and remote target are replaced by the audit loopback fixture.
func TestRelayCanvasTelemetryOverWSS(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must23(t, err)
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	must23(t, ln.Close())

	// The fixture creates a dormant standalone route. Only activate the new
	// canvas branch so that its traffic cannot be attributed to the first one.
	ctx, _, _, dormant := auditForwardAgents(t, 1+port%65535)
	db := database.DB
	must23(t, db.AutoMigrate(&database.ForwardGroup{}))
	change := CanvasChange{
		Port: port, Protocol: dormant.Protocol, PeerUUID: dormant.PeerUUID,
		Entries: []CanvasEntry{{UUID: dormant.EntryUUID, Mode: "wireguard"}},
	}
	canvasID, err := ApplyCanvas(CanvasRequest{Name: "回环联调", Changes: []CanvasChange{change}})
	must23(t, err)
	var route database.PortForward
	must23(t, db.First(&route, "entry_port = ?", port).Error)
	t.Cleanup(func() { forwardHealth.Delete(route.ID); forgetForwardStops(route.ID) })
	sample := func() ForwardGroupView {
		t.Helper()
		var current database.PortForward
		must23(t, db.First(&current, "id = ?", route.ID).Error)
		runForward(ctx, current)
		reconcileForwardGroups(ctx)
		routes, err := ForwardList()
		must23(t, err)
		for _, r := range routes {
			if r.ID == dormant.ID && (r.ThroughputBPS != nil || r.SampledAt != 0) {
				t.Fatal("canvas measurements leaked into an unrelated route")
			}
		}
		groups, err := ForwardGroupsWithRoutes(routes)
		must23(t, err)
		if len(groups) != 1 || groups[0].CanvasID != canvasID || len(groups[0].Members) != 1 {
			t.Fatal("wrong canvas membership")
		}
		g := groups[0]
		r := g.Members[0]
		if !r.Healthy || !r.IsGroupActive || r.LatencyMs <= 0 || r.SampledAt == 0 {
			t.Fatalf("missing verified route or latency: %s", r.Status)
		}
		return g
	}
	initial := sample()
	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	must23(t, err)
	defer conn.Close()
	must23(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	payload := strings.Repeat("wirearc", 4096)
	_, err = io.WriteString(conn, payload)
	must23(t, err)
	out := make([]byte, len(payload))
	_, err = io.ReadFull(conn, out)
	must23(t, err)
	if string(out) != payload {
		t.Fatal("forwarded bytes did not match")
	}
	time.Sleep(1100 * time.Millisecond)
	live := sample()
	member := live.Members[0]
	if member.ThroughputBPS == nil || *member.ThroughputBPS <= 0 || member.ActiveConns != 1 || member.SampledAt <= initial.Members[0].SampledAt {
		t.Fatal("active TCP stream was not reported over WSS")
	}
	must23(t, conn.Close())
	time.Sleep(1100 * time.Millisecond)
	idle := sample()
	if r := idle.Members[0]; r.ThroughputBPS == nil || *r.ThroughputBPS != 0 || r.ActiveConns != 0 {
		t.Fatal("previous traffic was still being reported after idle")
	}
	if initial.CanvasVersion != live.CanvasVersion || live.CanvasVersion != idle.CanvasVersion {
		t.Fatal("telemetry invalidated an unchanged draft")
	}
	change.ID, change.Version, change.Delete = initial.ID, initial.CanvasVersion, true
	_, err = ApplyCanvas(CanvasRequest{ID: canvasID, Name: initial.CanvasName, Changes: []CanvasChange{change}})
	must23(t, err)
	var pending database.PortForward
	must23(t, db.First(&pending, "id = ?", route.ID).Error)
	runForward(ctx, pending)
	if c, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("listener survived canvas removal")
	}
}
