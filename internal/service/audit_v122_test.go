package service

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"

	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
	"wirearc/internal/ddns"
	"wirearc/internal/logger"
)

func auditRelay(t *testing.T, mode string) (*gorm.DB, database.PortForward) {
	t.Helper()
	db := forwardMatrix(t)
	orig := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = orig; DeleteNodeTrafficThresholdConfig("xxxxxxxxxxxx") })
	if err := db.AutoMigrate(&database.WGPair{}, &database.WGPairNode{}); err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(ForwardRequest{EntryUUID: "a", PeerUUID: "x", Mode: mode, EntryPort: 17432, Protocol: "reality"}); err != nil {
		t.Fatal(err)
	}
	var r database.PortForward
	if err := db.First(&r).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { forwardHealth.Delete(r.ID) })
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", "x").Updates(map[string]any{"traffic_limit": 100, "traffic_up": 90, "traffic_threshold_enabled": true, "traffic_threshold_percent": 95}).Error; err != nil {
		t.Fatal(err)
	}
	return db, r
}

func auditBreach(t *testing.T) {
	t.Helper()
	if !CheckAndHandleNodeTrafficThresholdRealtime("xxxxxxxxxxxx", 96, 0) {
		t.Fatal("expected a live quota breach")
	}
}

func TestV122WGQuotaDuringRenewal(t *testing.T) {
	for _, renew := range []bool{true, false} {
		t.Run(map[bool]string{true: "renewal", false: "setup"}[renew], func(t *testing.T) { testWGQuotaStop(t, renew) })
	}
}

func testWGQuotaStop(t *testing.T, renew bool) {
	db, r := auditRelay(t, "wireguard")
	target, err := forwardNodes(db, r)
	if err != nil {
		t.Fatal(err)
	}
	if renew {
		if err := db.Model(&r).Updates(map[string]any{"entry_removed": false, "peer_removed": false}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.First(&r).Error; err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, activeRev: r.Revision, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target)})
	}
	startRev := r.Revision
	removed := make(chan string, 4)
	orig := forwardSendFn
	defer func() { forwardSendFn = orig }()
	var seq []string
	var over, activated bool
	forwardSendFn = func(ctx context.Context, id, hash, action string, payload any) (json.RawMessage, error) {
		p := payload.(wgrelay.Payload)
		if action == "wg-forward-remove" {
			if p.Revision != startRev+1 || hash == "" {
				t.Errorf("unexpected remove %d or missing binding", p.Revision)
			}
			removed <- id
			return json.Marshal(wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "removed"})
		}
		seq = append(seq, action)
		if action == "wg-forward-verify" {
			auditBreach(t)
			var n database.NodePool
			if err := db.First(&n, "uuid = ?", "x").Error; err != nil || !n.TrafficThresholdReached || !n.TrafficThresholdActionPending {
				t.Fatalf("bad threshold %v", err)
			}
			over = true
		}
		if action == "wg-forward-activate" && over {
			activated = true
		}
		return json.Marshal(wgrelay.Status{PairID: p.PairID, Revision: p.Revision, PublicKey: "fixture", Phase: "active", ProxyListening: true, TargetTCPVerified: true})
	}
	runForward(context.Background(), r)
	v, ok := forwardHealth.Load(r.ID)
	marked := ok && v.(forwardObservation).fresh(time.Now())
	if err := db.First(&r).Error; err != nil {
		t.Fatal(err)
	}
	runForward(context.Background(), r)
	if !over {
		t.Fatal("missing probe")
	}
	if r.Revision != startRev+2 || marked {
		t.Errorf("unsafe recovery revision %d or healthy=%v", r.Revision, marked)
	}
	pending := map[string]bool{r.EntryInstallID: true, r.PeerInstallID: true}
	for len(pending) > 0 {
		select {
		case id := <-removed:
			delete(pending, id)
		case <-time.After(time.Second):
			t.Fatalf("missing removes: %v", pending)
		}
	}
	if activated {
		t.Errorf("activate sent AFTER committed quota stop, healthy=%v, including next tick: %v", marked, seq)
	}
}

func TestV122ThresholdAckAfterDisable(t *testing.T) {
	db, _ := auditRelay(t, "public")
	fired := false
	if err := db.Callback().Query().After("gorm:query").Register("audit:disable", func(q *gorm.DB) {
		if q.Statement.Table != "port_forwards" || fired {
			return
		}
		if _, ok := q.Statement.Dest.(*[]database.PortForward); !ok {
			return
		}
		fired = true
		if err := db.Model(&database.NodePool{}).Where("uuid = ?", "x").Updates(map[string]any{"traffic_threshold_percent": 0, "traffic_threshold_enabled": false, "traffic_threshold_reached": false, "traffic_threshold_action_pending": false}).Error; err != nil {
			t.Fatal(err)
		}
		ReconcileNodeTrafficThresholdAfterConfigChange("x")
	}); err != nil {
		t.Fatal(err)
	}
	auditBreach(t)
	var n database.NodePool
	if err := db.First(&n, "uuid = ?", "x").Error; err != nil || !fired || n.TrafficThresholdEnabled {
		t.Fatalf("bad setup %v", err)
	}
	if n.TrafficThresholdReached {
		t.Errorf("stale stop acknowledgement reasserted reached=%v while enabled=%v percent=%d", n.TrafficThresholdReached, n.TrafficThresholdEnabled, n.TrafficThresholdPercent)
	}
}

func TestV122FlushSnapshotOrder(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_limit": 100, "traffic_threshold_enabled": true, "traffic_threshold_percent": 80}).Error; err != nil {
		t.Fatal(err)
	}
	h := GetTrafficHub()
	id := "aaaaaaaaaaaa"
	h.nodes[id] = &NodeLiveState{NodeUUID: "entry", InstallID: id, TotalTXBytes: 70, Dirty: true, LastLiveAt: time.Now()}
	// Delay the batch write until a newer live report has committed.
	snap, sampledAt := h.collectDirtyNodeTrafficAndClear()
	if len(snap) != 1 {
		t.Fatal("no snapshot")
	}
	h.mu.Lock()
	st := h.nodes[id]
	st.TotalTXBytes = 90
	st.Dirty = true
	st.LastLiveAt = time.Now()
	h.mu.Unlock()
	if !checkLiveThresholdAt(id, 90, 0, st.LastLiveAt) {
		t.Fatal("no stop")
	}
	var n database.NodePool
	if err := c.db.First(&n, "uuid = ?", "entry").Error; err != nil || n.TrafficUp != 90 || !n.TrafficThresholdReached {
		t.Fatal("no persisted stop", err)
	}
	h.flushCollectedTraffic(snap, sampledAt)
	// Force a tie even on platforms with a high resolution clock.
	if saved, err := SaveNodeTrafficTotalOnly(id, snap[0].rx, snap[0].tx, st.LastLiveAt); err != nil || saved {
		t.Fatalf("equal-time regression accepted: saved=%v err=%v", saved, err)
	}
	if err := c.db.First(&n).Error; err != nil {
		t.Fatal(err)
	}
	if n.TrafficUp != 90 {
		t.Errorf("old snapshot replaced committed 90 with %d; reached=%v dirty=%v", n.TrafficUp, n.TrafficThresholdReached, st.Dirty)
	}
}

func TestV122WithdrawnMember(t *testing.T) {
	g, rs, _ := failoverFixture(t)
	orig := forwardReadyCheckFn
	defer func() { forwardReadyCheckFn = orig }()
	fired := false
	forwardReadyCheckFn = func(id, hash string) bool {
		if !fired && id == rs[0].EntryInstallID {
			fired = true
			off := false
			if err := UpdateForwardMember(ForwardMemberUpdate{ID: rs[0].ID, Enabled: &off}); err != nil {
				t.Fatal(err)
			}
		}
		return true
	}
	body, err := ForwardProvider(managedGroupKey(g.ID))
	if !fired || err != nil {
		t.Fatal("hook", err)
	}
	fresh, err := ForwardProvider(managedGroupKey(g.ID))
	if err != nil || !strings.Contains(string(fresh), "reject") {
		t.Fatalf("subsequent read did not reject %v", err)
	}
	if strings.Contains(string(body), g.DDNSDomain) {
		t.Errorf("overlapping export published the disabled active member's domain, next request rejected")
	}
}

type auditDNS struct {
	mu               sync.Mutex
	ip               string
	entered, release chan struct{}
}

func (*auditDNS) Name() string { return "local" }

func (d *auditDNS) UpsertRecord(ctx context.Context, rec ddns.RecordConfig, ip string) error {
	if ip == "198.51.100.2" {
		close(d.entered)
		select {
		case <-d.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	d.mu.Lock()
	d.ip = ip
	d.mu.Unlock()
	return nil
}

func TestV122ReusedDomain(t *testing.T) {
	g, rs, _ := failoverFixture(t)
	d := &auditDNS{entered: make(chan struct{}), release: make(chan struct{})}
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return d, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { defer close(done); done <- ForceSwitchForwardGroup(ctx, g.ID, rs[1].ID) }()
	select {
	case <-d.entered:
	case <-ctx.Done():
		t.Fatal("old switch did not begin")
	}
	defer func() { cancel(); <-done }()
	if err := DeleteForwardGroup(g.ID); err == nil {
		t.Fatal("domain released during in-flight DNS update")
	}
	if current := readFailoverGroup(t, g.ID); current.DDNSDomain != g.DDNSDomain || current.DDNSSyncedSpec != "" {
		t.Fatal("pending group lost ownership or was published")
	}
	close(d.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := DeleteForwardGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	newer, err := CreateForwardGroup(ForwardGroupRequest{Name: "replacement", PeerUUID: g.PeerUUID, Protocol: g.Protocol, EntryPort: 19000, DDNSEnabled: true, DDNSDomain: g.DDNSDomain, DDNSProvider: g.DDNSProvider, DDNSKeySecret: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(ForwardRequest{GroupID: newer.ID, EntryUUID: "a", Mode: "public", Priority: 1}); err != nil {
		t.Fatal(err)
	}
	var r database.PortForward
	if err := database.DB.First(&r, "group_id = ?", newer.ID).Error; err != nil {
		t.Fatal(err)
	}
	target, err := forwardNodes(database.DB, r)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, activeRev: r.Revision, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target)})
	defer forwardHealth.Delete(r.ID)
	if err := ForceSwitchForwardGroup(ctx, newer.ID, r.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		reconcileOneForwardGroup(ctx, readFailoverGroup(t, newer.ID), time.Now())
	}
	latest := readFailoverGroup(t, newer.ID)
	body, err := ForwardProvider(managedGroupKey(newer.ID))
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ip != latest.ActiveIP || !strings.Contains(string(body), g.DDNSDomain) {
		t.Errorf("after 3 ticks actual DNS=%s, replacement expects %s, subscription still exports %s", d.ip, latest.ActiveIP, g.DDNSDomain)
	}
}

func TestQuotaStopReservationRetry(t *testing.T) {
	db, r := auditRelay(t, "wireguard")
	if err := db.Exec("CREATE TRIGGER prevent_stop BEFORE UPDATE ON port_forwards BEGIN SELECT RAISE(ABORT,'simulated stop failure'); END").Error; err != nil {
		t.Fatal(err)
	}
	auditBreach(t)
	var n database.NodePool
	if err := db.First(&n, "uuid = ?", "x").Error; err != nil || !n.TrafficThresholdActionPending {
		t.Fatalf("failed reservation acknowledged: %v", err)
	}
	if err := db.Exec("DROP TRIGGER prevent_stop").Error; err != nil {
		t.Fatal(err)
	}
	auditBreach(t)
	if err := db.First(&n, "uuid = ?", "x").Error; err != nil || !n.TrafficThresholdActionPending || !n.TrafficThresholdReached {
		t.Fatalf("retry failed: %v", err)
	}
	var got database.PortForward
	if err := db.First(&got, "id = ?", r.ID).Error; err != nil || got.Revision != r.Revision+2 {
		t.Fatalf("retry did not reserve recovery: %v", err)
	}
}
