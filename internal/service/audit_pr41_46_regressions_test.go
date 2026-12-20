package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"wirearc/internal/database"
	"wirearc/internal/ddns"
	"wirearc/internal/logger"
)

func TestLiveWSDelayedReportDoesNotClearCommittedQuotaStop(t *testing.T) {
	db := openAuditSQLite(t)
	now := time.Now()
	node := database.NodePool{
		UUID: "delayed-ws-node", InstallID: "delayed-ws-inst", Name: "DelayedWS",
		TrafficLimit: 100, TrafficLimitType: "total",
		TrafficThresholdEnabled: true, TrafficThresholdPercent: 80,
		TrafficUp: 90, TrafficDown: 0, TrafficUpdateAt: &now,
		TrafficThresholdReached: true, TrafficThresholdActionPending: true,
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteNodeTrafficThresholdConfig(node.InstallID) })
	UpdateNodeTrafficThresholdConfigFromNode(node)

	// Out-of-order pre-breach WS report (50 < 80) must NOT clear a committed stop.
	if !checkLiveThresholdAt(node.InstallID, 50, 0, now.Add(-time.Second)) {
		t.Fatal("expected committed quota stop to remain active on delayed pre-breach sample")
	}
	var got database.NodePool
	if err := db.First(&got, "uuid = ?", node.UUID).Error; err != nil {
		t.Fatal(err)
	}
	if !got.TrafficThresholdReached || !got.TrafficThresholdActionPending {
		t.Fatalf("delayed live-ws report cleared committed stop: reached=%v pending=%v", got.TrafficThresholdReached, got.TrafficThresholdActionPending)
	}
}

func TestPersistThresholdStateRejectsChangedLimitType(t *testing.T) {
	db := openAuditSQLite(t)
	now := time.Now()
	node := database.NodePool{
		UUID: "limittype-node", InstallID: "limittype-inst", Name: "LimitType",
		TrafficLimit: 100, TrafficLimitType: "down",
		TrafficThresholdEnabled: true, TrafficThresholdPercent: 80,
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteNodeTrafficThresholdConfig(node.InstallID) })

	// Stale cached config still believes LimitType == "total".
	stale := node
	stale.TrafficLimitType = "total"
	stale.TrafficUp = 95
	stale.TrafficDown = 0
	stale.TrafficUpdateAt = &now
	if persistThresholdState(&stale, true, true, "live-ws") {
		t.Fatal("expected persistThresholdState to reject stale traffic_limit_type")
	}
	var got database.NodePool
	if err := db.First(&got, "uuid = ?", node.UUID).Error; err != nil {
		t.Fatal(err)
	}
	if got.TrafficThresholdReached || got.TrafficUp != 0 {
		t.Fatalf("stale limit_type mutated node state: %+v", got)
	}
}

func TestFlushTrafficBeforeRestartSerializesWithCycleReset(t *testing.T) {
	db := openAuditSQLite(t)
	prevLog := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = prevLog })
	now := time.Now()
	node := database.NodePool{
		UUID: "cycle-flush-node", InstallID: "cycle-flush-inst", Name: "CycleFlush",
		TrafficResetMode: TrafficResetModeCalendarMonth,
		TrafficUp: 500, TrafficDown: 400, TrafficUpdateAt: &now,
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	hub := &TrafficHub{
		nodes: map[string]*NodeLiveState{
			node.InstallID: {
				InstallID: node.InstallID, NodeUUID: node.UUID,
				TotalTXBytes: 500, TotalRXBytes: 400, Dirty: true,
			},
		},
		idCache:     map[string]string{node.InstallID: node.UUID},
		subscribers: map[string]map[chan FrontendPushMsg]struct{}{},
	}
	prevHub := globalHubPtr.Swap(hub)
	t.Cleanup(func() { globalHubPtr.Store(prevHub) })

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = resetNodeTrafficCycle(&node, TrafficResetModeCalendarMonth, 0, 30, now.Add(time.Second))
	}()
	go func() {
		defer wg.Done()
		trafficTransitionMu.Lock()
		defer trafficTransitionMu.Unlock()
		_ = flushTrafficBeforeRestart(hub)
	}()
	wg.Wait()

	var got database.NodePool
	if err := db.First(&got, "uuid = ?", node.UUID).Error; err != nil {
		t.Fatal(err)
	}
	if got.TrafficUp != 0 || got.TrafficDown != 0 {
		t.Fatalf("pre-reset totals resurrected across cycle reset and restart flush: up=%d down=%d", got.TrafficUp, got.TrafficDown)
	}
}

type staticErrorDDNSProvider struct{ err error }

func (staticErrorDDNSProvider) Name() string { return "mock" }

func (p staticErrorDDNSProvider) UpsertRecord(context.Context, ddns.RecordConfig, string) error {
	return p.err
}

func TestForwardGroupDDNSErrorTruncatesForPostgres(t *testing.T) {
	db := openAuditSQLite(t)
	entry := database.NodePool{UUID: "fg-trunc-e", InstallID: "fg-trunc-ei", Name: "Entry", RoutingType: 1, IPV4: "198.51.100.21"}
	peer := database.NodePool{
		UUID: "fg-trunc-p", InstallID: "fg-trunc-pi", Name: "Peer", RoutingType: 2, IPV4: "198.51.100.22",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.22:443?security=reality"},
	}
	for _, n := range []*database.NodePool{&entry, &peer} {
		if err := db.Create(n).Error; err != nil {
			t.Fatal(err)
		}
	}
	g := database.ForwardGroup{
		ID: "fg-trunc-g", Name: "TruncGroup", PeerUUID: peer.UUID, Protocol: "reality", EntryPort: 19443,
		DDNSEnabled: true, DDNSDomain: "trunc.example.org", DDNSProvider: "cloudflare", DDNSKeySecret: "tok",
	}
	if err := db.Create(&g).Error; err != nil {
		t.Fatal(err)
	}
	r := database.PortForward{
		ID: "fg-trunc-r", GroupID: g.ID, EntryUUID: entry.UUID, PeerUUID: peer.UUID, EntryPort: g.EntryPort,
		Enabled: true, Revision: 1, Mode: "public", Protocol: "reality",
		EntryInstallID: entry.InstallID, PeerInstallID: peer.InstallID, EntryIdentity: seedBoundAgent(t, db, entry),
	}
	if err := db.Create(&r).Error; err != nil {
		t.Fatal(err)
	}
	target, err := forwardNodes(db, r)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	forwardHealth.Store(r.ID, forwardObservation{
		at: now, confirmedAt: now, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target), activeRev: 1,
	})
	t.Cleanup(func() { forwardHealth.Delete(r.ID) })
	prevReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(id, identity string) bool { return id == entry.InstallID && identity == r.EntryIdentity }
	t.Cleanup(func() { forwardReadyCheckFn = prevReady })

	longErr := errors.New(strings.Repeat("错", 300))
	prevFactory := ddnsProviderFactory
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) {
		return staticErrorDDNSProvider{err: longErr}, nil
	}
	t.Cleanup(func() { ddnsProviderFactory = prevFactory })

	if err := ForceSwitchForwardGroup(context.Background(), g.ID, r.ID); err == nil {
		t.Fatal("expected DNS provider error")
	}
	var got database.ForwardGroup
	if err := db.First(&got, "id = ?", g.ID).Error; err != nil {
		t.Fatal(err)
	}
	if len([]rune(got.LastDDNSError)) != 255 {
		t.Fatalf("expected last_ddns_error truncated to 255 runes, got %d", len([]rune(got.LastDDNSError)))
	}
}
