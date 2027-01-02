package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
	"wirearc/internal/ddns"
	"wirearc/internal/logger"
)

func openSingleConnSQLite(t *testing.T) *gorm.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "single.db")
	db, err := gorm.Open(sqlite.Open(path+"?_pragma=busy_timeout(2000)"), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&database.WGPair{}, &database.NodePool{}, &database.AgentIdentity{}, &database.SysConfig{}, &database.DNSProvider{}, &database.ForwardGroup{}, &database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	oldDB := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = oldDB })
	return db
}

func seedBoundAgent(t *testing.T, db *gorm.DB, node database.NodePool) string {
	t.Helper()
	secretHash := strings.Repeat("a", 64)
	if err := db.Create(&database.AgentIdentity{
		NodeUUID:   node.UUID,
		InstallID:  node.InstallID,
		Bound:      true,
		SecretHash: secretHash,
	}).Error; err != nil {
		t.Fatal(err)
	}
	return wgHash(secretHash)
}

// Audit #1: Updating a Cloudflare DNSProvider that reuses global cf_api_key must not deadlock
// on production single-connection SQLite pools (SetMaxOpenConns(1)).
func TestUpdateCloudflareDNSProviderSingleConnSQLiteNoDeadlock(t *testing.T) {
	db := openSingleConnSQLite(t)
	if err := db.Create(&database.SysConfig{Key: "cf_api_key", Value: "global-cf-token"}).Error; err != nil {
		t.Fatal(err)
	}
	created, err := CreateDNSProvider(DNSProviderRequest{
		Name:     "CF全局复用",
		Provider: ddns.ProviderCloudflare,
	})
	if err != nil {
		t.Fatalf("CreateDNSProvider failed: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, uErr := UpdateDNSProvider(DNSProviderRequest{
			ID:       created.ID,
			Name:     "CF全局复用-改名",
			Provider: ddns.ProviderCloudflare,
		})
		done <- uErr
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("UpdateDNSProvider failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("UpdateDNSProvider deadlocked on single-connection SQLite pool")
	}

	// Subsequent query must succeed immediately.
	var got database.DNSProvider
	if err := db.First(&got, "id = ?", created.ID).Error; err != nil || got.Name != "CF全局复用-改名" {
		t.Fatalf("expected updated name after tx, got %q err=%v", got.Name, err)
	}
}

// Audit #8: Explicit switchback=false must persist as false on CreateForwardGroup
// (not silently revert to DB default:true) and be honored by ChooseForwardCandidate.
func TestCreateForwardGroupSwitchbackFalsePersistsAndHonorsScheduling(t *testing.T) {
	db := openSingleConnSQLite(t)
	landing := database.NodePool{
		UUID: "land-sb", InstallID: "inst-land-sb", Name: "落地", RoutingType: 2, IPV4: "198.51.100.2",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.2:443?security=reality&pbk=abc&sni=example.com#land"},
	}
	if err := db.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}

	falseVal := false
	gFalse, err := CreateForwardGroup(ForwardGroupRequest{
		Name:       "不自动回切组",
		PeerUUID:   landing.UUID,
		Protocol:   "reality",
		EntryPort:  18501,
		Strategy:   "failover",
		Switchback: &falseVal,
	})
	if err != nil {
		t.Fatalf("CreateForwardGroup(false) failed: %v", err)
	}
	var reloadedFalse database.ForwardGroup
	if err := db.First(&reloadedFalse, "id = ?", gFalse.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloadedFalse.Switchback {
		t.Fatal("expected reloaded Switchback=false when explicitly disabled")
	}

	gDefault, err := CreateForwardGroup(ForwardGroupRequest{
		Name:      "默认回切组",
		PeerUUID:  landing.UUID,
		Protocol:  "reality",
		EntryPort: 18502,
		Strategy:  "failover",
	})
	if err != nil {
		t.Fatalf("CreateForwardGroup(nil) failed: %v", err)
	}
	var reloadedDefault database.ForwardGroup
	if err := db.First(&reloadedDefault, "id = ?", gDefault.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !reloadedDefault.Switchback {
		t.Fatal("expected reloaded Switchback=true when omitted")
	}

	// Verify scheduler stays on healthy backup when Switchback==false even after primary recovers.
	reloadedFalse.ActiveRouteID = "route-b"
	now := time.Now()
	dec, _ := ChooseForwardCandidate(reloadedFalse, []ForwardCandidate{
		{RouteID: "route-a", EntryName: "主前置", EntryIP: "198.51.100.10", Priority: 10, Healthy: true},
		{RouteID: "route-b", EntryName: "备前置", EntryIP: "198.51.100.11", Priority: 20, Healthy: true},
	}, now, 0)
	if dec.Selected == nil || dec.Selected.RouteID != "route-b" || dec.Switched {
		t.Fatalf("expected Switchback=false to keep route-b without switching, got %+v", dec)
	}
}

type blockingDDNSProvider struct {
	mu      sync.Mutex
	calls   int
	domains []string
	fail    bool
	blockCh chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (b *blockingDDNSProvider) Name() string { return "mock" }
func (b *blockingDDNSProvider) UpsertRecord(ctx context.Context, cfg ddns.RecordConfig, ip string) error {
	b.mu.Lock()
	b.calls++
	b.domains = append(b.domains, cfg.Domain+"->"+ip)
	fail := b.fail
	blockCh := b.blockCh
	b.mu.Unlock()
	if b.entered != nil {
		b.once.Do(func() { close(b.entered) })
	}
	if blockCh != nil {
		select {
		case <-blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if fail {
		return errors.New("mock ddns temporary error")
	}
	return nil
}

// Audit #5: Enabling DDNS (or changing domain/TTL) on an already-active group must trigger
// DDNS sync and withhold publishing the unified domain until DDNS confirms success.
func TestEnableDDNSOnActiveGroupRequiresSyncBeforePublishing(t *testing.T) {
	oldLog := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = oldLog })

	db := openSingleConnSQLite(t)
	entry := database.NodePool{UUID: "e-ddns", InstallID: "inst-e-ddns", Name: "前置A", RoutingType: 1, IPV4: "198.51.100.10"}
	landing := database.NodePool{
		UUID: "l-ddns", InstallID: "inst-l-ddns", Name: "落地L", RoutingType: 2, IPV4: "198.51.100.20",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.20:443?security=reality&pbk=abc&sni=example.com#land"},
	}
	db.Create(&entry)
	db.Create(&landing)
	entryIdent := seedBoundAgent(t, db, entry)

	oldReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardReadyCheckFn = oldReady })

	grp, err := CreateForwardGroup(ForwardGroupRequest{
		Name: "延迟启用DDNS组", PeerUUID: landing.UUID, Protocol: "reality", EntryPort: 18510, Strategy: "failover",
	})
	if err != nil {
		t.Fatal(err)
	}
	pf := database.PortForward{
		ID: "pf-ddns-1", GroupID: grp.ID, EntryUUID: entry.UUID, EntryPort: 18510, PeerUUID: landing.UUID,
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: entry.InstallID, PeerInstallID: landing.InstallID, EntryIdentity: entryIdent,
	}
	db.Create(&pf)
	t.Cleanup(func() { forwardHealth.Delete(pf.ID) })

	tgt, err := forwardNodes(db, pf)
	if err != nil {
		t.Fatal(err)
	}
	forwardHealth.Store(pf.ID, forwardObservation{
		at: time.Now(), confirmedAt: time.Now(), link: wgHash(forwardedLink(tgt, pf)), specHash: forwardSpecHash(pf, tgt), activeRev: 1,
	})

	// Step 1: Reconcile without DDNS so ActiveIP is already set to 198.51.100.10.
	reconcileForwardGroups(context.Background())
	var g database.ForwardGroup
	db.First(&g, "id = ?", grp.ID)
	if g.ActiveIP != "198.51.100.10" {
		t.Fatalf("expected active IP 198.51.100.10, got %q", g.ActiveIP)
	}

	// Step 2: Enable DDNS while ActiveIP is unchanged.
	mock := &blockingDDNSProvider{fail: true}
	oldFactory := ddnsProviderFactory
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return mock, nil }
	t.Cleanup(func() { ddnsProviderFactory = oldFactory })

	if _, err := UpdateForwardGroup(ForwardGroupRequest{
		ID: grp.ID, Name: grp.Name, Strategy: "failover",
		DDNSEnabled: true, DDNSProvider: ddns.ProviderCloudflare, DDNSDomain: "new-relay.example.com", DDNSTTL: 60, DDNSKeySecret: "tok",
	}); err != nil {
		t.Fatal(err)
	}

	// Before sync succeeds, subscription must NOT publish un-synced domain.
	db.First(&g, "id = ?", grp.ID)
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 0 {
		t.Fatalf("must not publish un-synced DDNS domain before confirmation, got %v", links)
	}

	// First reconcile attempts DDNS even though ActiveIP didn't change, and fails -> still unpublished.
	reconcileForwardGroups(context.Background())
	if mock.calls != 1 {
		t.Fatalf("expected 1 DDNS sync attempt after enabling DDNS, got %d", mock.calls)
	}
	db.First(&g, "id = ?", grp.ID)
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 0 {
		t.Fatalf("must not publish DDNS domain after failed sync, got %v", links)
	}

	// Second reconcile succeeds -> now subscription publishes new-relay.example.com.
	mock.mu.Lock()
	mock.fail = false
	mock.mu.Unlock()
	reconcileForwardGroups(context.Background())
	if mock.calls != 2 {
		t.Fatalf("expected 2nd DDNS sync call, got %d", mock.calls)
	}
	db.First(&g, "id = ?", grp.ID)
	links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g)
	if len(links) != 1 || !strings.Contains(links[0], "new-relay.example.com:18510") {
		t.Fatalf("expected published unified DDNS link after confirmed sync, got %v", links)
	}

	// Changing TTL must invalidate DDNSSyncedSpec and trigger another sync before re-publishing.
	if _, err := UpdateForwardGroup(ForwardGroupRequest{
		ID: grp.ID, Name: grp.Name, Strategy: "failover",
		DDNSEnabled: true, DDNSProvider: ddns.ProviderCloudflare, DDNSDomain: "new-relay.example.com", DDNSTTL: 120,
	}); err != nil {
		t.Fatal(err)
	}
	db.First(&g, "id = ?", grp.ID)
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 0 {
		t.Fatalf("expected TTL change to require fresh DDNS confirmation, got %v", links)
	}
	reconcileForwardGroups(context.Background())
	if mock.calls != 3 {
		t.Fatalf("expected 3rd DDNS sync call after TTL change, got %d", mock.calls)
	}
}

// Audit #2: A slow/blocking DDNS update on one group must NOT block unrelated route renewals
// in RunPortForwards.
func TestSlowDDNSDoesNotBlockUnrelatedRouteRenewal(t *testing.T) {
	db := openSingleConnSQLite(t)
	e1 := database.NodePool{UUID: "e-slow", InstallID: "inst-slow", Name: "组前置", RoutingType: 1, IPV4: "198.51.100.31"}
	e2 := database.NodePool{UUID: "e-fast", InstallID: "inst-fast", Name: "独立前置", RoutingType: 1, IPV4: "198.51.100.32"}
	land := database.NodePool{
		UUID: "l-both", InstallID: "inst-land", Name: "落地", RoutingType: 2, IPV4: "198.51.100.33",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.33:443?security=reality&pbk=abc&sni=example.com#land"},
	}
	db.Create(&e1)
	db.Create(&e2)
	db.Create(&land)
	e1Ident := seedBoundAgent(t, db, e1)
	e2Ident := seedBoundAgent(t, db, e2)

	grp, err := CreateForwardGroup(ForwardGroupRequest{
		Name: "慢DNS组", PeerUUID: land.UUID, Protocol: "reality", EntryPort: 18520, Strategy: "failover",
		DDNSEnabled: true, DDNSProvider: ddns.ProviderCloudflare, DDNSDomain: "slow.example.com", DDNSTTL: 60, DDNSKeySecret: "tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	rGroup := database.PortForward{
		ID: "pf-slow-grp", GroupID: grp.ID, EntryUUID: e1.UUID, EntryPort: 18520, PeerUUID: land.UUID,
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: e1.InstallID, PeerInstallID: land.InstallID, EntryIdentity: e1Ident,
	}
	rFast := database.PortForward{
		ID: "pf-fast-alone", EntryUUID: e2.UUID, EntryPort: 18521, PeerUUID: land.UUID,
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: e2.InstallID, PeerInstallID: land.InstallID, EntryIdentity: e2Ident,
	}
	db.Create(&rGroup)
	db.Create(&rFast)
	t.Cleanup(func() {
		forwardHealth.Delete(rGroup.ID)
		forwardHealth.Delete(rFast.ID)
	})

	blockCh := make(chan struct{})
	entered := make(chan struct{})
	mockDDNS := &blockingDDNSProvider{blockCh: blockCh, entered: entered}
	oldFactory := ddnsProviderFactory
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return mockDDNS, nil }
	t.Cleanup(func() { ddnsProviderFactory = oldFactory })

	oldReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardReadyCheckFn = oldReady })

	var fastRenewals atomic.Int32
	oldSend := forwardSendFn
	forwardSendFn = func(ctx context.Context, installID, hash, action string, payload interface{}) (json.RawMessage, error) {
		p := payload.(wgrelay.Payload)
		if installID == e2.InstallID {
			fastRenewals.Add(1)
		}
		return json.Marshal(wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "active", ProxyListening: true, TargetTCPVerified: true, LatencyMs: 5})
	}
	t.Cleanup(func() { forwardSendFn = oldSend })

	oldTick := portForwardTickInterval
	portForwardTickInterval = 30 * time.Millisecond
	t.Cleanup(func() { portForwardTickInterval = oldTick })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunPortForwards(ctx)
	}()

	// Wait until the slow DDNS call is actively blocked inside mockDDNS.UpsertRecord.
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		cancel()
		close(blockCh)
		<-done
		t.Fatal("timed out waiting for slow DDNS call to begin")
	}

	// While DDNS remains blocked, the unrelated route must continue renewing across multiple ticks.
	baseCount := fastRenewals.Load()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fastRenewals.Load() >= baseCount+3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	gotCount := fastRenewals.Load()
	close(blockCh)
	cancel()
	<-done

	if gotCount < baseCount+3 {
		t.Fatalf("slow DDNS stalled unrelated route renewals: base=%d final=%d", baseCount, gotCount)
	}
}

// Audit #6: Manually disabling a forward member must bump revision, immediately stop the
// Agent TCP listener, fence any stale in-flight renewal, and allow clean re-enabling.
func TestDisableForwardMemberStopsAgentListenerFencesStaleRenewalAndReenables(t *testing.T) {
	db := openSingleConnSQLite(t)

	// Start a real loopback echo server as the landing target.
	backendLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backendLn.Close() })
	go func() {
		for {
			c, aErr := backendLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	backendPort := backendLn.Addr().(*net.TCPAddr).Port

	// Pick a free entry port for PublicForwards.
	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entryPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	// Note: PublicForwards requires a global-unicast IPv4 destination; test the full panel<->agent
	// stop/revision-fencing lifecycle using a real PublicForwards for stop+fencing plus a fake
	// listener check on a public IP rewrite, or wrap sendBoundCommand to verify exact revision fencing.
	entry := database.NodePool{UUID: "e-dis", InstallID: "inst-e-dis", Name: "前置停用测", RoutingType: 1, IPV4: "198.51.100.41"}
	land := database.NodePool{
		UUID: "l-dis", InstallID: "inst-l-dis", Name: "落地停用测", RoutingType: 2, IPV4: "198.51.100.42",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.42:443?security=reality&pbk=abc&sni=example.com#land"},
	}
	db.Create(&entry)
	db.Create(&land)
	entryIdent := seedBoundAgent(t, db, entry)

	r := database.PortForward{
		ID: "pf-disable-1", EntryUUID: entry.UUID, EntryPort: entryPort, PeerUUID: land.UUID,
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: entry.InstallID, PeerInstallID: land.InstallID, EntryIdentity: entryIdent,
		EntryRemoved: true, PeerRemoved: true,
	}
	db.Create(&r)
	t.Cleanup(func() { forwardHealth.Delete(r.ID) })

	// Track live Agent state with real monotonic revision fencing (mirroring wgrelay.PublicForwards).
	var mu sync.Mutex
	listening := false
	activeRev := uint64(0)
	removedRev := uint64(0)
	var activeLn net.Listener

	agentHandle := func(action string, p wgrelay.Payload) (wgrelay.Status, error) {
		mu.Lock()
		defer mu.Unlock()
		if listening && p.Revision < activeRev {
			return wgrelay.Status{}, wgrelay.ErrStaleRevision
		}
		if p.Revision < removedRev || (action != "wg-forward-stop" && removedRev > 0 && p.Revision == removedRev) {
			return wgrelay.Status{}, wgrelay.ErrStaleRevision
		}
		if action == "wg-forward-stop" {
			if activeLn != nil {
				_ = activeLn.Close()
				activeLn = nil
			}
			listening = false
			if p.Revision > removedRev {
				removedRev = p.Revision
			}
			return wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "removed"}, nil
		}
		if !listening {
			ln, lErr := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(entryPort))
			if lErr != nil {
				return wgrelay.Status{}, lErr
			}
			activeLn = ln
			listening = true
			go func(l net.Listener) {
				for {
					c, aErr := l.Accept()
					if aErr != nil {
						return
					}
					go func(in net.Conn) {
						defer in.Close()
						out, dErr := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(backendPort))
						if dErr != nil {
							return
						}
						defer out.Close()
						go io.Copy(out, in)
						_, _ = io.Copy(in, out)
					}(c)
				}
			}(ln)
		}
		activeRev = p.Revision
		return wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "active", ProxyListening: true, TargetTCPVerified: true, LatencyMs: 4}, nil
	}
	t.Cleanup(func() {
		mu.Lock()
		if activeLn != nil {
			_ = activeLn.Close()
		}
		mu.Unlock()
	})

	oldReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardReadyCheckFn = oldReady })

	oldSend := forwardSendFn
	forwardSendFn = func(ctx context.Context, installID, hash, action string, payload interface{}) (json.RawMessage, error) {
		p := payload.(wgrelay.Payload)
		st, aErr := agentHandle(action, p)
		if aErr != nil {
			return nil, aErr
		}
		return json.Marshal(st)
	}
	t.Cleanup(func() { forwardSendFn = oldSend })

	// 1. Deploy enabled route at rev=1 and verify TCP forwarding works.
	db.First(&r, "id = ?", r.ID)
	runForward(context.Background(), r)
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(entryPort), time.Second)
	if err != nil {
		t.Fatalf("expected active entry listener at rev=1, dial failed: %v", err)
	}
	_ = conn.Close()

	// 2. Disable route: revision must bump to 2, and runForward must stop the Agent listener.
	dis := false
	if err := UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &dis}); err != nil {
		t.Fatalf("disable failed: %v", err)
	}
	db.First(&r, "id = ?", r.ID)
	if r.Enabled || r.Revision != 2 {
		t.Fatalf("expected enabled=false revision=2, got enabled=%v rev=%d", r.Enabled, r.Revision)
	}
	runForward(context.Background(), r)
	db.First(&r, "id = ?", r.ID)
	if !r.EntryRemoved {
		t.Fatal("expected entry_removed=true after Agent confirmed stop")
	}
	if c, dErr := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(entryPort), 200*time.Millisecond); dErr == nil {
		_ = c.Close()
		t.Fatal("entry TCP listener must be closed after disabling member")
	}

	// 3. Stale in-flight renewal at rev=1 must be rejected by monotonic revision fencing.
	if _, staleErr := agentHandle("wg-forward-public", wgrelay.Payload{PairID: r.ID, Revision: 1}); !errors.Is(staleErr, wgrelay.ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision for stale rev=1 renewal after rev=2 stop, got %v", staleErr)
	}

	// 4. Re-enable route: revision bumps to 3 (> removedRev=2) and listener restarts cleanly.
	en := true
	if err := UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &en}); err != nil {
		t.Fatalf("re-enable failed: %v", err)
	}
	db.First(&r, "id = ?", r.ID)
	if !r.Enabled || r.Revision != 3 {
		t.Fatalf("expected enabled=true revision=3, got enabled=%v rev=%d", r.Enabled, r.Revision)
	}
	runForward(context.Background(), r)
	conn2, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(entryPort), time.Second)
	if err != nil {
		t.Fatalf("expected entry listener restored after re-enable at rev=3, dial failed: %v", err)
	}
	_ = conn2.Close()
}

// Audit 2026-12-03 #2: Changing landing VLESS target port on an active WG transparent forward
// must bump revision and run full 2-side reconfigure instead of fast-pathing the stale port.
func TestWGForwardReconfiguresBothSidesOnLandingPortChange(t *testing.T) {
	db := openSingleConnSQLite(t)
	entry := database.NodePool{UUID: "wg-e-port", InstallID: "inst-wg-ep", Name: "前置WG", RoutingType: 1, IPV4: "198.51.100.10"}
	landing := database.NodePool{
		UUID: "wg-l-port", InstallID: "inst-wg-lp", Name: "落地WG", RoutingType: 2, IPV4: "198.51.100.20",
		Links:     map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.20:443?security=reality&pbk=abc&sni=example.com#land"},
		LinkPorts: map[string]int{"reality": 443},
	}
	db.Create(&entry)
	db.Create(&landing)
	entryIdent := seedBoundAgent(t, db, entry)
	peerIdent := seedBoundAgent(t, db, landing)

	slot := 1
	pf := database.PortForward{
		ID: "pf-wg-port", EntryUUID: entry.UUID, EntryPort: 18910, PeerUUID: landing.UUID,
		Mode: "wireguard", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1, Slot: &slot,
		EntryInstallID: entry.InstallID, PeerInstallID: landing.InstallID, EntryIdentity: entryIdent, PeerIdentity: peerIdent,
	}
	db.Create(&pf)
	t.Cleanup(func() { forwardHealth.Delete(pf.ID) })

	oldReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardReadyCheckFn = oldReady })

	type recordedCmd struct {
		installID string
		action    string
		rev       uint64
		target    int
	}
	var mu sync.Mutex
	var cmds []recordedCmd
	failVerifyOnPort := 0

	oldSend := forwardSendFn
	forwardSendFn = func(ctx context.Context, installID, hash, action string, payload interface{}) (json.RawMessage, error) {
		p := payload.(wgrelay.Payload)
		mu.Lock()
		cmds = append(cmds, recordedCmd{installID: installID, action: action, rev: p.Revision, target: p.TargetPort})
		failPort := failVerifyOnPort
		mu.Unlock()
		if action == "wg-forward-verify" && failPort != 0 {
			return nil, errors.New("target port unreachable")
		}
		st := wgrelay.Status{PairID: p.PairID, Revision: p.Revision, PublicKey: "pk-" + installID, Phase: "active", ProxyListening: true, TargetTCPVerified: true, LatencyMs: 8}
		return json.Marshal(st)
	}
	t.Cleanup(func() { forwardSendFn = oldSend })

	// 1. Initial deploy at port 443 (rev=1).
	runForward(context.Background(), pf)
	v, ok := forwardHealth.Load(pf.ID)
	if !ok || v.(forwardObservation).activeRev != 1 || v.(forwardObservation).specHash == "" {
		t.Fatalf("expected active rev=1 with specHash, got ok=%v obs=%+v", ok, v)
	}

	// 2. Same port 443 on next tick uses fast-path (verify + activate only, 2 RPCs).
	mu.Lock()
	cmds = nil
	mu.Unlock()
	db.First(&pf, "id = ?", pf.ID)
	runForward(context.Background(), pf)
	mu.Lock()
	if len(cmds) != 2 || cmds[0].action != "wg-forward-verify" || cmds[1].action != "wg-forward-activate" {
		t.Fatalf("expected fast-path 2 RPCs when unchanged, got %+v", cmds)
	}
	cmds = nil
	mu.Unlock()

	// 3. Change landing port 443 -> 8443 while old port would still respond: must bump rev=2 & reconfigure BOTH sides.
	landing.Links["reality"] = "vless://11111111-1111-4111-8111-111111111111@198.51.100.20:8443?security=reality&pbk=abc&sni=example.com#land"
	landing.LinkPorts["reality"] = 8443
	if err := db.Save(&landing).Error; err != nil {
		t.Fatal(err)
	}
	db.First(&pf, "id = ?", pf.ID)
	runForward(context.Background(), pf)

	db.First(&pf, "id = ?", pf.ID)
	if pf.Revision != 2 {
		t.Fatalf("expected revision bumped to 2 on landing port change, got %d", pf.Revision)
	}
	mu.Lock()
	sawEntryConfig8443, sawPeerConfig8443 := false, false
	for _, c := range cmds {
		if c.action == "wg-forward-configure" && c.rev == 2 && c.target == 8443 {
			if c.installID == entry.InstallID {
				sawEntryConfig8443 = true
			}
			if c.installID == landing.InstallID {
				sawPeerConfig8443 = true
			}
		}
	}
	mu.Unlock()
	if !sawEntryConfig8443 || !sawPeerConfig8443 {
		t.Fatalf("expected full 2-side configure at rev=2 target=8443, cmds=%+v", cmds)
	}
	v2, _ := forwardHealth.Load(pf.ID)
	if v2.(forwardObservation).activeRev != 2 || v2.(forwardObservation).confirmedAt.IsZero() {
		t.Fatalf("expected healthy confirmation at rev=2, got %+v", v2)
	}

	// 4. Change landing port 8443 -> 9443 when 9443 fails verify: must stay fail-closed (no debounce of 8443).
	mu.Lock()
	failVerifyOnPort = 9443
	mu.Unlock()
	landing.Links["reality"] = "vless://11111111-1111-4111-8111-111111111111@198.51.100.20:9443?security=reality&pbk=abc&sni=example.com#land"
	landing.LinkPorts["reality"] = 9443
	if err := db.Save(&landing).Error; err != nil {
		t.Fatal(err)
	}
	db.First(&pf, "id = ?", pf.ID)
	runForward(context.Background(), pf)
	v3, _ := forwardHealth.Load(pf.ID)
	if !v3.(forwardObservation).confirmedAt.IsZero() || v3.(forwardObservation).link != "" {
		t.Fatalf("expected fail-closed observation when new port 9443 fails verify, got %+v", v3)
	}
}

// Audit 2026-12-03: In-flight DNS request using old credentials must NOT confirm rotated credentials.
func TestStaleDNSRequestCannotConfirmRotatedCredentials(t *testing.T) {
	oldLog := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = oldLog })

	db := openSingleConnSQLite(t)
	dp, err := CreateDNSProvider(DNSProviderRequest{
		Name: "轮换测试CF", Provider: ddns.ProviderCloudflare, KeySecret: "secret-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := database.NodePool{UUID: "e-cred", InstallID: "inst-e-cred", Name: "前置C", RoutingType: 1, IPV4: "198.51.100.31"}
	landing := database.NodePool{
		UUID: "l-cred", InstallID: "inst-l-cred", Name: "落地C", RoutingType: 2, IPV4: "198.51.100.32",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.32:443?security=reality&pbk=abc&sni=example.com#land"},
	}
	db.Create(&entry)
	db.Create(&landing)
	entryIdent := seedBoundAgent(t, db, entry)

	oldReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardReadyCheckFn = oldReady })

	grp, err := CreateForwardGroup(ForwardGroupRequest{
		Name: "凭据轮换组", PeerUUID: landing.UUID, Protocol: "reality", EntryPort: 18920, Strategy: "failover",
		DDNSEnabled: true, DDNSProviderID: dp.ID, DDNSDomain: "rot.example.com", DDNSTTL: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	pf := database.PortForward{
		ID: "pf-cred-1", GroupID: grp.ID, EntryUUID: entry.UUID, EntryPort: 18920, PeerUUID: landing.UUID,
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: entry.InstallID, PeerInstallID: landing.InstallID, EntryIdentity: entryIdent,
	}
	db.Create(&pf)
	t.Cleanup(func() { forwardHealth.Delete(pf.ID) })
	tgt, err := forwardNodes(db, pf)
	if err != nil {
		t.Fatal(err)
	}
	forwardHealth.Store(pf.ID, forwardObservation{
		at: time.Now(), confirmedAt: time.Now(), link: wgHash(forwardedLink(tgt, pf)), specHash: forwardSpecHash(pf, tgt), activeRev: 1,
	})

	var mu sync.Mutex
	var usedSecrets []string
	oldBlock := make(chan struct{})
	oldEntered := make(chan struct{})
	oldFactory := ddnsProviderFactory
	ddnsProviderFactory = func(creds ddns.Credentials) (ddns.Provider, error) {
		mu.Lock()
		usedSecrets = append(usedSecrets, creds.KeySecret)
		mu.Unlock()
		if creds.KeySecret == "secret-v1" {
			return &blockingDDNSProvider{blockCh: oldBlock, entered: oldEntered}, nil
		}
		return &blockingDDNSProvider{}, nil
	}
	t.Cleanup(func() { ddnsProviderFactory = oldFactory })

	// 1. Start reconcile with secret-v1 and pause in-flight.
	var g database.ForwardGroup
	db.First(&g, "id = ?", grp.ID)
	done := make(chan struct{})
	go func() {
		reconcileOneForwardGroup(context.Background(), g, time.Now())
		close(done)
	}()
	<-oldEntered

	// 2. Rotate credentials to secret-v2 while secret-v1 request is still in-flight.
	if _, err := UpdateDNSProvider(DNSProviderRequest{
		ID: dp.ID, Name: "轮换测试CF", Provider: ddns.ProviderCloudflare, KeySecret: "secret-v2",
	}); err != nil {
		t.Fatal(err)
	}
	close(oldBlock)
	<-done

	// 3. Stale secret-v1 completion must NOT confirm secret-v2 or allow subscription publishing.
	db.First(&g, "id = ?", grp.ID)
	if g.DDNSSyncedSpec != "" || g.ActiveIP != "" || g.ActiveRouteID != "" {
		t.Fatal("stale credential completion changed selection or confirmation")
	}
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 0 {
		t.Fatalf("expected subscription withheld until secret-v2 syncs, got %v", links)
	}

	// 4. Next reconcile uses secret-v2 and confirms + publishes cleanly.
	reconcileOneForwardGroup(context.Background(), g, time.Now())
	db.First(&g, "id = ?", grp.ID)
	if g.DDNSSyncedSpec != forwardGroupDDNSSpec(g, g.ActiveIP) {
		t.Fatalf("expected secret-v2 synced spec after retry, got %q", g.DDNSSyncedSpec)
	}
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 1 {
		t.Fatalf("expected unified link published after secret-v2 sync, got %v", links)
	}
	mu.Lock()
	sawV2 := false
	for _, s := range usedSecrets {
		if s == "secret-v2" {
			sawV2 = true
		}
	}
	mu.Unlock()
	if !sawV2 {
		t.Fatalf("expected second reconcile to call provider with secret-v2, saw %v", usedSecrets)
	}
}

// Audit 2026-12-03 #3: Weighted rotation must allocate equal cooldown dwell time per weight slot
// (3:1 -> 75:25, 1:1 -> 50:50) while still failing over immediately on active node outage.
func TestWeightedRotationHonorsSlotWeightsAndImmediateFailover(t *testing.T) {
	runSim := func(wA, wB, totalTicks int) (int, int) {
		g := database.ForwardGroup{Strategy: ForwardStrategyWeighted, CooldownSec: 120}
		cands := []ForwardCandidate{
			{RouteID: "route-a", EntryName: "A", EntryIP: "198.51.100.1", Priority: 10, Weight: wA, Healthy: true},
			{RouteID: "route-b", EntryName: "B", EntryIP: "198.51.100.2", Priority: 20, Weight: wB, Healthy: true},
		}
		now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
		cursor := 0
		countA, countB := 0, 0
		for i := 0; i < totalTicks; i++ {
			dec, nextCursor := ChooseForwardCandidate(g, cands, now, cursor)
			cursor = nextCursor
			if dec.Selected == nil {
				t.Fatalf("tick %d: expected selected candidate", i)
			}
			if dec.Switched || dec.SlotAdvanced {
				ts := now
				g.LastSwitchAt = &ts
				g.ActiveRouteID = dec.Selected.RouteID
			}
			if dec.Selected.RouteID == "route-a" {
				countA++
			} else {
				countB++
			}
			now = now.Add(10 * time.Second)
		}
		return countA, countB
	}

	// 480 ticks * 10s = 4800s = 10 full 480s cycles of (3*120s + 1*120s).
	a31, b31 := runSim(3, 1, 480)
	if a31 != 360 || b31 != 120 {
		t.Fatalf("3:1 weighted rotation expected 360:120 ticks, got %d:%d", a31, b31)
	}
	a11, b11 := runSim(1, 1, 240)
	if a11 != 120 || b11 != 120 {
		t.Fatalf("1:1 weighted rotation expected 120:120 ticks, got %d:%d", a11, b11)
	}

	// Immediate failover during cooldown if active node goes down.
	t0 := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	g := database.ForwardGroup{Strategy: ForwardStrategyWeighted, CooldownSec: 120, ActiveRouteID: "route-a", LastSwitchAt: &t0}
	dec, _ := ChooseForwardCandidate(g, []ForwardCandidate{
		{RouteID: "route-a", EntryName: "A", EntryIP: "198.51.100.1", Priority: 10, Weight: 3, Healthy: false},
		{RouteID: "route-b", EntryName: "B", EntryIP: "198.51.100.2", Priority: 20, Weight: 1, Healthy: true},
	}, t0.Add(10*time.Second), 1)
	if dec.Selected == nil || dec.Selected.RouteID != "route-b" || !dec.Switched {
		t.Fatalf("expected immediate failover to route-b during cooldown, got %+v", dec)
	}
}

// Audit 2026-12-03: While active entry A is down and DDNS has not yet switched to healthy B,
// subscriptions must NOT export the stale unified domain still pointing at A.
func TestDDNSSubscriptionWithholdsStaleDomainWhileFailingOver(t *testing.T) {
	oldLog := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = oldLog })

	db := openSingleConnSQLite(t)
	entryA := database.NodePool{UUID: "e-sub-a", InstallID: "inst-sub-a", Name: "前置A", RoutingType: 1, IPV4: "198.51.100.41"}
	entryB := database.NodePool{UUID: "e-sub-b", InstallID: "inst-sub-b", Name: "前置B", RoutingType: 1, IPV4: "198.51.100.42"}
	landing := database.NodePool{
		UUID: "l-sub", InstallID: "inst-sub-l", Name: "落地L", RoutingType: 2, IPV4: "198.51.100.43",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.43:443?security=reality&pbk=abc&sni=example.com#land"},
	}
	db.Create(&entryA)
	db.Create(&entryB)
	db.Create(&landing)
	idA := seedBoundAgent(t, db, entryA)
	idB := seedBoundAgent(t, db, entryB)

	oldReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardReadyCheckFn = oldReady })

	mockProv := &blockingDDNSProvider{}
	oldFactory := ddnsProviderFactory
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return mockProv, nil }
	t.Cleanup(func() { ddnsProviderFactory = oldFactory })

	grp, err := CreateForwardGroup(ForwardGroupRequest{
		Name: "故障切换订阅组", PeerUUID: landing.UUID, Protocol: "reality", EntryPort: 18930, Strategy: "failover",
		DDNSEnabled: true, DDNSProvider: ddns.ProviderCloudflare, DDNSKeySecret: "tok-sub", DDNSDomain: "failover.example.com", DDNSTTL: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	pfA := database.PortForward{
		ID: "pf-sub-a", GroupID: grp.ID, EntryUUID: entryA.UUID, EntryPort: 18930, PeerUUID: landing.UUID,
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: entryA.InstallID, PeerInstallID: landing.InstallID, EntryIdentity: idA,
	}
	pfB := database.PortForward{
		ID: "pf-sub-b", GroupID: grp.ID, EntryUUID: entryB.UUID, EntryPort: 18930, PeerUUID: landing.UUID,
		Mode: "public", Protocol: "reality", Priority: 20, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: entryB.InstallID, PeerInstallID: landing.InstallID, EntryIdentity: idB,
	}
	db.Create(&pfA)
	db.Create(&pfB)
	t.Cleanup(func() {
		forwardHealth.Delete(pfA.ID)
		forwardHealth.Delete(pfB.ID)
	})
	tgtA, _ := forwardNodes(db, pfA)
	tgtB, _ := forwardNodes(db, pfB)
	forwardHealth.Store(pfA.ID, forwardObservation{at: time.Now(), confirmedAt: time.Now(), link: wgHash(forwardedLink(tgtA, pfA)), specHash: forwardSpecHash(pfA, tgtA), activeRev: 1})
	forwardHealth.Store(pfB.ID, forwardObservation{at: time.Now(), confirmedAt: time.Now(), link: wgHash(forwardedLink(tgtB, pfB)), specHash: forwardSpecHash(pfB, tgtB), activeRev: 1})

	// 1. Reconcile so A is active and DDNS synced to A; subscription exports unified domain.
	reconcileForwardGroups(context.Background())
	var g database.ForwardGroup
	db.First(&g, "id = ?", grp.ID)
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 1 {
		t.Fatalf("expected unified domain while A healthy, got %v", links)
	}

	// Delay a write for A while a manual switch requests B.
	stale := g
	if err := db.Model(&g).Updates(map[string]interface{}{"switchback": false, "ddns_synced_spec": ""}).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	slow := &blockingDDNSProvider{entered: make(chan struct{}), blockCh: make(chan struct{})}
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return slow, nil }
	backgroundDone := make(chan struct{})
	go func() { defer close(backgroundDone); reconcileOneForwardGroup(ctx, stale, time.Now()) }()
	select {
	case <-slow.entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	manualDone := make(chan error, 1)
	go func() { manualDone <- ForceSwitchForwardGroup(ctx, g.ID, pfB.ID) }()
	close(slow.blockCh)
	<-backgroundDone
	if err := <-manualDone; err != nil {
		t.Fatal(err)
	}
	if len(slow.domains) != 2 || !strings.HasSuffix(slow.domains[1], entryB.IPV4) {
		t.Fatalf("unexpected DNS write order: %v", slow.domains)
	}
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return mockProv, nil }
	// A tick dispatched with the old snapshot must read the committed manual selection.
	reconcileOneForwardGroup(context.Background(), stale, time.Now())
	db.First(&g, "id = ?", grp.ID)
	if g.ActiveRouteID != pfB.ID {
		t.Fatalf("old snapshot overwrote manual switch: %s", g.ActiveRouteID)
	}

	// Both routes still have fresh observations for port 443. Neither confirms 8443.
	oldLink := landing.Links["reality"]
	landing.Links["reality"] = strings.Replace(oldLink, ":443?", ":8443?", 1)
	if err := db.Save(&landing).Error; err != nil {
		t.Fatal(err)
	}
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 0 {
		t.Fatalf("exported unverified landing target: %v", links)
	}
	if err := ForceSwitchForwardGroup(context.Background(), g.ID, pfA.ID); err == nil {
		t.Fatal("accepted unverified landing target")
	}
	landing.Links["reality"] = oldLink
	if err := db.Save(&landing).Error; err != nil {
		t.Fatal(err)
	}
	if err := ForceSwitchForwardGroup(context.Background(), g.ID, pfA.ID); err != nil {
		t.Fatal(err)
	}
	db.First(&g, "id = ?", grp.ID)

	// 2. A goes down, B is still healthy, DDNS has NOT switched to B yet -> must NOT export stale domain pointing to A.
	forwardHealth.Store(pfA.ID, forwardObservation{at: time.Now(), message: "probe failed", consecutiveFails: 3})
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 0 {
		t.Fatalf("expected stale unified domain withheld before DDNS switches to B, got %v", links)
	}

	// 3. Reconcile switches DDNS to B -> now unified domain is published again.
	reconcileForwardGroups(context.Background())
	db.First(&g, "id = ?", grp.ID)
	if g.ActiveRouteID != pfB.ID || g.ActiveIP != entryB.IPV4 {
		t.Fatalf("expected failover to B, got route=%s ip=%s", g.ActiveRouteID, g.ActiveIP)
	}
	if links := managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g); len(links) != 1 {
		t.Fatalf("expected unified domain published after DDNS synced to B, got %v", links)
	}
}

// ForwardList must distinguish a prior snapshot from live stop confirmations.
func TestForwardListDisabledStatusReflectsStopConfirmation(t *testing.T) {
	db := openSingleConnSQLite(t)
	slot := 2
	wgPF := database.PortForward{
		ID: "pf-dis-wg", EntryUUID: "e1", EntryPort: 18940, PeerUUID: "p1", Mode: "wireguard", Protocol: "reality",
		Enabled: true, Revision: 2, Slot: &slot, EntryInstallID: "inst-e1", PeerInstallID: "inst-p1",
		EntryIdentity: "entry1", PeerIdentity: "peer1",
	}
	pubPF := database.PortForward{
		ID: "pf-dis-pub", EntryUUID: "e2", EntryPort: 18941, PeerUUID: "p1", Mode: "public", Protocol: "reality",
		Enabled: true, Revision: 2, EntryInstallID: "inst-e2", PeerInstallID: "inst-p1",
		EntryIdentity: "entry2",
	}
	db.Create(&wgPF)
	db.Create(&pubPF)
	db.Model(&database.PortForward{}).Where("id IN ?", []string{wgPF.ID, pubPF.ID}).Update("enabled", false)
	prev := forwardSendFn
	t.Cleanup(func() {
		forwardSendFn = prev
		for _, id := range []string{wgPF.ID, pubPF.ID} {
			forwardHealth.Delete(id)
			forgetForwardStops(id)
		}
	})

	statusOf := func(id string) string {
		list, err := ForwardList()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range list {
			if v.ID == id {
				return v.Status
			}
		}
		t.Fatalf("forward %s not found", id)
		return ""
	}

	// Offline / unconfirmed on both sides -> pending stop confirmation.
	if got := statusOf(wgPF.ID); got != "停用中，等待 Agent 停止监听" {
		t.Fatalf("unconfirmed WG disabled status = %q", got)
	}
	if got := statusOf(pubPF.ID); got != "停用中，等待 Agent 停止监听" {
		t.Fatalf("unconfirmed public disabled status = %q", got)
	}

	// Old flags alone cannot prove that no later setup reached the agents.
	must23(t, db.Model(&database.PortForward{}).Where("id IN ?", []string{wgPF.ID, pubPF.ID}).
		Updates(map[string]any{"entry_removed": true, "peer_removed": true}).Error)
	if statusOf(wgPF.ID) == "已停用" || statusOf(pubPF.ID) == "已停用" {
		t.Fatal("trusted stop flags from an older snapshot")
	}
	offline := true
	forwardSendFn = func(_ context.Context, id, _, _ string, payload any) (json.RawMessage, error) {
		if offline && id == wgPF.PeerInstallID {
			return nil, errWGTransient
		}
		ref := payload.(wgrelay.Payload)
		return json.Marshal(wgrelay.Status{PairID: ref.PairID, Revision: ref.Revision, Phase: "removed"})
	}
	tick := func(id string) {
		var row database.PortForward
		must23(t, db.First(&row, "id = ?", id).Error)
		runForward(context.Background(), row)
		forwardHealth.Delete(id)
	}
	tick(wgPF.ID)
	tick(pubPF.ID)
	if got := statusOf(wgPF.ID); got != "停用中，等待 Agent 停止监听" {
		t.Fatalf("partially confirmed WG disabled status = %q", got)
	}

	offline = false
	tick(wgPF.ID)
	if got := statusOf(wgPF.ID); got != "已停用" {
		t.Fatalf("fully confirmed WG disabled status = %q", got)
	}
	if got := statusOf(pubPF.ID); got != "已停用" {
		t.Fatalf("fully confirmed public disabled status = %q", got)
	}
}
