package service

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
	"wirearc/internal/database"
)

func openAuditSQLite(t *testing.T) *gorm.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit-b3bad70.db")
	db, err := gorm.Open(sqlite.Open(path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"), &gorm.Config{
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
	if err := db.AutoMigrate(
		&database.WGPair{},
		&database.NodePool{},
		&database.AgentIdentity{},
		&database.SysConfig{},
		&database.DNSProvider{},
		&database.ForwardGroup{},
		&database.PortForward{},
		&database.NodeTrafficStat{},
		&database.AirportSub{},
		&database.AirportNode{},
	); err != nil {
		t.Fatal(err)
	}
	oldDB := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = oldDB })
	return db
}

// Audit b3bad70 #1: HTTP 503 and truncated downloads must return errors and preserve the existing
// airport nodes snapshot, while a valid reduced node list updates normally.
func TestAirportSyncRejects503AndTruncatedStreamAndSupportsNormalReduction(t *testing.T) {
	db := openAuditSQLite(t)

	var mu sync.Mutex
	mode := "503"
	validSingleYAML := strings.TrimSpace(`
proxies:
  - name: "Node-A"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: secret
`) + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "Clash/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		cur := mode
		mu.Unlock()
		switch cur {
		case "503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("<html>503 maintenance</html>"))
		case "truncated":
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			// Advertise a larger Content-Length than written so io.ReadAll returns both the
			// first valid YAML node AND io.ErrUnexpectedEOF.
			_, _ = rw.WriteString(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(validSingleYAML)+2048, validSingleYAML))
			_ = rw.Flush()
			_ = conn.Close()
		case "reduced":
			w.Header().Set("Content-Type", "text/yaml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validSingleYAML))
		}
	}))
	defer srv.Close()

	sub := database.AirportSub{ID: "sub-integrity-1", Name: "稳定性测试机场", URL: srv.URL}
	if err := db.Create(&sub).Error; err != nil {
		t.Fatal(err)
	}
	initialNodes := []database.AirportNode{
		{ID: "n1", SubID: sub.ID, Name: "Node-A", Protocol: "ss", Link: "ss://old-a", RoutingType: 2, OriginalIndex: 0},
		{ID: "n2", SubID: sub.ID, Name: "Node-B", Protocol: "ss", Link: "ss://old-b", RoutingType: 1, OriginalIndex: 1},
	}
	if err := db.Create(&initialNodes).Error; err != nil {
		t.Fatal(err)
	}

	assertTwoInitialNodes := func(stage string) {
		t.Helper()
		var got []database.AirportNode
		if err := db.Where("sub_id = ?", sub.ID).Order("original_index ASC").Find(&got).Error; err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0].Name != "Node-A" || got[1].Name != "Node-B" {
			t.Fatalf("%s: expected original 2 nodes preserved, got %+v", stage, got)
		}
	}

	// 1. Upstream HTTP 503 must fail and keep both old nodes intact.
	prevBlock := airportBlockPrivateIPs
	airportBlockPrivateIPs = false
	t.Cleanup(func() { airportBlockPrivateIPs = prevBlock })
	if err := SyncAirportSubscription(sub.ID); err == nil {
		t.Fatal("expected HTTP 503 sync to return error")
	}
	assertTwoInitialNodes("after-503")

	// 2. Truncated stream after 1 complete YAML node must fail and keep both old nodes intact.
	mu.Lock()
	mode = "truncated"
	mu.Unlock()
	if err := SyncAirportSubscription(sub.ID); err == nil {
		t.Fatal("expected truncated stream sync to return error")
	}
	assertTwoInitialNodes("after-truncated")

	// 3. Genuine HTTP 200 reduction (2 -> 1) must succeed and preserve Node-A's RoutingType.
	mu.Lock()
	mode = "reduced"
	mu.Unlock()
	if err := SyncAirportSubscription(sub.ID); err != nil {
		t.Fatalf("expected valid node reduction sync to succeed, got: %v", err)
	}
	var finalNodes []database.AirportNode
	if err := db.Where("sub_id = ?", sub.ID).Find(&finalNodes).Error; err != nil {
		t.Fatal(err)
	}
	if len(finalNodes) != 1 || finalNodes[0].Name != "Node-A" || finalNodes[0].RoutingType != 2 {
		t.Fatalf("expected 1 updated node with preserved RoutingType=2, got %+v", finalNodes)
	}
}

// Audit b3bad70 #2: Clash YAML VLESS REALITY import -> URI -> ClashNode round-trip must preserve
// single security=reality, public-key, short-id, Vision flow, SNI, fingerprint, ALPN, and packet-encoding.
func TestClashYAMLImportVLESSRealityRoundTripPreservesAllParams(t *testing.T) {
	yamlContent := []byte(`
proxies:
  - name: "JP-REALITY-Vision"
    type: vless
    server: 198.51.100.88
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    network: tcp
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    packet-encoding: xudp
    alpn:
      - h2
      - http/1.1
    reality-opts:
      public-key: PubKeyRealityExample123456
      short-id: 0123abcd
  - name: "US-TLS-WS"
    type: vless
    server: 198.51.100.89
    port: 8443
    uuid: 66666666-7777-4888-8999-000000000000
    network: ws
    tls: true
    servername: ws.example.com
    client-fingerprint: firefox
    ws-opts:
      path: /vless-ws
      headers:
        Host: ws.example.com
`)

	items, err := parseClashYAML(yamlContent)
	if err != nil {
		t.Fatalf("parseClashYAML failed: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 parsed items, got %d", len(items))
	}

	// Verify VLESS REALITY URI has exactly one security=reality value and round-trips losslessly.
	realityURI, err := url.Parse(items[0].Link)
	if err != nil {
		t.Fatalf("url.Parse(reality link) failed: %v", err)
	}
	if secVals := realityURI.Query()["security"]; !slices.Equal(secVals, []string{"reality"}) {
		t.Fatalf("expected single security=[reality], got %v (link=%s)", secVals, items[0].Link)
	}
	parsedReality := ParseLinkToClashNode(items[0].Link, "")
	if parsedReality == nil {
		t.Fatalf("ParseLinkToClashNode returned nil for %s", items[0].Link)
	}
	if !parsedReality.TLS {
		t.Fatal("expected TLS=true for VLESS REALITY")
	}
	if parsedReality.ServerName != "www.microsoft.com" {
		t.Fatalf("expected ServerName=www.microsoft.com, got %q", parsedReality.ServerName)
	}
	if parsedReality.Flow != "xtls-rprx-vision" {
		t.Fatalf("expected Flow=xtls-rprx-vision, got %q", parsedReality.Flow)
	}
	if parsedReality.ClientFingerprint != "chrome" {
		t.Fatalf("expected ClientFingerprint=chrome, got %q", parsedReality.ClientFingerprint)
	}
	if parsedReality.PacketEncoding != "xudp" {
		t.Fatalf("expected PacketEncoding=xudp, got %q", parsedReality.PacketEncoding)
	}
	if !slices.Equal(parsedReality.ALPN, []string{"h2", "http/1.1"}) {
		t.Fatalf("expected ALPN=[h2 http/1.1], got %v", parsedReality.ALPN)
	}
	if parsedReality.RealityOpts == nil ||
		parsedReality.RealityOpts["public-key"] != "PubKeyRealityExample123456" ||
		parsedReality.RealityOpts["short-id"] != "0123abcd" {
		t.Fatalf("unexpected RealityOpts: %+v", parsedReality.RealityOpts)
	}

	// Verify plain VLESS TLS node still produces security=tls without RealityOpts.
	parsedTLS := ParseLinkToClashNode(items[1].Link, "")
	if parsedTLS == nil || !parsedTLS.TLS || parsedTLS.RealityOpts != nil || parsedTLS.ServerName != "ws.example.com" || parsedTLS.Network != "ws" {
		t.Fatalf("unexpected parsed VLESS TLS node: %+v", parsedTLS)
	}
}

// Audit b3bad70 #3: Setting a fixed reset day near month-end must compute previous month from
// the 1st of the current month so non-leap/leap/30-31 boundaries never skip the current month's reset.
func TestResolveTrafficResetAtOnRuleChange_MonthEndBoundaries(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	oldLocal := time.Local
	time.Local = loc
	defer func() { time.Local = oldLocal }()

	cases := []struct {
		name           string
		changedAt      time.Time
		resetDay       int
		wantLastReset  string
		dueAt          time.Time
		createdAt      time.Time
	}{
		{
			name:          "non_leap_mar30_to_31",
			changedAt:     time.Date(2026, time.March, 30, 12, 0, 0, 0, loc),
			resetDay:      31,
			wantLastReset: "2026-02-28",
			dueAt:         time.Date(2026, time.March, 31, 0, 1, 0, 0, loc),
			createdAt:     time.Date(2025, time.January, 1, 0, 0, 0, 0, loc),
		},
		{
			name:          "leap_mar30_to_31",
			changedAt:     time.Date(2024, time.March, 30, 12, 0, 0, 0, loc),
			resetDay:      31,
			wantLastReset: "2024-02-29",
			dueAt:         time.Date(2024, time.March, 31, 0, 1, 0, 0, loc),
			createdAt:     time.Date(2023, time.January, 1, 0, 0, 0, 0, loc),
		},
		{
			name:          "may30_after_30day_april",
			changedAt:     time.Date(2026, time.May, 30, 12, 0, 0, 0, loc),
			resetDay:      31,
			wantLastReset: "2026-04-30",
			dueAt:         time.Date(2026, time.May, 31, 0, 1, 0, 0, loc),
			createdAt:     time.Date(2025, time.January, 1, 0, 0, 0, 0, loc),
		},
		{
			name:          "jan15_year_boundary",
			changedAt:     time.Date(2026, time.January, 15, 12, 0, 0, 0, loc),
			resetDay:      31,
			wantLastReset: "2025-12-31",
			dueAt:         time.Date(2026, time.January, 31, 0, 1, 0, 0, loc),
			createdAt:     time.Date(2025, time.January, 1, 0, 0, 0, 0, loc),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lastReset := ResolveTrafficResetAtOnRuleChange(TrafficResetModeFixedDay, tc.resetDay, tc.changedAt)
			if lastReset == nil {
				t.Fatal("expected non-nil lastReset")
			}
			if got := lastReset.In(loc).Format("2006-01-02"); got != tc.wantLastReset {
				t.Fatalf("expected lastReset=%s, got %s", tc.wantLastReset, got)
			}
			// Must NOT reset early on changedAt.
			if shouldResetNodeTrafficNow(TrafficResetModeFixedDay, tc.resetDay, 30, lastReset, nil, tc.createdAt, tc.changedAt) {
				t.Fatal("must not trigger before target day")
			}
			// Must trigger once on dueAt.
			if !shouldResetNodeTrafficNow(TrafficResetModeFixedDay, tc.resetDay, 30, lastReset, nil, tc.createdAt, tc.dueAt) {
				t.Fatalf("expected reset to trigger on %s", tc.dueAt.Format("2006-01-02"))
			}
			// Once reset is recorded at dueAt, subsequent tick on same day must NOT re-trigger.
			afterReset := tc.dueAt.Add(time.Minute)
			if shouldResetNodeTrafficNow(TrafficResetModeFixedDay, tc.resetDay, 30, &tc.dueAt, nil, tc.createdAt, afterReset) {
				t.Fatal("must not double-trigger after reset completed")
			}
		})
	}
}

// Audit b3bad70 #4: Concurrent delete or URL edit during an in-flight subscription sync must
// prevent stale writes and leave zero orphaned airport_nodes.
func TestAirportSyncConcurrentDeleteAndURLEditLeaveNoOrphans(t *testing.T) {
	prevBlock := airportBlockPrivateIPs
	airportBlockPrivateIPs = false
	t.Cleanup(func() { airportBlockPrivateIPs = prevBlock })
	db := openAuditSQLite(t)

	makeYAML := func(nodeName string) string {
		return fmt.Sprintf("proxies:\n  - name: %q\n    type: ss\n    server: 198.51.100.55\n    port: 8388\n    cipher: aes-128-gcm\n    password: pass\n", nodeName)
	}

	// Case A: Delete subscription while SyncAirportSubscription is downloading.
	enteredDel := make(chan struct{})
	releaseDel := make(chan struct{})
	var onceDel sync.Once
	srvDel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "v2rayN/") {
			onceDel.Do(func() { close(enteredDel) })
			<-releaseDel
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(makeYAML("Orphan-Candidate")))
	}))
	defer srvDel.Close()

	subA := database.AirportSub{ID: "sub-race-del", Name: "待删机场", URL: srvDel.URL}
	if err := db.Create(&subA).Error; err != nil {
		t.Fatal(err)
	}
	syncErrCh := make(chan error, 1)
	go func() { syncErrCh <- SyncAirportSubscription(subA.ID) }()
	<-enteredDel
	if err := DeleteAirportSubscription(subA.ID); err != nil {
		t.Fatalf("DeleteAirportSubscription failed: %v", err)
	}
	close(releaseDel)
	if err := <-syncErrCh; err == nil {
		t.Fatal("expected sync to fail after concurrent delete")
	}
	var subCnt, nodeCnt int64
	db.Model(&database.AirportSub{}).Where("id = ?", subA.ID).Count(&subCnt)
	db.Model(&database.AirportNode{}).Where("sub_id = ?", subA.ID).Count(&nodeCnt)
	if subCnt != 0 || nodeCnt != 0 {
		t.Fatalf("expected 0 subs and 0 orphan nodes, got subs=%d nodes=%d", subCnt, nodeCnt)
	}

	// Case B: Edit subscription URL while SyncAirportSubscription is downloading from old URL.
	enteredEdit := make(chan struct{})
	releaseEdit := make(chan struct{})
	var onceEdit sync.Once
	srvOld := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "v2rayN/") {
			onceEdit.Do(func() { close(enteredEdit) })
			<-releaseEdit
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(makeYAML("Old-URL-Node")))
	}))
	defer srvOld.Close()

	srvNew := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(makeYAML("New-URL-Node")))
	}))
	defer srvNew.Close()

	subB := database.AirportSub{ID: "sub-race-edit", Name: "改链机场", URL: srvOld.URL}
	if err := db.Create(&subB).Error; err != nil {
		t.Fatal(err)
	}
	syncEditErrCh := make(chan error, 1)
	go func() { syncEditErrCh <- SyncAirportSubscription(subB.ID) }()
	<-enteredEdit
	if err := db.Model(&database.AirportSub{}).Where("id = ?", subB.ID).Updates(map[string]interface{}{
		"url":     srvNew.URL,
		"version": gorm.Expr("version + 1"),
	}).Error; err != nil {
		t.Fatal(err)
	}
	close(releaseEdit)
	if err := <-syncEditErrCh; err == nil {
		t.Fatal("expected stale sync for old URL to fail after concurrent URL edit")
	}
	var afterOldNodes []database.AirportNode
	db.Where("sub_id = ?", subB.ID).Find(&afterOldNodes)
	if len(afterOldNodes) != 0 {
		t.Fatalf("stale sync must not write old URL nodes, got %+v", afterOldNodes)
	}
	if err := SyncAirportSubscription(subB.ID); err != nil {
		t.Fatalf("fresh sync for new URL failed: %v", err)
	}
	var afterNewNodes []database.AirportNode
	db.Where("sub_id = ?", subB.ID).Find(&afterNewNodes)
	if len(afterNewNodes) != 1 || afterNewNodes[0].Name != "New-URL-Node" {
		t.Fatalf("expected New-URL-Node after fresh sync, got %+v", afterNewNodes)
	}
}

// Audit b3bad70 #5: Legacy nodes with NULL TrafficHistoryCount must preserve NULL across single
// and batch writes until first EnsureTrafficHistoryCount, and concurrent writes must never skew it.
func TestTrafficHistoryCountPreservesNullUntilInitAndConcurrentWrites(t *testing.T) {
	db := openAuditSQLite(t)

	node := database.NodePool{
		UUID: "node-hist-null", InstallID: "inst-hist-null", Name: "旧存量节点", RoutingType: 2,
		TrafficHistoryCount: nil,
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 3; i++ {
		ts := now.Add(time.Duration(i) * time.Minute)
		if err := db.Create(&database.NodeTrafficStat{
			NodeUUID: node.UUID, ReportedAt: ts,
			HourKey: hourKey(ts), TwoHourKey: twoHourKey(ts), DayKey: dayKey(ts),
			TXBytes: int64(i + 1), RXBytes: int64(i + 1),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Report via production batch writer BEFORE first read: NULL must stay NULL (NOT become 1).
	if err := SaveNodeTrafficPointsBatch([]TrafficBatchItem{{InstallID: node.InstallID, RXBytes: 10, TXBytes: 20}}, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("SaveNodeTrafficPointsBatch failed: %v", err)
	}
	var raw database.NodePool
	if err := db.Select("traffic_history_count").First(&raw, "uuid = ?", node.UUID).Error; err != nil {
		t.Fatal(err)
	}
	if raw.TrafficHistoryCount != nil {
		t.Fatalf("expected TrafficHistoryCount to remain NULL before first init, got %d", *raw.TrafficHistoryCount)
	}

	// First read initializes from actual table count (3 existing + 1 batch = 4).
	if got := GetNodeTrafficHistoryCount(node.UUID); got != 4 {
		t.Fatalf("expected initialized count 4, got %d", got)
	}

	// Batch write with 2 points for the same node must increment by 2 (4 -> 6).
	if err := SaveNodeTrafficPointsBatch([]TrafficBatchItem{
		{InstallID: node.InstallID, RXBytes: 30, TXBytes: 40},
		{InstallID: node.InstallID, RXBytes: 50, TXBytes: 60},
	}, now.Add(6*time.Minute)); err != nil {
		t.Fatalf("batch write 2 points failed: %v", err)
	}
	if got := GetNodeTrafficHistoryCount(node.UUID); got != 6 {
		t.Fatalf("expected count 6 after 2-point batch, got %d", got)
	}

	// Reset to NULL and race EnsureTrafficHistoryCount against concurrent SaveNodeTrafficPointOnly writes.
	if err := db.Model(&database.NodePool{}).Where("uuid = ?", node.UUID).Update("traffic_history_count", nil).Error; err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = EnsureTrafficHistoryCount(node.UUID)
	}()
	for i := 0; i < 5; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			_, _ = SaveNodeTrafficPointOnly(node.InstallID, int64(100+idx), int64(200+idx), now.Add(time.Duration(10+idx)*time.Minute))
		}()
	}
	wg.Wait()

	var actualRows int64
	if err := db.Model(&database.NodeTrafficStat{}).Where("node_uuid = ?", node.UUID).Count(&actualRows).Error; err != nil {
		t.Fatal(err)
	}
	if got := GetNodeTrafficHistoryCount(node.UUID); got != actualRows {
		t.Fatalf("cached count %d diverged from actual rows %d after concurrent init+writes", got, actualRows)
	}
}

// Audit b3bad70 #6: Expired traffic cleanup must update cached counts in the same transaction
// so outer rollbacks preserve both rows and cached counts.
func TestCleanupExpiredTrafficStatsTransactionalCommitAndRollback(t *testing.T) {
	db := openAuditSQLite(t)

	initCount := int64(3)
	node := database.NodePool{
		UUID: "node-cleanup-tx", InstallID: "inst-cleanup-tx", Name: "事务清理节点", RoutingType: 2,
		TrafficHistoryCount: &initCount,
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.Local)
	oldTime := now.AddDate(0, 0, -45)
	rows := []database.NodeTrafficStat{
		{NodeUUID: node.UUID, ReportedAt: oldTime, HourKey: hourKey(oldTime), TwoHourKey: twoHourKey(oldTime), DayKey: dayKey(oldTime), TXBytes: 1, RXBytes: 1},
		{NodeUUID: node.UUID, ReportedAt: oldTime.Add(time.Hour), HourKey: hourKey(oldTime.Add(time.Hour)), TwoHourKey: twoHourKey(oldTime.Add(time.Hour)), DayKey: dayKey(oldTime), TXBytes: 2, RXBytes: 2},
		{NodeUUID: node.UUID, ReportedAt: now, HourKey: hourKey(now), TwoHourKey: twoHourKey(now), DayKey: dayKey(now), TXBytes: 3, RXBytes: 3},
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}

	// 1. Rollback outer transaction: both expired rows and cached count must stay at 3.
	txRollback := db.Begin()
	if err := cleanupExpiredTrafficStats(txRollback, now, 30); err != nil {
		txRollback.Rollback()
		t.Fatalf("cleanupExpiredTrafficStats failed: %v", err)
	}
	if err := txRollback.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	var cntAfterRollback int64
	db.Model(&database.NodeTrafficStat{}).Where("node_uuid = ?", node.UUID).Count(&cntAfterRollback)
	if cntAfterRollback != 3 || GetNodeTrafficHistoryCount(node.UUID) != 3 {
		t.Fatalf("rollback must preserve rows=3 and cached=3, got rows=%d cached=%d", cntAfterRollback, GetNodeTrafficHistoryCount(node.UUID))
	}

	// 2. Commit outer transaction: 2 expired rows deleted, cached count drops atomically to 1.
	txCommit := db.Begin()
	if err := cleanupExpiredTrafficStats(txCommit, now, 30); err != nil {
		txCommit.Rollback()
		t.Fatalf("cleanupExpiredTrafficStats commit pass failed: %v", err)
	}
	if err := txCommit.Commit().Error; err != nil {
		t.Fatal(err)
	}
	var cntAfterCommit int64
	db.Model(&database.NodeTrafficStat{}).Where("node_uuid = ?", node.UUID).Count(&cntAfterCommit)
	if cntAfterCommit != 1 || GetNodeTrafficHistoryCount(node.UUID) != 1 {
		t.Fatalf("commit must leave rows=1 and cached=1, got rows=%d cached=%d", cntAfterCommit, GetNodeTrafficHistoryCount(node.UUID))
	}
}

// Audit b3bad70 #7: ForwardList and ListForwardGroups must invalidate stale health immediately
// when the landing port changes, before the next probe completes.
func TestForwardListInvalidatesStaleHealthOnLandingPortChange(t *testing.T) {
	db := openAuditSQLite(t)

	entry := database.NodePool{UUID: "e-list-port", InstallID: "inst-e-list", Name: "前置列表", RoutingType: 1, IPV4: "198.51.100.71"}
	landing := database.NodePool{
		UUID: "l-list-port", InstallID: "inst-l-list", Name: "落地列表", RoutingType: 2, IPV4: "198.51.100.72",
		Links:     map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.72:443?security=reality&pbk=abc&sni=example.com#land"},
		LinkPorts: map[string]int{"reality": 443},
	}
	db.Create(&entry)
	db.Create(&landing)
	entryIdent := seedBoundAgent(t, db, entry)
	prevReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(id, identity string) bool { return id == entry.InstallID && identity == entryIdent }
	t.Cleanup(func() { forwardReadyCheckFn = prevReady })

	grp, err := CreateForwardGroup(ForwardGroupRequest{
		Name: "列表一致性组", PeerUUID: landing.UUID, Protocol: "reality", EntryPort: 18970, Strategy: "failover",
	})
	if err != nil {
		t.Fatal(err)
	}
	pf := database.PortForward{
		ID: "pf-list-port", GroupID: grp.ID, EntryUUID: entry.UUID, EntryPort: 18970, PeerUUID: landing.UUID,
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
		EntryInstallID: entry.InstallID, PeerInstallID: landing.InstallID, EntryIdentity: entryIdent,
	}
	db.Create(&pf)
	t.Cleanup(func() { forwardHealth.Delete(pf.ID) })

	tgt443, err := forwardNodes(db, pf)
	if err != nil {
		t.Fatal(err)
	}
	forwardHealth.Store(pf.ID, forwardObservation{
		at: time.Now(), confirmedAt: time.Now(), link: wgHash(forwardedLink(tgt443, pf)),
		specHash: forwardSpecHash(pf, tgt443), activeRev: 1, latencyMs: 12,
	})

	// 1. Before change: ForwardList and ListForwardGroups report healthy.
	list1, err := ForwardList()
	if err != nil || len(list1) != 1 || !list1[0].Healthy || list1[0].Status != "TCP 可达" {
		t.Fatalf("expected healthy forward on 443, got err=%v list=%+v", err, list1)
	}
	groups1, err := ListForwardGroups()
	if err != nil || len(groups1) != 1 || groups1[0].HealthyCount != 1 {
		t.Fatalf("expected group HealthyCount=1 on 443, got err=%v groups=%+v", err, groups1)
	}

	// 2. Landing port changes 443 -> 8443 before next probe: list & group count must drop to unverified.
	landing.Links["reality"] = strings.Replace(landing.Links["reality"], ":443?", ":8443?", 1)
	landing.LinkPorts["reality"] = 8443
	if err := db.Save(&landing).Error; err != nil {
		t.Fatal(err)
	}
	list2, err := ForwardList()
	if err != nil || len(list2) != 1 || list2[0].Healthy || list2[0].Status != "等待 Agent 确认" {
		t.Fatalf("expected stale health invalidated after 443->8443 change, got err=%v list=%+v", err, list2)
	}
	groups2, err := ListForwardGroups()
	if err != nil || len(groups2) != 1 || groups2[0].HealthyCount != 0 {
		t.Fatalf("expected group HealthyCount=0 after 443->8443 change, got err=%v groups=%+v", err, groups2)
	}

	// 3. Once new port 8443 is verified, ForwardList reports healthy again.
	tgt8443, err := forwardNodes(db, pf)
	if err != nil {
		t.Fatal(err)
	}
	forwardHealth.Store(pf.ID, forwardObservation{
		at: time.Now(), confirmedAt: time.Now(), link: wgHash(forwardedLink(tgt8443, pf)),
		specHash: forwardSpecHash(pf, tgt8443), activeRev: 1, latencyMs: 9,
	})
	list3, err := ForwardList()
	if err != nil || len(list3) != 1 || !list3[0].Healthy || list3[0].Status != "TCP 可达" {
		t.Fatalf("expected healthy forward once 8443 verified, got err=%v list=%+v", err, list3)
	}
}
