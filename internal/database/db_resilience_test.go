package database

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirearc/internal/logger"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func openIsolatedSQLite(t *testing.T, path string) *gorm.DB {
	t.Helper()
	dsn := path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite %s: %v", path, err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("sql.DB %s: %v", path, err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
}

func saveInitDBHooks(t *testing.T) {
	t.Helper()
	oldLog := logger.Log
	oldConsoleLog := logger.ConsoleAndLog
	if logger.Log == nil {
		logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if logger.ConsoleAndLog == nil {
		logger.ConsoleAndLog = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	oldDB := DB
	oldPath := dbConfigPath
	oldDeadline := pgStartupRetryDeadline
	oldInitial := pgStartupRetryInitial
	oldMax := pgStartupRetryMax
	oldSleep := pgRetrySleep
	oldOpenPG := openPostgresFn
	oldOpenSQLite := openSQLiteFn
	oldHook := migrateBeforeInsert
	t.Cleanup(func() {
		logger.Log = oldLog
		logger.ConsoleAndLog = oldConsoleLog
		DB = oldDB
		dbConfigPath = oldPath
		pgStartupRetryDeadline = oldDeadline
		pgStartupRetryInitial = oldInitial
		pgStartupRetryMax = oldMax
		pgRetrySleep = oldSleep
		openPostgresFn = oldOpenPG
		openSQLiteFn = oldOpenSQLite
		migrateBeforeInsert = oldHook
	})
}

func TestInitDBPostgresLateStartupRetriesAndSucceeds(t *testing.T) {
	t.Chdir(t.TempDir())
	saveInitDBHooks(t)
	dir := t.TempDir()
	dbConfigPath = filepath.Join(dir, "dbconfig.json")
	origCfg := "{\n  \"type\": \"postgres\",\n  \"host\": \"pg.local\",\n  \"port\": 5432,\n  \"user\": \"wirearc\",\n  \"password\": \"secret\",\n  \"dbname\": \"wirearc\"\n}\n"
	if err := os.WriteFile(dbConfigPath, []byte(origCfg), 0600); err != nil {
		t.Fatal(err)
	}

	pgStartupRetryDeadline = 2 * time.Second
	pgStartupRetryInitial = 5 * time.Millisecond
	pgStartupRetryMax = 20 * time.Millisecond
	var sleeps []time.Duration
	pgRetrySleep = func(d time.Duration) { sleeps = append(sleeps, d) }

	sqliteCalled := false
	openSQLiteFn = func() (*gorm.DB, error) {
		sqliteCalled = true
		return nil, errors.New("unexpected sqlite fallback")
	}

	attempts := 0
	pgStandInPath := filepath.Join(dir, "pg-standin.db")
	openPostgresFn = func(cfg DBConfig) (*gorm.DB, error) {
		attempts++
		if attempts < 3 {
			return nil, errors.New("connection refused: postgres still starting")
		}
		return openIsolatedSQLite(t, pgStandInPath), nil
	}

	// Stub SyncNodeTrafficStatSequence safely: InitDBWithError logs warn on non-PG dialect and succeeds.
	if err := InitDBWithError(); err != nil {
		t.Fatalf("expected InitDBWithError to succeed after PG becomes ready on attempt 3, got %v", err)
	}
	if attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts)
	}
	if len(sleeps) != 2 {
		t.Fatalf("expected 2 backoff sleeps, got %v", sleeps)
	}
	if sqliteCalled {
		t.Fatal("must NEVER fall back to SQLite when PostgreSQL is configured")
	}
	gotCfg, _ := os.ReadFile(dbConfigPath)
	if string(gotCfg) != origCfg {
		t.Fatalf("dbconfig.json was modified: got %q", string(gotCfg))
	}
}

func TestInitDBPostgresOfflineDoesNotFallbackOrOverwriteConfig(t *testing.T) {
	saveInitDBHooks(t)
	dir := t.TempDir()
	dbConfigPath = filepath.Join(dir, "dbconfig.json")
	origCfg := `{"type":"postgres","host":"127.0.0.1","port":5432,"dbname":"wirearc"}`
	if err := os.WriteFile(dbConfigPath, []byte(origCfg), 0600); err != nil {
		t.Fatal(err)
	}

	DB = nil
	pgStartupRetryDeadline = 40 * time.Millisecond
	pgStartupRetryInitial = 10 * time.Millisecond
	pgStartupRetryMax = 20 * time.Millisecond
	pgRetrySleep = time.Sleep

	sqliteCalled := false
	openSQLiteFn = func() (*gorm.DB, error) {
		sqliteCalled = true
		return openIsolatedSQLite(t, filepath.Join(dir, "forbidden.db")), nil
	}
	attempts := 0
	openPostgresFn = func(cfg DBConfig) (*gorm.DB, error) {
		attempts++
		return nil, errors.New("dial tcp: connection refused")
	}

	err := InitDBWithError()
	if err == nil {
		t.Fatal("expected InitDBWithError to return error when PostgreSQL remains offline past deadline")
	}
	if attempts < 2 {
		t.Fatalf("expected multiple retry attempts before giving up, got %d", attempts)
	}
	if sqliteCalled || DB != nil {
		t.Fatalf("InitDBWithError fell back to SQLite! sqliteCalled=%v DB=%v", sqliteCalled, DB)
	}
	gotCfg, _ := os.ReadFile(dbConfigPath)
	if string(gotCfg) != origCfg {
		t.Fatalf("dbconfig.json was overwritten on PG failure: got %q", string(gotCfg))
	}
}

func TestInitDBCorruptConfigFailsWithoutFallbackOrOverwrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{name: "corrupt JSON", content: `{"type":"postgres", BROKEN`},
		{name: "unknown type", content: `{"type":"mysql","host":"127.0.0.1"}`},
		{name: "null JSON", content: `null`},
		{name: "empty object missing type", content: `{}`},
		{name: "postgres fields without type", content: `{"host":"pg.internal","port":5432,"dbname":"wirearc"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saveInitDBHooks(t)
			dir := t.TempDir()
			dbConfigPath = filepath.Join(dir, "dbconfig.json")
			if err := os.WriteFile(dbConfigPath, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}

			DB = nil
			sqliteCalled := false
			openSQLiteFn = func() (*gorm.DB, error) {
				sqliteCalled = true
				return openIsolatedSQLite(t, filepath.Join(dir, "forbidden.db")), nil
			}

			if err := InitDBWithError(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if sqliteCalled || DB != nil {
				t.Fatalf("must not fall back to SQLite for %s", tc.name)
			}
			gotCfg, _ := os.ReadFile(dbConfigPath)
			if string(gotCfg) != tc.content {
				t.Fatalf("dbconfig.json was overwritten for %s: got %q", tc.name, string(gotCfg))
			}
		})
	}
}

func TestInitDBMissingConfigUsesSQLiteFirstInstall(t *testing.T) {
	t.Chdir(t.TempDir())
	saveInitDBHooks(t)
	dir := t.TempDir()
	dbConfigPath = filepath.Join(dir, "nonexistent-dbconfig.json")

	cfg, err := LoadDBConfigStrict()
	if err != nil {
		t.Fatalf("missing config should default to sqlite on first install, got %v", err)
	}
	if cfg.Type != "sqlite" {
		t.Fatalf("expected type=sqlite, got %q", cfg.Type)
	}

	openSQLiteFn = func() (*gorm.DB, error) {
		return openIsolatedSQLite(t, filepath.Join(dir, "first-install.db")), nil
	}
	if err := InitDBWithError(); err != nil {
		t.Fatalf("first install SQLite InitDBWithError failed: %v", err)
	}
	if DB == nil {
		t.Fatal("expected DB to be initialized")
	}
}

func seedMigrationSourceAndTarget(t *testing.T, srcDB, dstDB *gorm.DB) {
	t.Helper()
	if err := autoMigrateAll(srcDB); err != nil {
		t.Fatalf("migrate src schema: %v", err)
	}
	if err := autoMigrateAll(dstDB); err != nil {
		t.Fatalf("migrate dst schema: %v", err)
	}

	now := time.Now().Truncate(time.Second)

	// Populate source DB with rich data, non-contiguous traffic stat IDs across multiple batches,
	// and deliberately leave custom_nodes & airport_subs EMPTY.
	if err := srcDB.Create(&SysConfig{Key: "panel_url", Value: "https://src.example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	srcNodes := []NodePool{
		{UUID: "src-entry", InstallID: "srcentry0001", Name: "SrcEntry", RoutingType: 1, IPV4: "198.51.100.1", TrafficCycle: 3, TrafficHistoryBaseCycle: 1},
		{UUID: "src-land", InstallID: "srcland00002", Name: "SrcLand", RoutingType: 2, IPV4: "198.51.100.2"},
	}
	for _, n := range srcNodes {
		if err := srcDB.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, ai := range []AgentIdentity{
		{NodeUUID: "src-entry", InstallID: "srcentry0001", Bound: true, SecretHash: strings.Repeat("a", 64)},
		{NodeUUID: "src-land", InstallID: "srcland00002", Bound: true, SecretHash: strings.Repeat("b", 64)},
	} {
		if err := srcDB.Create(&ai).Error; err != nil {
			t.Fatal(err)
		}
	}
	pair := WGPair{
		ID:                "0123456789abcdef",
		EntryUUID:         "src-entry",
		PeerUUID:          "src-land",
		EntryInstallID:    "srcentry0001",
		PeerInstallID:     "srcland00002",
		EntryPort:         8443,
		TargetPort:        443,
		EntryWGPort:       51830,
		PeerWGPort:        51831,
		EntryAddress:      "10.202.0.1/32",
		PeerAddress:       "10.202.0.2/32",
		Enabled:           true,
		Status:            "active",
		DesiredRevision:   3,
		AppliedRevision:   3,
		EntryIdentityHash: strings.Repeat("a", 64),
		PeerIdentityHash:  strings.Repeat("b", 64),
	}
	if err := srcDB.Create(&pair).Error; err != nil {
		t.Fatal(err)
	}
	for _, pn := range []WGPairNode{
		{NodeUUID: "src-entry", PairID: pair.ID},
		{NodeUUID: "src-land", PairID: pair.ID},
	} {
		if err := srcDB.Create(&pn).Error; err != nil {
			t.Fatal(err)
		}
	}

	// 12 traffic stat rows with gaps in IDs (10, 20, ..., 120) to verify stable PK keyset pagination.
	for i := 1; i <= 12; i++ {
		st := NodeTrafficStat{
			ID:           uint64(i * 10),
			TrafficCycle: int64(2 + i/7),
			NodeUUID:     "src-entry",
			ReportedAt:   now.Add(time.Duration(i) * time.Minute),
			HourKey:      2026120100 + i%24,
			TwoHourKey:   2026120100,
			DayKey:       20261201,
			TXBytes:      int64(i * 1000),
			RXBytes:      int64(i * 2000),
		}
		if err := srcDB.Create(&st).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Pre-populate target DB with existing data (including tables that are EMPTY in source).
	if err := dstDB.Create(&SysConfig{Key: "panel_url", Value: "https://existing-target.example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := dstDB.Create(&NodePool{UUID: "dst-old", InstallID: "dstold000001", Name: "OldTargetNode", RoutingType: 1}).Error; err != nil {
		t.Fatal(err)
	}
	if err := dstDB.Create(&CustomNode{ID: "dst-custom-1", Name: "OldCustom", Link: "ss://old@1.1.1.1:8388", Protocol: "ss", RoutingType: 1}).Error; err != nil {
		t.Fatal(err)
	}
	if err := dstDB.Create(&AirportSub{ID: "dst-sub-1", Name: "OldAirport", URL: "https://old.airport.test"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := dstDB.Create(&NodeTrafficStat{
		ID:         999,
		NodeUUID:   "dst-old",
		ReportedAt: now,
		HourKey:    2026113000,
		TwoHourKey: 2026113000,
		DayKey:     20261130,
		TXBytes:    777,
		RXBytes:    888,
	}).Error; err != nil {
		t.Fatal(err)
	}
}

func verifyRollbackAndRetry(t *testing.T, srcDB, dstDB *gorm.DB) {
	t.Helper()
	seedMigrationSourceAndTarget(t, srcDB, dstDB)

	// 1. Inject a mid-flight failure during the 2nd batch of node_traffic_stats (after all clears & parent inserts).
	oldHook := migrateBeforeInsert
	t.Cleanup(func() { migrateBeforeInsert = oldHook })
	migrateBeforeInsert = func(tableName string, batchIndex int) error {
		if tableName == "node_traffic_stats" && batchIndex == 1 {
			return errors.New("injected mid-migration write failure")
		}
		return nil
	}

	if err := migrateSQLiteToTarget(srcDB, dstDB, 5); err == nil {
		t.Fatal("expected migration to fail on injected mid-flight error")
	}

	// Confirm FULL rollback: all pre-existing target data must be 100% preserved!
	var dstCfg SysConfig
	if err := dstDB.First(&dstCfg, "key = ?", "panel_url").Error; err != nil || dstCfg.Value != "https://existing-target.example.com" {
		t.Fatalf("rollback failed for sys_config: %+v err=%v", dstCfg, err)
	}
	var dstOldNode NodePool
	if err := dstDB.First(&dstOldNode, "uuid = ?", "dst-old").Error; err != nil {
		t.Fatalf("rollback failed for node_pool: %v", err)
	}
	var customCount, subCount, statCount int64
	dstDB.Model(&CustomNode{}).Count(&customCount)
	dstDB.Model(&AirportSub{}).Count(&subCount)
	dstDB.Model(&NodeTrafficStat{}).Count(&statCount)
	if customCount != 1 || subCount != 1 || statCount != 1 {
		t.Fatalf("rollback did not preserve pre-existing target rows: custom=%d sub=%d stats=%d", customCount, subCount, statCount)
	}

	// 2. Retry migration cleanly without error injection.
	migrateBeforeInsert = nil
	if err := migrateSQLiteToTarget(srcDB, dstDB, 5); err != nil {
		t.Fatalf("retry migration failed: %v", err)
	}

	// Empty source tables must now be empty in target.
	dstDB.Model(&CustomNode{}).Count(&customCount)
	dstDB.Model(&AirportSub{}).Count(&subCount)
	if customCount != 0 || subCount != 0 {
		t.Fatalf("empty source tables did not clear target tables: custom=%d sub=%d", customCount, subCount)
	}

	// Verify sys_config, node_pool, agent_identities, wg_pairs, wg_pair_nodes, and all 12 traffic stats.
	dstDB.First(&dstCfg, "key = ?", "panel_url")
	if dstCfg.Value != "https://src.example.com" {
		t.Fatalf("sys_config mismatch: %q", dstCfg.Value)
	}
	var nodeCount, idCount, pairCount, pairNodeCount int64
	dstDB.Model(&NodePool{}).Count(&nodeCount)
	dstDB.Model(&AgentIdentity{}).Count(&idCount)
	dstDB.Model(&WGPair{}).Count(&pairCount)
	dstDB.Model(&WGPairNode{}).Count(&pairNodeCount)
	dstDB.Model(&NodeTrafficStat{}).Count(&statCount)
	if nodeCount != 2 || idCount != 2 || pairCount != 1 || pairNodeCount != 2 || statCount != 12 {
		t.Fatalf("migrated row counts mismatch: nodes=%d ids=%d pairs=%d pairNodes=%d stats=%d",
			nodeCount, idCount, pairCount, pairNodeCount, statCount)
	}

	var migratedStats []NodeTrafficStat
	if err := dstDB.Order("id ASC").Find(&migratedStats).Error; err != nil {
		t.Fatal(err)
	}
	if len(migratedStats) != 12 || migratedStats[0].ID != 10 || migratedStats[11].ID != 120 {
		t.Fatalf("keyset pagination lost or reordered rows: len=%d first=%d last=%d",
			len(migratedStats), migratedStats[0].ID, migratedStats[len(migratedStats)-1].ID)
	}

	var migratedNode NodePool
	if err := dstDB.First(&migratedNode, "uuid = ?", "src-entry").Error; err != nil {
		t.Fatal(err)
	}
	if migratedNode.TrafficCycle != 3 || migratedNode.TrafficHistoryBaseCycle != 1 || migratedStats[0].TrafficCycle != 2 || migratedStats[11].TrafficCycle != 3 {
		t.Fatal("billing cycle lost when migrating history or node counters")
	}

	// 3. First new insert after migration (auto-increment ID) must succeed without PK collision.
	freshStat := NodeTrafficStat{
		NodeUUID:   "src-entry",
		ReportedAt: time.Now(),
		HourKey:    2026120123,
		TwoHourKey: 2026120122,
		DayKey:     20261201,
		TXBytes:    42,
		RXBytes:    84,
	}
	if err := dstDB.Create(&freshStat).Error; err != nil {
		t.Fatalf("first insert into node_traffic_stats after migration failed: %v", err)
	}
	if freshStat.ID <= 120 {
		t.Fatalf("expected new auto-increment ID > 120, got %d", freshStat.ID)
	}
}

func TestMigrateSQLiteToTargetRollbackAndRetry(t *testing.T) {
	dir := t.TempDir()
	srcDB := openIsolatedSQLite(t, filepath.Join(dir, "src.db"))
	dstDB := openIsolatedSQLite(t, filepath.Join(dir, "dst.db"))
	verifyRollbackAndRetry(t, srcDB, dstDB)
}

func TestSwitchDatabaseConfigWriteFailureKeepsOldDBAlive(t *testing.T) {
	saveInitDBHooks(t)
	dir := t.TempDir()
	oldDB := openIsolatedSQLite(t, filepath.Join(dir, "old.db"))
	if err := autoMigrateAll(oldDB); err != nil {
		t.Fatal(err)
	}
	if err := oldDB.Create(&SysConfig{Key: "panel_url", Value: "https://old-db.example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	DB = oldDB

	// Point dbConfigPath to an existing directory so atomic rename fails deterministically.
	blockingDir := filepath.Join(dir, "dbconfig.json")
	dbConfigPath = blockingDir
	t.Setenv(InitialAdminPasswordEnv, "TestFixtureOnly9147!")

	openCalls := 0
	openSQLiteFn = func() (*gorm.DB, error) {
		openCalls++
		// Inject the write failure only after the strict source config check.
		if err := os.Mkdir(blockingDir, 0700); err != nil {
			t.Fatal(err)
		}
		return openIsolatedSQLite(t, filepath.Join(dir, "new.db")), nil
	}
	err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, func() error { t.Fatal("restart on failed save"); return nil })
	if err == nil {
		t.Fatal("expected SwitchDatabase to fail when dbconfig.json cannot be saved")
	}
	if openCalls != 1 {
		t.Fatalf("expected injected openSQLiteFn to be called exactly once, got %d", openCalls)
	}
	if !strings.Contains(err.Error(), "保存配置文件失败") {
		t.Fatalf("expected config-save failure branch, got: %v", err)
	}
	if DB != oldDB {
		t.Fatal("DB must remain on oldDB when config persistence fails")
	}
	var got SysConfig
	if qErr := DB.First(&got, "key = ?", "panel_url").Error; qErr != nil || got.Value != "https://old-db.example.com" {
		t.Fatalf("oldDB must stay open and readable after failed switch, err=%v got=%q", qErr, got.Value)
	}
}

func TestMigrateSQLitePreservesDisabledForwardsAndSwitchbackFalse(t *testing.T) {
	saveInitDBHooks(t)
	dir := t.TempDir()
	srcDB := openIsolatedSQLite(t, filepath.Join(dir, "src-bool.db"))
	dst1DB := openIsolatedSQLite(t, filepath.Join(dir, "dst1-bool.db"))
	dst2DB := openIsolatedSQLite(t, filepath.Join(dir, "dst2-bool.db"))
	for _, db := range []*gorm.DB{srcDB, dst1DB, dst2DB} {
		if err := autoMigrateAll(db); err != nil {
			t.Fatal(err)
		}
	}

	if err := srcDB.Create(&SysConfig{Key: "panel_url", Value: "https://bool.example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Create(&NodePool{UUID: "entry-1", InstallID: "inst-e1", Name: "前置", RoutingType: 1, IPV4: "198.51.100.1"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Create(&NodePool{UUID: "peer-1", InstallID: "inst-p1", Name: "落地", RoutingType: 2, IPV4: "198.51.100.2"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Create(&ForwardGroup{
		CanvasID: "canvas-one", CanvasName: "跨区中转",
		ID: "grp-false", Name: "关闭自动回切组", PeerUUID: "peer-1", Protocol: "reality", EntryPort: 19001, Strategy: "failover", Switchback: true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Model(&ForwardGroup{}).Where("id = ?", "grp-false").Update("switchback", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Create(&PortForward{
		ID: "pf-disabled", GroupID: "grp-false", EntryUUID: "entry-1", EntryPort: 19001, PeerUUID: "peer-1",
		Mode: "public", Protocol: "reality", Priority: 10, Weight: 1, Enabled: true, Revision: 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Model(&PortForward{}).Where("id = ?", "pf-disabled").Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}

	// Migrate twice (src -> dst1 -> dst2) and verify false values stay false throughout.
	if err := migrateSQLiteToTarget(srcDB, dst1DB, 10); err != nil {
		t.Fatalf("first migration failed: %v", err)
	}
	if err := migrateSQLiteToTarget(dst1DB, dst2DB, 10); err != nil {
		t.Fatalf("second migration failed: %v", err)
	}
	for label, db := range map[string]*gorm.DB{"dst1": dst1DB, "dst2": dst2DB} {
		var g ForwardGroup
		if err := db.First(&g, "id = ?", "grp-false").Error; err != nil {
			t.Fatalf("%s load group failed: %v", label, err)
		}
		if g.CanvasID != "canvas-one" || g.CanvasName != "跨区中转" {
			t.Fatalf("%s lost relay canvas during migration", label)
		}
		if g.Switchback {
			t.Fatalf("%s expected Switchback=false after migration, got true", label)
		}
		var pf PortForward
		if err := db.First(&pf, "id = ?", "pf-disabled").Error; err != nil {
			t.Fatalf("%s load port_forward failed: %v", label, err)
		}
		if pf.Enabled {
			t.Fatalf("%s expected Enabled=false after migration, got true", label)
		}
	}
}

func TestMigrateSQLiteToTargetIdempotentDNSProviders(t *testing.T) {
	saveInitDBHooks(t)
	dir := t.TempDir()
	srcDB := openIsolatedSQLite(t, filepath.Join(dir, "src-dns.db"))
	dstDB := openIsolatedSQLite(t, filepath.Join(dir, "dst-dns.db"))
	if err := autoMigrateAll(srcDB); err != nil {
		t.Fatal(err)
	}
	if err := autoMigrateAll(dstDB); err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Create(&SysConfig{Key: "panel_url", Value: "https://src.example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := srcDB.Create(&DNSProvider{ID: "dp-1", Name: "CF主号", Provider: "cloudflare", KeySecret: "tok-1"}).Error; err != nil {
		t.Fatal(err)
	}

	// First and second migration must both succeed cleanly without dns_providers PK conflict.
	if err := migrateSQLiteToTarget(srcDB, dstDB, 10); err != nil {
		t.Fatalf("first migration failed: %v", err)
	}
	if err := migrateSQLiteToTarget(srcDB, dstDB, 10); err != nil {
		t.Fatalf("repeated migration with existing dns_providers failed: %v", err)
	}
	var cnt int64
	if err := dstDB.Model(&DNSProvider{}).Count(&cnt).Error; err != nil || cnt != 1 {
		t.Fatalf("expected 1 migrated dns_provider, got %d err=%v", cnt, err)
	}

	// Empty source dns_providers must clear target dns_providers on re-migration.
	if err := srcDB.Exec("DELETE FROM dns_providers").Error; err != nil {
		t.Fatal(err)
	}
	if err := migrateSQLiteToTarget(srcDB, dstDB, 10); err != nil {
		t.Fatalf("migration with empty source dns_providers failed: %v", err)
	}
	if err := dstDB.Model(&DNSProvider{}).Count(&cnt).Error; err != nil || cnt != 0 {
		t.Fatalf("expected 0 target dns_providers after empty-source migration, got %d err=%v", cnt, err)
	}
}

// Exercise the same conversion and rollback checks on every run, then repeat
// with the real PostgreSQL driver in the integration test below.
type postgresWidthFixture struct{ gorm.Dialector }

func (postgresWidthFixture) Name() string { return "postgres" }

func TestMigrationRejectsOversizedFields(t *testing.T) {
	src := openIsolatedSQLite(t, filepath.Join(t.TempDir(), "src.db"))
	dst := openIsolatedSQLite(t, filepath.Join(t.TempDir(), "dst.db"))
	seedMigrationSourceAndTarget(t, src, dst)
	dst.Config.Dialector = postgresWidthFixture{dst.Config.Dialector}
	verifyMigrationWidths(t, src, dst)
}

func verifyMigrationWidths(t *testing.T, src, dst *gorm.DB) {
	t.Helper()
	oversized := strings.Repeat("d", 256)
	group := ForwardGroup{ID: "width-group", Name: "relay", PeerUUID: "src-land", EntryPort: 4000, Protocol: "reality", DDNSDomain: oversized}
	if err := src.Create(&group).Error; err != nil {
		t.Fatal(err)
	}
	sub := AirportSub{ID: "width-sub", Name: strings.Repeat("界", 65), URL: "https://example.org/sub"}
	if err := src.Create(&sub).Error; err != nil {
		t.Fatal(err)
	}
	var original SysConfig
	if err := dst.First(&original, "key = ?", "panel_url").Error; err != nil {
		t.Fatal(err)
	}
	reject := func(field, value string) {
		t.Helper()
		err := migrateSQLiteToTarget(src, dst, 5)
		if err == nil || !strings.Contains(err.Error(), field) || strings.Contains(err.Error(), value) {
			t.Fatalf("expected safe field-specific rejection of %s, got %v", field, err)
		}
		var current SysConfig
		if err := dst.First(&current, "key = ?", "panel_url").Error; err != nil || current.Value != original.Value {
			t.Fatalf("target changed on error: %v", err)
		}
		var count int64
		if err := dst.Model(&ForwardGroup{}).Where("id = ?", group.ID).Count(&count).Error; err != nil || count != 0 {
			t.Fatalf("target retained partial group: %d, %v", count, err)
		}
	}
	reject("forward_groups.ddns_domain", oversized)
	if err := src.Model(&group).Update("ddns_domain", "relay.example.org").Error; err != nil {
		t.Fatal(err)
	}
	reject("airport_subs.name", sub.Name)
	if _, simulated := dst.Dialector.(postgresWidthFixture); simulated {
		// The full retry also calls PostgreSQL's sequence functions.
		return
	}
	boundary := strings.Repeat("界", 64)
	if err := src.Model(&sub).Update("name", boundary).Error; err != nil {
		t.Fatal(err)
	}
	if err := migrateSQLiteToTarget(src, dst, 5); err != nil {
		t.Fatal(err)
	}
	var out AirportSub
	if err := dst.First(&out, "id = ?", sub.ID).Error; err != nil || out.Name != boundary {
		t.Fatalf("unicode boundary changed: %v", err)
	}
}

func TestMigrateToRealPostgresIfConfigured(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("WIREARC_TEST_PG_DSN"))
	if dsn == "" {
		t.Skip("set WIREARC_TEST_PG_DSN to run real PostgreSQL atomic migration acceptance test")
	}

	srcDB := openIsolatedSQLite(t, filepath.Join(t.TempDir(), "src-pg.db"))
	dstDB, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Warn),
	})
	if err != nil {
		t.Fatalf("connect test postgres: %v", err)
	}
	sqlDB, err := dstDB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	verifyRollbackAndRetry(t, srcDB, dstDB)
	verifyMigrationWidths(t, srcDB, dstDB)
}

func TestAirportNodeLegacyUpgrade(t *testing.T) {
	db := openIsolatedSQLite(t, filepath.Join(t.TempDir(), "legacy.db"))
	if err := db.AutoMigrate(&AirportSub{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE airport_nodes (id varchar(36) PRIMARY KEY, sub_id varchar(36), name text, protocol varchar(32), link text, routing_type integer DEFAULT 0, original_index integer DEFAULT 0)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&AirportSub{ID: "live"}).Error; err != nil {
		t.Fatal(err)
	}
	live := AirportNode{ID: "valid", SubID: "live", Name: "working"}
	orphan := AirportNode{ID: "lost", SubID: "removed", Name: "renamed", Protocol: "vless", Link: "original link", RoutingType: 2, OriginalIndex: 9}
	if err := db.Create(&[]AirportNode{live, orphan}).Error; err != nil {
		t.Fatal(err)
	}

	// A failure after creating the snapshot must leave both live rows in place.
	if err := db.Exec("CREATE TRIGGER abort_archive BEFORE DELETE ON airport_nodes BEGIN SELECT RAISE(ABORT, 'stop'); END").Error; err != nil {
		t.Fatal(err)
	}
	if err := autoMigrateAll(db); err == nil {
		t.Fatal("expected interrupted migration to fail")
	}
	var count int64
	if err := db.Model(&AirportNode{}).Count(&count).Error; err != nil || count != 2 || db.Migrator().HasTable("airport_node_orphans") {
		t.Fatalf("partial migration: count=%d, err=%v", count, err)
	}
	if err := db.Exec("DROP TRIGGER abort_archive").Error; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := autoMigrateAll(db); err != nil {
			t.Fatal(err)
		}
	}
	var archived, active []AirportNode
	if err := db.Table("airport_node_orphans").Find(&archived).Error; err != nil || len(archived) != 1 || archived[0] != orphan {
		t.Fatalf("archived rows: %+v, err=%v", archived, err)
	}
	if err := db.Find(&active).Error; err != nil || len(active) != 1 || active[0] != live {
		t.Fatalf("live rows: %+v, err=%v", active, err)
	}
	if err := db.Create(&orphan).Error; err == nil {
		t.Fatal("upgraded table accepted an orphan")
	}
	if err := db.Delete(&AirportSub{}, "id = ?", "live").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&AirportNode{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("cascade left %d nodes: %v", count, err)
	}
}

func TestRelayCanvasLegacySchemaUpgrade(t *testing.T) {
	db := openIsolatedSQLite(t, filepath.Join(t.TempDir(), "legacy.db"))
	if err := db.AutoMigrate(&ForwardGroup{}); err != nil {
		t.Fatal(err)
	}
	// Reproduce an existing installation without the two canvas columns.
	for _, stmt := range []string{
		"DROP INDEX idx_forward_groups_canvas_id",
		"ALTER TABLE forward_groups DROP COLUMN canvas_id",
		"ALTER TABLE forward_groups DROP COLUMN canvas_name",
		"INSERT INTO forward_groups (id, name, peer_uuid, protocol, entry_port, active_route_id, ddns_key_secret, switchback) VALUES ('legacy', '旧线路', 'peer', 'reality', 18443, 'active', 'test-only', 0)",
	} {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := autoMigrateAll(db); err != nil {
			t.Fatal(err)
		}
		var g ForwardGroup
		if err := db.First(&g, "id = ?", "legacy").Error; err != nil {
			t.Fatal(err)
		}
		if g.CanvasID != "" || g.CanvasName != "" || g.Name != "旧线路" || g.ActiveRouteID != "active" || g.Switchback || g.DDNSKeySecret != "test-only" {
			t.Fatal("upgrade modified legacy group state")
		}
	}
}

func TestUpgradeExistingTrafficHistory(t *testing.T) {
	db := openIsolatedSQLite(t, filepath.Join(t.TempDir(), "legacy.db"))
	if err := autoMigrateAll(db); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&NodePool{UUID: "legacy", InstallID: "legacy-id", TrafficUp: 120}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&NodeTrafficStat{NodeUUID: "legacy", ReportedAt: time.Now(), TXBytes: 100}).Error; err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER TABLE node_pool DROP COLUMN traffic_cycle", "ALTER TABLE node_pool DROP COLUMN traffic_history_base_cycle", "ALTER TABLE node_traffic_stats DROP COLUMN traffic_cycle"} {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := autoMigrateAll(db); err != nil {
			t.Fatal(err)
		}
	}
	var n NodePool
	var stat NodeTrafficStat
	if err := db.First(&n).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.First(&stat).Error; err != nil {
		t.Fatal(err)
	}
	if n.TrafficUp != 120 || stat.TXBytes != 100 || n.TrafficCycle != 0 || stat.TrafficCycle != 0 || n.TrafficHistoryBaseCycle != 0 {
		t.Fatal("legacy traffic history changed during upgrade")
	}
}
