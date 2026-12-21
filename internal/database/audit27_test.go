package database

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func TestAudit27PostgresDSNNormalizesSSLMode(t *testing.T) {
	dsn := buildPostgresDSN(DBConfig{
		Type:    "postgres",
		Host:    "db.internal",
		Port:    5432,
		User:    "wirearc",
		DBName:  "wirearc",
		SSLMode: "  REQUIRE ",
	})
	if !strings.Contains(dsn, "sslmode='require'") {
		t.Fatalf("expected normalized sslmode='require', got %s", dsn)
	}
}

func TestAudit27MigrationSkipsOrphanAgentIdentities(t *testing.T) {
	openTemp := func(name string) *gorm.DB {
		t.Helper()
		db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), name)), &gorm.Config{
			Logger: gormlogger.Default.LogMode(gormlogger.Silent),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := autoMigrateAll(db); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if s, err := db.DB(); err == nil {
				_ = s.Close()
			}
		})
		return db
	}

	src := openTemp("src.db")
	dst := openTemp("dst.db")

	if err := src.Create(&SysConfig{Key: "panel_url", Value: "https://panel.example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := src.Create(&NodePool{UUID: "live-node", InstallID: "live12345678", Name: "live"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := src.Create(&AgentIdentity{NodeUUID: "live-node", InstallID: "live12345678", Bound: true, SecretHash: strings.Repeat("a", 64)}).Error; err != nil {
		t.Fatal(err)
	}
	// Legacy orphan identity left by a previously deleted node.
	if err := src.Create(&AgentIdentity{NodeUUID: "deleted-node", InstallID: "dead12345678", Bound: true, SecretHash: strings.Repeat("b", 64)}).Error; err != nil {
		t.Fatal(err)
	}

	if err := migrateSQLiteToTarget(src, dst, 100); err != nil {
		t.Fatalf("migration must succeed despite legacy orphan agent_identity: %v", err)
	}
	var count int64
	dst.Model(&AgentIdentity{}).Count(&count)
	if count != 1 {
		t.Fatalf("expected 1 valid agent_identity migrated, got %d", count)
	}
}
