package database

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"gorm.io/gorm"
)

func TestReview25UnavailableConfig(t *testing.T) {
	saveInitDBHooks(t)
	dir := t.TempDir()
	dbConfigPath = filepath.Join(dir, "dbconfig.json")
	target := filepath.Join(dir, "mounted.json")
	if err := os.WriteFile(target, []byte(`{"type":"postgres","host":"db.example.org","dbname":"fixture","user":"fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, dbConfigPath); err != nil {
		t.Skip(err)
	}
	if cfg, err := LoadDBConfigStrict(); err != nil || cfg.Type != "postgres" {
		t.Fatal("setup")
	}
	if err := saveDBConfigBytes([]byte("{}")); err == nil {
		t.Fatal("unexpected overwrite of external configuration")
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	opened := false
	openSQLiteFn = func() (*gorm.DB, error) { opened = true; return nil, errors.New("mock open") }
	if err := InitDBWithError(); err == nil || opened {
		t.Error("Postgres config link still present but target unavailable; SQLite opener selected")
	}
}
