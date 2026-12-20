package database

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestDBTransitionPreservesConfigEditsDuringFailedRestart(t *testing.T) {
	for _, original := range []string{"existing", "missing"} {
		t.Run(original, func(t *testing.T) {
			transitionFixture(t)
			if original == "missing" {
				if err := os.Remove(dbConfigPath); err != nil {
					t.Fatal(err)
				}
			}
			change := []byte(`{"type":"sqlite","web_port":8999}`)
			failed := errors.New("restart failed")
			err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, func() error {
				if err := os.WriteFile(dbConfigPath, change, 0600); err != nil {
					t.Fatal(err)
				}
				return failed
			})
			if !errors.Is(err, failed) || !strings.Contains(err.Error(), "无法安全回滚") {
				t.Fatal("expected rollback conflict", err)
			}
			data, err := os.ReadFile(dbConfigPath)
			if err != nil || !bytes.Equal(data, change) {
				t.Fatal("concurrent edit lost", err)
			}
		})
	}
}

func TestBootstrapCommitFailureKeepsPreviousRecoveryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.db")
	db := openIsolatedSQLite(t, path)
	if err := db.AutoMigrate(&SysConfig{}); err != nil {
		t.Fatal(err)
	}
	// Both inserts succeed. The deferred constraint fails only at COMMIT.
	for _, q := range []string{
		"CREATE TABLE parent(id INTEGER PRIMARY KEY)",
		"CREATE TABLE child(pid INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TRIGGER latefail AFTER INSERT ON sys_config WHEN NEW.key='admin_password' BEGIN INSERT INTO child VALUES(42); END",
	} {
		if err := db.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, InitialAdminPasswordFile)
	if err := os.WriteFile(file, []byte("previous-file-fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if created, err := initializeAuth(db, dir, ""); created || err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Fatal("expected commit error", err)
	}
	closeHandle(db)
	db = openIsolatedSQLite(t, path)
	var n int64
	if err := db.Model(&SysConfig{}).Count(&n).Error; err != nil || n != 0 {
		t.Fatal("partial credentials after failed commit", err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "previous-file-fixture\n" {
		t.Fatal("lost previous file", err)
	}
	if matches, err := filepath.Glob(filepath.Join(dir, ".initial-admin-password-*")); err != nil || len(matches) != 0 {
		t.Fatal("failed commit left a candidate", err)
	}
}

func TestBootstrapFinishesInterruptedPublicationForMatchingAccountOnly(t *testing.T) {
	db, dir := bootstrapDB(t), t.TempDir()
	if _, err := initializeAuth(db, dir, ""); err != nil {
		t.Fatal(err)
	}
	hash := authValue(t, db, "admin_password")
	file := filepath.Join(dir, InitialAdminPasswordFile)
	pending := filepath.Join(dir, pendingPasswordName([]byte(hash)))
	if err := os.Rename(file, pending); err != nil {
		t.Fatal(err)
	}
	other := bootstrapDB(t)
	if _, err := initializeAuth(other, dir, "configured-fixture-only"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("different account published pending file")
	}
	if created, err := initializeAuth(db, dir, ""); err != nil || created {
		t.Fatal("could not finish interrupted publication", err)
	}
	data, err := os.ReadFile(file)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), bytes.TrimSuffix(data, []byte("\n"))) != nil {
		t.Fatal("recovered file did not match committed account")
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("candidate left behind")
	}
}
