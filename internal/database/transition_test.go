package database

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func transitionFixture(t *testing.T) (*gorm.DB, *gorm.DB) {
	t.Helper()
	saveInitDBHooks(t)
	dir := t.TempDir()
	dbConfigPath = filepath.Join(dir, "dbconfig.json")
	t.Setenv(InitialAdminPasswordEnv, "TestFixtureOnly9147!")
	old := openIsolatedSQLite(t, filepath.Join(dir, "old.db"))
	next := openIsolatedSQLite(t, filepath.Join(dir, "next.db"))
	for _, db := range []*gorm.DB{old, next} {
		if err := autoMigrateAll(db); err != nil {
			t.Fatal(err)
		}
	}
	DB = old
	openSQLiteFn = func() (*gorm.DB, error) { return next, nil }
	openPostgresFn = func(DBConfig) (*gorm.DB, error) { return next, nil }
	if err := SaveDBConfig(DBConfig{Type: "sqlite", WebPort: 9192}); err != nil {
		t.Fatal(err)
	}
	return old, next
}

func TestDBTransitionRejectsUnknownEngine(t *testing.T) {
	old, _ := transitionFixture(t)
	if err := SwitchDatabase(DBConfig{Type: "misspelled"}, false, rejectRestart(t)); err == nil {
		t.Error("unknown engine accepted")
	}
	if DB != old {
		t.Error("published a different database")
	}
}

func TestDBTransitionPostgresParameters(t *testing.T) {
	for _, password := range []string{"", " leading and trailing spaces ", "demo'quote", `path\to\db`} {
		cfg := DBConfig{Type: "postgres", Host: "db.example.org", Password: password, User: "panel user", DBName: "data base"}
		parsed, err := pgx.ParseConfig(buildPostgresDSN(cfg))
		if err != nil || parsed.User != cfg.User || parsed.Password != password || parsed.Database != cfg.DBName || parsed.Port != 5432 {
			t.Error("connection parameters did not round trip")
		}
	}
}

func TestDBTransitionDefaultFailure(t *testing.T) {
	old, next := transitionFixture(t)
	if err := next.Exec("CREATE TRIGGER no_defaults BEFORE INSERT ON sys_config WHEN NEW.key='proxy_port_ss' BEGIN SELECT RAISE(ABORT, 'no defaults'); END").Error; err != nil {
		t.Fatal(err)
	}
	if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, rejectRestart(t)); err == nil {
		t.Error("initialization error lost")
	}
	if DB != old {
		t.Error("failed candidate replaced old database")
	}
}

func TestDBTransitionActivePGCannotBeMigrationSource(t *testing.T) {
	old, _ := transitionFixture(t)
	if err := SaveDBConfig(DBConfig{Type: "postgres", Host: "pg", User: "app", DBName: "data"}); err != nil {
		t.Fatal(err)
	}
	opened := false
	openSQLiteFn = func() (*gorm.DB, error) { opened = true; return nil, errors.New("unexpected SQLite open") }
	openPostgresFn = func(DBConfig) (*gorm.DB, error) { opened = true; return nil, errors.New("unexpected target open") }
	if err := MigrateToPostgres(DBConfig{Type: "postgres", Host: "pg", User: "app", DBName: "data"}); err == nil || opened || DB != old {
		t.Error("migration attempted while PostgreSQL was active")
	}
}

func TestDBTransitionInvalidConfigIsPreserved(t *testing.T) {
	old, _ := transitionFixture(t)
	if err := os.WriteFile(dbConfigPath, []byte("{bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, rejectRestart(t)); err == nil {
		t.Error("replaced corrupt config")
	}
	data, err := os.ReadFile(dbConfigPath)
	if err != nil || string(data) != "{bad" || DB != old {
		t.Fatal("original state changed")
	}
}

func rejectRestart(t *testing.T) func() error {
	return func() error { t.Fatal("unexpected restart"); return nil }
}

func TestDBTransitionHoldsSourceThroughRestartAndRecovers(t *testing.T) {
	old, next := transitionFixture(t)
	if err := old.Create(&SysConfig{Key: "fixture", Value: "original"}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := DBConfig{Type: "postgres", Host: "pg", User: "app", DBName: "data"}
	restartFailed := errors.New("simulated restart failure")
	err := SwitchDatabase(cfg, true, func() error {
		saved, err := LoadDBConfigStrict()
		if err != nil || saved.Type != "postgres" || saved.WebPort != 9192 || DB != old {
			t.Fatal("wrong activation state")
		}
		var row SysConfig
		if err := next.First(&row, "key = ?", "fixture").Error; err != nil || row.Value != "original" {
			t.Fatal("missing data", err)
		}
		if MigrateToPostgres(cfg) == nil {
			t.Fatal("overlapping migration allowed")
		}
		if _, _, err := GetDBStatus(); err == nil {
			t.Fatal("reported new engine before activation")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := old.WithContext(ctx).Exec("UPDATE sys_config SET value='late' WHERE key='fixture'").Error; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("source write not blocked", err)
		}
		return restartFailed
	})
	if !errors.Is(err, restartFailed) {
		t.Fatal(err)
	}
	saved, err := LoadDBConfigStrict()
	if err != nil || saved.Type != "sqlite" || saved.WebPort != 9192 || DB != old {
		t.Fatal("failed to restore old config")
	}
	if err := old.Exec("UPDATE sys_config SET value='after' WHERE key='fixture'").Error; err != nil {
		t.Fatal(err)
	}
}

func TestDBTransitionRollbackIncludesDefaults(t *testing.T) {
	old, next := transitionFixture(t)
	var name string
	if err := next.Raw("SELECT file FROM pragma_database_list WHERE name='main'").Scan(&name).Error; err != nil {
		t.Fatal(err)
	}
	if err := next.Create(&SysConfig{Key: "existing", Value: "keep"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := next.Exec("CREATE TRIGGER no_defaults BEFORE INSERT ON sys_config WHEN NEW.key='proxy_port_ss' BEGIN SELECT RAISE(ABORT, 'no defaults'); END").Error; err != nil {
		t.Fatal(err)
	}
	cfg := DBConfig{Type: "postgres", Host: "pg", User: "app", DBName: "data"}
	err := SwitchDatabase(cfg, true, rejectRestart(t))
	if err == nil || !strings.Contains(err.Error(), "no defaults") || DB != old {
		t.Fatal("expected defaults failure", err)
	}
	var row SysConfig
	check := openIsolatedSQLite(t, name)
	if err := check.First(&row, "key = ?", "existing").Error; err != nil || row.Value != "keep" {
		t.Fatal("lost target data", err)
	}
}

func TestDBTransitionRestoreMissingConfig(t *testing.T) {
	old, _ := transitionFixture(t)
	if err := os.Remove(dbConfigPath); err != nil {
		t.Fatal(err)
	}
	restartFailed := errors.New("restart failed")
	if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, func() error { return restartFailed }); !errors.Is(err, restartFailed) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dbConfigPath); !errors.Is(err, os.ErrNotExist) || DB != old {
		t.Fatal("unexpected config after failed restart")
	}
}

func TestDBTransitionPreservesExternalEditsAndOriginalBytes(t *testing.T) {
	old, _ := transitionFixture(t)
	original := []byte("{ \"type\": \"sqlite\", \"web_port\": 9192, \"future\":true }\n")
	if err := os.WriteFile(dbConfigPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, func() error { return errors.New("restart failed") }); err == nil {
		t.Fatal("expected restart failure")
	}
	if content, err := os.ReadFile(dbConfigPath); err != nil || string(content) != string(original) {
		t.Fatal("original config was not restored verbatim")
	}
	openSQLiteFn = func() (*gorm.DB, error) {
		if err := os.WriteFile(dbConfigPath, []byte("{partial"), 0600); err != nil {
			t.Fatal(err)
		}
		return openIsolatedSQLite(t, filepath.Join(t.TempDir(), "other.db")), nil
	}
	if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, rejectRestart(t)); err == nil || DB != old {
		t.Fatal("missed concurrent config edit")
	}
	if content, err := os.ReadFile(dbConfigPath); err != nil || string(content) != "{partial" {
		t.Fatal("overwrote concurrent edit")
	}
}

func TestDBStatusCoversManagedTablesAndDetectsMissingTables(t *testing.T) {
	old, _ := transitionFixture(t)
	status, cfg, err := GetDBStatus()
	if err != nil || !status.Healthy || status.TableCount != 14 || cfg.Password != "" {
		t.Fatal("unexpected status", status, err)
	}
	if err := old.Migrator().DropTable(&PortForward{}); err != nil {
		t.Fatal(err)
	}
	if status, _, err := GetDBStatus(); err == nil && status.Healthy {
		t.Fatal("missing table reported as healthy")
	}
}

func TestValidatePostgresConfigRejectsInvalidSSLModeAndNul(t *testing.T) {
	base := DBConfig{Type: "postgres", Host: "127.0.0.1", Port: 5432, User: "wirearc", Password: "secret", DBName: "wirearc"}
	if err := validatePostgresConfig(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	badSSL := base
	badSSL.SSLMode = "disable host=evil"
	if err := validatePostgresConfig(badSSL); err == nil {
		t.Fatal("accepted invalid sslmode")
	}
	badNul := base
	badNul.Password = "abc\x00def"
	if err := validatePostgresConfig(badNul); err == nil {
		t.Fatal("accepted NUL byte in password")
	}
}

func TestDBTransitionRestoresInitialAdminPasswordOnFailure(t *testing.T) {
	t.Chdir(t.TempDir())
	transitionFixture(t)
	t.Setenv(InitialAdminPasswordEnv, "")
	pwPath := filepath.Join("data", InitialAdminPasswordFile)
	if err := writeInitialPassword("data", "ExistingRecoveryPassword1234"); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("exec boom")
	if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, func() error {
		if data, err := os.ReadFile(pwPath); err != nil || string(data) != "ExistingRecoveryPassword1234\n" {
			t.Error("switch replaced the source recovery file before activation")
		}
		return failed
	}); !errors.Is(err, failed) {
		t.Fatal("handoff not reached", err)
	}
	got, err := os.ReadFile(pwPath)
	if err != nil {
		t.Fatalf("read recovery password: %v", err)
	}
	if strings.TrimSpace(string(got)) != "ExistingRecoveryPassword1234" {
		t.Fatal("recovery file changed after failed switch")
	}
}

func TestDBTransitionRetryBootstrapsOnStartup(t *testing.T) {
	for _, tc := range []struct {
		name    string
		migrate bool
		env     string
	}{
		{"switch", false, ""},
		{"migration", true, ""},
		{"configured", false, "ConfiguredFixture9147!"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			old, next := transitionFixture(t)
			t.Setenv(InitialAdminPasswordEnv, tc.env)
			file := filepath.Join("data", InitialAdminPasswordFile)
			target := filepath.Join(filepath.Dir(dbConfigPath), "next.db")
			cfg := DBConfig{Type: "sqlite"}
			if tc.migrate {
				cfg = DBConfig{Type: "postgres", Host: "pg", User: "app", DBName: "data"}
			}
			failed := errors.New("handoff failed")
			err := SwitchDatabase(cfg, tc.migrate, func() error {
				var count int64
				if err := next.Model(&SysConfig{}).Where("key IN ?", []string{"admin_username", "admin_password", "jwt_secret"}).Count(&count).Error; err != nil || count != 0 {
					t.Error("auth rows committed before startup", err)
				}
				return failed
			})
			if !errors.Is(err, failed) || DB != old {
				t.Fatal("unexpected failure path", err)
			}
			if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
				t.Error("failed switch left a recovery file")
			}
			openSQLiteFn = func() (*gorm.DB, error) { return openIsolatedSQLite(t, target), nil }
			openPostgresFn = func(DBConfig) (*gorm.DB, error) { return openSQLiteFn() }
			// Reopen the same physical database as a new process would. Returning
			// from the callback simulates the end of the child for this test only.
			err = SwitchDatabase(cfg, tc.migrate, func() error {
				if err := InitDBWithError(); err != nil {
					t.Fatal(err)
				}
				defer func() { DB = old }()
				password := tc.env
				if password == "" {
					data, err := os.ReadFile(file)
					if err != nil {
						t.Fatal("missing recovery file after retry", err)
					}
					password = strings.TrimSuffix(string(data), "\n")
					if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
						t.Fatal("unexpected recovery file permissions")
					}
				} else if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("environment bootstrap created a recovery file")
				}
				hash := authValue(t, DB, "admin_password")
				if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
					t.Fatal("bootstrap password did not match target account")
				}
				if err := InitDBWithError(); err != nil || authValue(t, DB, "admin_password") != hash {
					t.Fatal("restart changed target account", err)
				}
				return failed
			})
			if !errors.Is(err, failed) {
				t.Fatal("retry did not reach startup", err)
			}
		})
	}
}

func TestDBTransitionAuthPreflight(t *testing.T) {
	for _, kind := range []string{"missing password", "invalid hash", "empty session key", "invalid override", "bad recovery path"} {
		t.Run(kind, func(t *testing.T) {
			t.Chdir(t.TempDir())
			_, next := transitionFixture(t)
			t.Setenv(InitialAdminPasswordEnv, "")
			var rows []SysConfig
			switch kind {
			case "missing password":
				rows = []SysConfig{{Key: "admin_username", Value: "admin"}}
			case "invalid hash":
				rows = []SysConfig{{Key: "admin_username", Value: "admin"}, {Key: "admin_password", Value: "invalid"}}
			case "empty session key":
				rows = []SysConfig{{Key: "jwt_secret", Value: " "}}
			case "invalid override":
				t.Setenv(InitialAdminPasswordEnv, "short")
			case "bad recovery path":
				if err := os.MkdirAll(filepath.Join("data", InitialAdminPasswordFile), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if len(rows) > 0 {
				if err := next.Create(&rows).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, rejectRestart(t)); err == nil {
				t.Fatal("invalid bootstrap accepted")
			}
		})
	}
}

func TestDBTransitionPreservesExistingTargetAccount(t *testing.T) {
	t.Chdir(t.TempDir())
	_, next := transitionFixture(t)
	if _, err := initializeAuth(next, "data", os.Getenv(InitialAdminPasswordEnv)); err != nil {
		t.Fatal(err)
	}
	hash, secret := authValue(t, next, "admin_password"), authValue(t, next, "jwt_secret")
	t.Setenv(InitialAdminPasswordEnv, "")
	target := filepath.Join(filepath.Dir(dbConfigPath), "next.db")
	failed := errors.New("simulated restart failure")
	if err := SwitchDatabase(DBConfig{Type: "sqlite"}, false, func() error { return failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	openSQLiteFn = func() (*gorm.DB, error) { return openIsolatedSQLite(t, target), nil }
	if err := InitDBWithError(); err != nil {
		t.Fatal(err)
	}
	if authValue(t, DB, "admin_password") != hash || authValue(t, DB, "jwt_secret") != secret {
		t.Fatal("existing target credentials changed")
	}
	if _, err := os.Stat(filepath.Join("data", InitialAdminPasswordFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reissued password for existing account")
	}
}
