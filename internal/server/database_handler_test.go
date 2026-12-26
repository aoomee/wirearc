package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wirearc/internal/database"
	"wirearc/internal/middleware"
)

func TestDBRestartConfirmationAndResponse(t *testing.T) {
	w := httptest.NewRecorder()
	apiSwitchDatabase(w, httptest.NewRequest(http.MethodPost, "/api/db/switch", strings.NewReader(`{"type":"sqlite"}`)))
	if !strings.Contains(w.Body.String(), "重启面板") {
		t.Fatal("accepted an unconfirmed restart")
	}
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/db/switch", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	middleware.Gzip(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		sendPanelRestartNotice(rw)
		var reply map[string]any
		if !w.Flushed || w.Code != http.StatusAccepted || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply["boot_id"] != panelBootID || reply["restarting"] != true {
			t.Error("incomplete response before process restart")
		}
	})).ServeHTTP(w, req)
}

// Exercise exec only inside a disposable test subprocess with its own data directory.
func TestDBRestartInChildProcess(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires Linux or macOS panel restart")
	}
	if os.Getenv("WIREARC_RESTART_TEST_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDBRestartInChildProcess$")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "WIREARC_RESTART_TEST_CHILD=1", database.InitialAdminPasswordEnv+"=LocalFixtureOnly9057!")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("panel restart failed: %v %s", err, out)
		}
		return
	}
	if err := database.InitDBWithError(); err != nil {
		t.Fatal(err)
	}
	dsn := os.Getenv("WIREARC_TEST_CUTOVER_DSN")
	data, err := os.ReadFile("previous-boot")
	if os.IsNotExist(err) {
		if err := os.WriteFile("previous-boot", []byte(panelBootID), 0600); err != nil {
			t.Fatal(err)
		}
		if err := database.SaveDBConfig(database.DBConfig{Type: "sqlite", WebPort: 9527}); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if err := database.DB.Create(&database.SysConfig{Key: "cutover_fixture", Value: panelBootID}).Error; err != nil {
			t.Fatal(err)
		}
		if dsn == "" {
			apiSwitchDatabase(w, httptest.NewRequest(http.MethodPost, "/api/db/switch", strings.NewReader(`{"type":"sqlite","restart_panel":true}`)))
		} else {
			pg, err := pgx.ParseConfig(dsn)
			if err != nil || pg.Host != "127.0.0.1" || pg.Database != "wirearc_ci" || pg.User != "wirearc_ci" {
				t.Fatal("expected disposable CI database")
			}
			body, err := json.Marshal(map[string]any{"host": pg.Host, "port": pg.Port, "user": pg.User, "password": pg.Password, "dbname": pg.Database, "sslmode": "disable", "switch_after_migration": true})
			if err != nil {
				t.Fatal(err)
			}
			apiMigrateDatabase(w, httptest.NewRequest(http.MethodPost, "/api/db/migrate", bytes.NewReader(body)))
		}
		t.Fatalf("restart returned: %s", w.Body.String())
	}
	status, cfg, statusErr := database.GetDBStatus()
	var row database.SysConfig
	if err := database.DB.First(&row, "key = ?", "cutover_fixture").Error; err != nil || row.Value != string(data) {
		t.Fatal("lost source fixture", err)
	}
	if (dsn != "" && cfg.Type != "postgres") || cfg.Password != "" {
		t.Fatal("unexpected database status")
	}
	if err != nil || string(data) == panelBootID || statusErr != nil || !status.Healthy || cfg.WebPort != 9527 {
		t.Fatal("new panel not ready", err, statusErr)
	}
}
