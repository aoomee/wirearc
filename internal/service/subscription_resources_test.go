package service

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"wirearc/internal/database"
)

func TestAirportRequestsReleaseIdleConnections(t *testing.T) {
	db := openAuditSQLite(t)
	localLog(t)
	previous := airportBlockPrivateIPs
	airportBlockPrivateIPs = false
	t.Cleanup(func() { airportBlockPrivateIPs = previous })
	var open atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Profile-Title", "demo")
		if r.URL.Path == "/name" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprintln(w, "proxies:\n  - {name: HK, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: demo}")
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	server.Start()
	defer server.Close()
	must23(t, db.Create(&database.AirportSub{ID: "sample", Name: "demo", URL: server.URL}).Error)
	for range 4 {
		if FetchSubscriptionName(server.URL+"/name") != "demo" {
			t.Fatal("missing title")
		}
		must23(t, SyncAirportSubscription("sample"))
	}
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if open.Load() != 0 {
		t.Fatalf("%d connections left open", open.Load())
	}
}

func TestClashCachePathsDistinctAndStable(t *testing.T) {
	openAuditSQLite(t)
	localLog(t)
	rules := []CustomProxyRule{{ID: "one", Name: "Work/Home", Content: "work.example.org"}, {ID: "two", Name: "Work_Home", Content: "home.example.org"}, {ID: "three", Name: "work_home", Content: "test.example.org"}}
	render := func() map[string]string {
		must23(t, SaveCustomRules("", "", rules))
		data, err := RenderClashConfig("https://panel.test/a", "https://panel.test/b", "https://panel.test", "dummy")
		must23(t, err)
		var cfg struct {
			Providers map[string]struct{ Path, URL string } `yaml:"rule-providers"`
		}
		must23(t, yaml.Unmarshal([]byte(data), &cfg))
		seen, custom := map[string]bool{}, map[string]string{}
		for _, p := range cfg.Providers {
			key := strings.ToLower(p.Path)
			if key == "" || seen[key] {
				t.Fatalf("empty or conflicting cache path %q", p.Path)
			}
			seen[key] = true
			if strings.Contains(p.URL, "/rules/proxy/") {
				custom[p.URL] = p.Path
			}
		}
		if len(custom) != len(rules) {
			t.Fatalf("missing rules: %v", custom)
		}
		return custom
	}
	before := render()
	rules[0].Name = "Renamed"
	rules[0], rules[1] = rules[1], rules[0]
	for url, path := range render() {
		if before[url] != path {
			t.Fatal("cache key changed after rename/reorder")
		}
	}
}

func TestMihomoEarlyExitClosesBatch(t *testing.T) {
	bin, err := exec.LookPath("false")
	if err != nil {
		t.Skip("requires false executable")
	}
	localLog(t)
	s := MihomoService{dirPath: t.TempDir(), binPath: bin}
	ch := make(chan SpeedTestResult, 1)
	nodes := []database.AirportNode{{ID: "a", Name: "demo", Link: "trojan://demo@example.org:443#demo"}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go s.RunBatchTestWithMode(ctx, nodes, ch, "ping_only")
	first := <-ch
	start := time.Now()
	for range ch {
	}
	if first.Type != "error" || first.Text != "引擎异常" {
		t.Fatalf("unexpected engine result %+v", first)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("delayed batch completion after child exit: %v", elapsed)
	}
}
