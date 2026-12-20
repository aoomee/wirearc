package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"
)

func must23(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func TestRecheckStandalone(t *testing.T) {
	db, r := auditRelay(t, "public")
	target, e := forwardNodes(db, r)
	must23(t, e)
	now := time.Now()
	forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, activeRev: r.Revision, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target)})
	get := func() string {
		body, err := ForwardProvider(forwardGroupKey(r.PeerUUID))
		must23(t, err)
		return string(body)
	}
	if !strings.Contains(get(), target.entry.IPV4) {
		t.Fatal("bad setup")
	}
	fired := false
	forwardReadyCheckFn = func(id, hash string) bool {
		if !fired {
			fired = true
			off := false
			must23(t, UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &off}))
		}
		return true
	}
	body := get()
	if !fired || !strings.Contains(get(), "reject") {
		t.Fatal("did not withdraw")
	}
	if strings.Contains(body, target.entry.IPV4) {
		t.Error("first export still includes disabled standalone route, next export rejects")
	}
}

func TestRecheckQuotaDuringFlush(t *testing.T) {
	c, _, p := setupQuotaTestEnv(t)
	db := c.db
	h := GetTrafficHub()
	prev := globalHubPtr.Swap(h)
	defer globalHubPtr.Store(prev)
	id := "aaaaaaaaaaaa"
	must23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Updates(map[string]any{"traffic_limit": 100, "traffic_threshold_enabled": true, "traffic_threshold_percent": 95, "traffic_up": 70}).Error)
	h.nodes[id] = &NodeLiveState{InstallID: id, NodeUUID: "entry", Dirty: true, TotalTXBytes: 90, LastLiveAt: time.Now().Add(-time.Minute)}
	items, at := h.collectDirtyNodeTrafficAndClear()
	if len(items) != 1 {
		t.Fatal("missing snapshot")
	}
	must23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Update("traffic_threshold_percent", 80).Error)
	ReconcileNodeTrafficThresholdAfterConfigChange("entry")
	h.flushCollectedTraffic(items, at)
	var n database.NodePool
	must23(t, db.First(&n, "uuid = ?", "entry").Error)
	if n.TrafficUp != 90 || n.TrafficThresholdPercent != 80 {
		t.Fatal("setup failed")
	}
	if !n.TrafficThresholdReached {
		before := wgStored(t, c, p.ID).Status
		wgSteps(t, c, p.ID, 1)
		t.Logf("next coordinator step=%s", wgStored(t, c, p.ID).Status)
		t.Errorf("after commit usage=%d%% threshold=%d%% reached=false pending=%v WG state before next reconciliation=%s", n.TrafficUp, n.TrafficThresholdPercent, n.TrafficThresholdActionPending, before)
	}
}

func TestRecheckCFDomain(t *testing.T) {
	g, _, _ := failoverFixture(t)
	must23(t, database.DB.Create(&database.SysConfig{Key: "cf_tunnel_subdomain", Value: "old.example.org"}).Error)
	e := SaveCFTunnelSettings(map[string]string{"cf_tunnel_subdomain": g.DDNSDomain})
	if e == nil || getCFConfig("cf_tunnel_subdomain") != "old.example.org" {
		t.Fatal("conflicting panel setting accepted")
	}
	must23(t, SaveCFTunnelSettings(map[string]string{"cf_tunnel_subdomain": "panel.example.org"}))
	// Simulate conflicting settings left behind by an earlier panel.
	must23(t, database.DB.Model(&database.SysConfig{}).Where("key = ?", "cf_tunnel_subdomain").Update("value", g.DDNSDomain).Error)
	for i := 0; i < 3; i++ {
		reconcileOneForwardGroup(context.Background(), readFailoverGroup(t, g.ID), time.Now())
	}
	body, e := ForwardProvider(managedGroupKey(g.ID))
	must23(t, e)
	if strings.Contains(string(body), g.DDNSDomain) || !strings.Contains(string(body), "reject") {
		t.Errorf("legacy domain conflict still exported: %s", body)
	}
}

func TestRecheckCFAtomic(t *testing.T) {
	db := openAuditSQLite(t)
	keys := []string{"cf_domain", "cf_tunnel_subdomain"}
	for _, k := range keys {
		must23(t, db.Create(&database.SysConfig{Key: k, Value: "before"}).Error)
	}
	must23(t, db.Exec("CREATE TRIGGER fail_second BEFORE UPDATE ON sys_config WHEN EXISTS(SELECT 1 FROM sys_config WHERE value='after') BEGIN SELECT RAISE(ABORT,'second write failed'); END").Error)
	e := SaveCFTunnelSettings(map[string]string{keys[0]: "after", keys[1]: "after"})
	if e == nil {
		t.Fatal("did not trigger failure")
	}
	var n int64
	must23(t, db.Model(&database.SysConfig{}).Where("value = ?", "after").Count(&n).Error)
	if n != 0 {
		t.Errorf("failed config request persisted %d of 2 changed keys", n)
	}
}

func TestRecheckGraceChange(t *testing.T) {
	setupQuotaTestEnv(t)
	offlineNotifyLoopOnce.Do(func() {})
	id := "audit-offline"
	defer DeleteNodeNotifyConfig(id)
	AddNodeToNotifyCache(&database.NodePool{UUID: "u", InstallID: id, OfflineNotifyEnabled: false, OfflineNotifyGraceSec: 0})
	OnNodeConnectionStatusChanged(id, false)
	UpdateNodeNotifyConfigFromDB(id, true, 60, "offline")
	OnNodeConnectionStatusChanged(id, false)
	handleOfflineNotifyTick(time.Now().Add(2 * time.Minute))
	offlineNotifyMu.Lock()
	defer offlineNotifyMu.Unlock()
	st := offlineNotifyState[id]
	if st == nil {
		t.Fatal("missing state")
	}
	if st.pendingOfflineAt.IsZero() && st.lastNotified == "" {
		t.Error("enabled 60s grace while offline, still no deadline or notification after simulated 120s")
	}
}

func TestRecheckCFStaleCSV(t *testing.T) {
	t.Chdir(t.TempDir())
	openAuditSQLite(t)
	localLog(t)
	InitCFIPOpt()
	must23(t, os.WriteFile(cfIPOptResultCSVFile, []byte("IP,latency,speed\n198.51.100.22,20,5\n"), 0600))
	must23(t, os.WriteFile(cfIPOptBinaryPath(), []byte("#!/bin/sh\nexit 0\n"), 0700))
	old := cfIPOptState
	defer func() { cfIPOptState = old }()
	cfIPOptState = CFIPOptTaskState{TaskID: "new", Status: "running"}
	cfIPOptStopChan = make(chan struct{})
	must23(t, parseAndSaveResult(cfIPOptResultCSVFile, time.Second))
	oldResult, err := GetCFIPOptResult()
	must23(t, err)
	runCFIPOptTask("new", false)
	result, e := GetCFIPOptResult()
	must23(t, e)
	if cfIPOptState.Status != "failed" || result == nil || !result.FinishAt.Equal(oldResult.FinishAt) {
		t.Error("empty worker output must fail and preserve the previous result")
	}
}

func fakeHTTP23(t *testing.T, f func(*http.Request) []byte) {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		b := f(r)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b))}, nil
	})
}

func TestRecheckCloudflared(t *testing.T) {
	t.Chdir(t.TempDir())
	localLog(t)
	must23(t, os.MkdirAll(cfTunnelBinDir, 0755))
	path := cfTunnelBinaryPath()
	must23(t, os.WriteFile(path, []byte("known previous"), 0755))
	fakeHTTP23(t, func(*http.Request) []byte { return []byte("invalid response") })
	e := ForceUpdateCloudflared()
	got, readErr := os.ReadFile(path)
	must23(t, readErr)
	if e == nil || string(got) != "known previous" {
		t.Errorf("invalid HTTP 200 accepted=%v old file preserved=%v", e == nil, string(got) == "known previous")
	}
}

func TestRecheckMihomo(t *testing.T) {
	openAuditSQLite(t)
	localLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "mihomo")
	must23(t, os.WriteFile(path, []byte("previous"), 0755))
	fakeHTTP23(t, func(r *http.Request) []byte {
		if r.URL.String() == MihomoApiURL {
			data, _ := json.Marshal(map[string]any{"tag_name": "v1.2.3", "assets": []map[string]string{{"name": fmt.Sprintf("mihomo-%s-%s.gz", runtime.GOOS, runtime.GOARCH), "browser_download_url": "https://example.test/m.gz"}}})
			return data
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		must23(t, gz.Close())
		return buf.Bytes()
	})
	svc := MihomoService{dirPath: dir, binPath: path}
	err := svc.ForceUpdate()
	data, e := os.ReadFile(path)
	must23(t, e)
	if err == nil || string(data) != "previous" || svc.GetLocalVersion() != "" {
		t.Errorf("empty gzip accepted=%v installed bytes=%d version=%s", err == nil, len(data), svc.GetLocalVersion())
	}
}

func TestRecheckCFSTArchive(t *testing.T) {
	t.Chdir(t.TempDir())
	localLog(t)
	InitCFIPOpt()
	path := cfIPOptBinaryPath()
	must23(t, os.WriteFile(path, []byte("previous"), 0755))
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	must23(t, w.WriteHeader(&tar.Header{Name: "cfst", Mode: 0755, Size: 100}))
	_, e := w.Write([]byte("partial"))
	must23(t, e)
	must23(t, gz.Close())
	must23(t, os.WriteFile("local.tgz", b.Bytes(), 0600))
	err := installCFSTArchive("local.tgz", false, "1.0.0")
	if err == nil {
		t.Fatal("did not reject truncated archive")
	}
	data, e := os.ReadFile(path)
	must23(t, e)
	if string(data) != "previous" {
		t.Errorf("archive failed with %v, previous executable replaced by %q", err, data)
	}
}

func TestComponentInstallCommitAndRollback(t *testing.T) {
	db := openAuditSQLite(t)
	dir := t.TempDir()
	dest := filepath.Join(dir, "component")
	staged := dest + ".new"
	exe, err := os.Executable()
	must23(t, err)
	// Use the running test executable as a native-format fixture, never launch it.
	data, err := os.ReadFile(exe)
	must23(t, err)
	must23(t, os.WriteFile(staged, data, 0600))
	must23(t, os.WriteFile(dest, []byte("old"), 0755))
	must23(t, db.Exec("CREATE TRIGGER reject_version BEFORE INSERT ON sys_config BEGIN SELECT RAISE(ABORT,'fixture'); END").Error)
	if err := installComponent(staged, dest, "version", "v2"); err == nil {
		t.Fatal("missing metadata error")
	}
	old, err := os.ReadFile(dest)
	must23(t, err)
	if string(old) != "old" {
		t.Fatal("previous file lost on metadata failure")
	}
	must23(t, db.Exec("DROP TRIGGER reject_version").Error)
	must23(t, os.WriteFile(staged, data, 0600))
	must23(t, installComponent(staged, dest, "version", "v2"))
	got, err := os.Stat(dest)
	must23(t, err)
	if got.Size() != int64(len(data)) || getCFConfig("version") != "v2" {
		t.Fatal("valid binary or version missing")
	}
}
