//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Audit b3bad70 #8: Linux updater failures (release API error, download error, SHA256 mismatch)
// must propagate errors to Runtime command replies instead of claiming "当前已是最新版本", while
// genuinely up-to-date, in-progress, and successful upgrades each report distinct accurate messages.
func TestLinuxUpdaterReportsExactOutcomeAndErrorsToRuntime(t *testing.T) {
	oldVer := AgentVersion
	t.Cleanup(func() { AgentVersion = oldVer })

	binaryPayload := []byte("#!/bin/sh\necho upgraded\n")
	sum := sha256.Sum256(binaryPayload)
	validHash := hex.EncodeToString(sum[:])
	badHash := strings.Repeat("0", 64)

	var mu sync.Mutex
	mode := "api_error"
	targetVer := "v1.0.99"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curMode := mode
		curVer := targetVer
		curAsset := fmt.Sprintf("wirearc-agent-linux-%s-%s", runtime.GOARCH, curVer)
		mu.Unlock()

		switch r.URL.Path {
		case fmt.Sprintf("/repos/%s/%s/releases/latest", UpdateRepoOwner, UpdateRepoName):
			if curMode == "api_error" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(ghRelease{
				TagName: curVer,
				Assets: []ghAsset{
					{Name: curAsset, BrowserDownloadURL: srv.URL + "/download/bin"},
					{Name: curAsset + ".sha256", BrowserDownloadURL: srv.URL + "/download/sha256"},
				},
			})
		case "/download/sha256":
			if curMode == "sha_download_error" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if curMode == "checksum_mismatch" {
				_, _ = fmt.Fprintf(w, "%s  %s\n", badHash, curAsset)
				return
			}
			_, _ = fmt.Fprintf(w, "%s  %s\n", validHash, curAsset)
		case "/download/bin":
			if curMode == "bin_download_error" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(binaryPayload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runCheck := func(u *Updater) CommandResult {
		t.Helper()
		resCh := make(chan CommandResult, 4)
		rt := &Runtime{updater: u}
		rt.executeAgentUpdate(false, func(res CommandResult) {
			if res.Type == "result" {
				resCh <- res
			}
		})
		select {
		case res := <-resCh:
			return res
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for executeCheckAgentUpdate result")
			return CommandResult{}
		}
	}

	newTestUpdater := func() (*Updater, string, chan struct{}) {
		dir := t.TempDir()
		selfPath := filepath.Join(dir, "wirearc-agent")
		if err := os.WriteFile(selfPath, []byte("old-binary"), 0o755); err != nil {
			t.Fatal(err)
		}
		reexecDone := make(chan struct{}, 1)
		u := &Updater{
			selfPath:   selfPath,
			stateDir:   dir,
			client:     srv.Client(),
			apiBaseURL: srv.URL,
			reexecFn:   func(string) { reexecDone <- struct{}{} },
		}
		return u, selfPath, reexecDone
	}

	AgentVersion = "v1.0.12"

	// 1. Release API 500 -> error reply (must NOT say 已是最新).
	u, _, _ := newTestUpdater()
	res := runCheck(u)
	if res.Status != "error" || strings.Contains(res.Message, "已是最新") {
		t.Fatalf("api_error: expected error reply, got %+v", res)
	}

	// 2. SHA256 download 404 -> error reply.
	mu.Lock()
	mode = "sha_download_error"
	mu.Unlock()
	u, _, _ = newTestUpdater()
	res = runCheck(u)
	if res.Status != "error" || !strings.Contains(res.Message, "SHA256") {
		t.Fatalf("sha_download_error: expected SHA256 error reply, got %+v", res)
	}

	// 3. Binary download 502 -> error reply.
	mu.Lock()
	mode = "bin_download_error"
	mu.Unlock()
	u, _, _ = newTestUpdater()
	res = runCheck(u)
	if res.Status != "error" || !strings.Contains(res.Message, "下载二进制失败") {
		t.Fatalf("bin_download_error: expected binary download error reply, got %+v", res)
	}

	// 4. SHA256 mismatch -> error reply and original binary stays untouched.
	mu.Lock()
	mode = "checksum_mismatch"
	mu.Unlock()
	u, selfPath, reexecDone := newTestUpdater()
	res = runCheck(u)
	if res.Status != "error" || !strings.Contains(res.Message, "SHA256 校验失败") || len(reexecDone) != 0 {
		t.Fatalf("checksum_mismatch: expected checksum error without reexec, got %+v", res)
	}
	if b, _ := os.ReadFile(selfPath); string(b) != "old-binary" {
		t.Fatalf("checksum_mismatch must not replace binary, got %q", string(b))
	}

	// 5. Truly up to date -> ok reply saying 当前已是最新版本.
	mu.Lock()
	mode = "ok"
	targetVer = "v1.0.12"
	mu.Unlock()
	u, _, _ = newTestUpdater()
	res = runCheck(u)
	if res.Status != "ok" || !strings.Contains(res.Message, "当前已是最新版本") {
		t.Fatalf("up_to_date: expected up-to-date ok reply, got %+v", res)
	}

	// 6. Update already in progress -> distinct in-progress reply (must NOT say 已是最新).
	u, _, _ = newTestUpdater()
	u.mu.Lock()
	res = runCheck(u)
	u.mu.Unlock()
	if res.Status != "ok" || !strings.Contains(res.Message, "正在进行中") {
		t.Fatalf("in_progress: expected in-progress reply, got %+v", res)
	}

	// 7. Valid newer release -> binary swapped, .bak created, reexec triggered, ok upgrade reply.
	mu.Lock()
	mode = "ok"
	targetVer = "v1.0.99"
	mu.Unlock()
	// A relay created during download must prevent replacement.
	u, selfPath, reexecDone = newTestUpdater()
	checks := 0
	u.setBackgroundGuard(func() func() {
		checks++
		if checks == 2 {
			return nil
		}
		return func() {}
	})
	outcome, _, err := u.checkAndUpdateWithNotify(context.Background(), true, nil)
	if err != nil || outcome != UpdateOutcomeSkipped || checks != 2 || len(reexecDone) != 0 {
		t.Fatal("missed new relay", outcome, err)
	}
	if b, _ := os.ReadFile(selfPath); string(b) != "old-binary" {
		t.Fatal("silent update replaced protected binary")
	}

	u, selfPath, reexecDone = newTestUpdater()
	res = runCheck(u)
	if res.Status != "ok" || !strings.Contains(res.Message, "已升级至 v1.0.99") {
		t.Fatalf("upgrade: expected upgrade ok reply, got %+v", res)
	}
	select {
	case <-reexecDone:
	case <-time.After(2 * time.Second):
		t.Fatal("expected reexecFn to be invoked after upgrade")
	}
	if b, _ := os.ReadFile(selfPath); string(b) != string(binaryPayload) {
		t.Fatalf("expected upgraded binary written to selfPath, got %q", string(b))
	}
	if b, _ := os.ReadFile(selfPath + ".bak"); string(b) != "old-binary" {
		t.Fatalf("expected backup old-binary in .bak, got %q", string(b))
	}
}
