package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"wirearc/internal/database"
	"wirearc/internal/middleware"
)

func TestAudit27InstallScriptRejectsShellInjection(t *testing.T) {
	wgTestDB(t)
	node := database.NodePool{
		UUID:      "node-install-sec",
		InstallID: "abc123def456",
		Name:      "test-node",
	}
	if err := database.DB.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	// Malicious Host header containing Bash command substitution must be rejected.
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/public/new-install-script?id=abc123def456", nil)
	req.Host = "evil$(id).example.com"
	w := httptest.NewRecorder()
	apiNewInstallScript(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for shell-injecting Host header, got %d body=%s", w.Code, w.Body.String())
	}

	// Valid Host produces single-quoted shell assignments.
	reqOK := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/public/new-install-script?id=abc123def456", nil)
	reqOK.Host = "panel.example.com:8443"
	wOK := httptest.NewRecorder()
	apiNewInstallScript(wOK, reqOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid host, got %d", wOK.Code)
	}
	body := wOK.Body.String()
	if !strings.Contains(body, "PANEL_URL='https://panel.example.com:8443'") {
		t.Fatalf("expected single-quoted PANEL_URL in install script, got snippet:\n%s", body[:min(len(body), 400)])
	}

	// Settings validation must reject shell metacharacters in panel_url.
	if _, err := normalizeSettingValue("panel_url", `https://panel.example.com/$(whoami)`); err == nil {
		t.Fatal("expected normalizeSettingValue to reject shell metacharacters in panel_url")
	}
	if got, err := normalizeSettingValue("panel_url", "https://panel.example.com:8443/"); err != nil || got != "https://panel.example.com:8443" {
		t.Fatalf("expected valid panel_url to normalize cleanly, got %q err=%v", got, err)
	}
}

func TestAudit27SystemMonitorDoesNotLeakCmdline(t *testing.T) {
	stats := collectWireArcProcessStats()
	raw, err := json.Marshal(stats)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"cmdline"`) {
		t.Fatalf("system monitor response must not expose process cmdline: %s", string(raw))
	}
}

func TestAudit27CSRFAndLogoutRevocation(t *testing.T) {
	secret := seedSessionTest(t)
	// Never-expiring token (simulating auth_cookie_ttl_mode="never").
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"username": "admin",
		"iat":      time.Now().Unix(),
	}).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}

	// Sibling-subdomain POST (SameSite=Lax allows cookie, but Sec-Fetch-Site=same-site / Origin mismatch must block).
	reqSub := httptest.NewRequest(http.MethodPost, "https://panel.example.com/api/update-settings", bytes.NewBufferString(`{"panel_url":"https://evil.example"}`))
	reqSub.Host = "panel.example.com"
	reqSub.Header.Set("Sec-Fetch-Site", "same-site")
	reqSub.Header.Set("Origin", "https://node.example.com")
	reqSub.AddCookie(&http.Cookie{Name: "wirearc_token", Value: token})
	wSub := httptest.NewRecorder()
	middleware.Auth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })(wSub, reqSub)
	if wSub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for sibling-subdomain CSRF, got %d", wSub.Code)
	}

	// Cross-site GET to /api/* (e.g., /api/airport/test-nodes) must be blocked.
	reqCross := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/airport/test-nodes?sub_id=1", nil)
	reqCross.Host = "panel.example.com"
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	reqCross.AddCookie(&http.Cookie{Name: "wirearc_token", Value: token})
	wCross := httptest.NewRecorder()
	middleware.Auth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })(wCross, reqCross)
	if wCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site /api/* request, got %d", wCross.Code)
	}

	// Same-origin POST succeeds before logout.
	reqSame := httptest.NewRequest(http.MethodPost, "https://panel.example.com/api/update-settings", bytes.NewBufferString(`{}`))
	reqSame.Host = "panel.example.com"
	reqSame.Header.Set("Sec-Fetch-Site", "same-origin")
	reqSame.Header.Set("Origin", "https://panel.example.com")
	reqSame.AddCookie(&http.Cookie{Name: "wirearc_token", Value: token})
	wSame := httptest.NewRecorder()
	middleware.Auth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })(wSame, reqSame)
	if wSame.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-origin POST, got %d", wSame.Code)
	}

	// Cross-site logout must be blocked.
	reqBadLogout := httptest.NewRequest(http.MethodGet, "https://panel.example.com/logout", nil)
	reqBadLogout.Host = "panel.example.com"
	reqBadLogout.Header.Set("Sec-Fetch-Site", "cross-site")
	reqBadLogout.AddCookie(&http.Cookie{Name: "wirearc_token", Value: token})
	wBadLogout := httptest.NewRecorder()
	logoutHandler(wBadLogout, reqBadLogout)
	if wBadLogout.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site logout, got %d", wBadLogout.Code)
	}

	// Same-origin logout revokes the token server-side immediately.
	reqLogout := httptest.NewRequest(http.MethodGet, "https://panel.example.com/logout", nil)
	reqLogout.Host = "panel.example.com"
	reqLogout.Header.Set("Sec-Fetch-Site", "same-origin")
	reqLogout.AddCookie(&http.Cookie{Name: "wirearc_token", Value: token})
	wLogout := httptest.NewRecorder()
	logoutHandler(wLogout, reqLogout)
	if wLogout.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on logout, got %d", wLogout.Code)
	}
	if sessionAccepted(token) {
		t.Fatal("logged-out never-expiring JWT was still accepted server-side")
	}
}

func TestAudit27UpdateNodeRequiresPOST(t *testing.T) {
	w := httptest.NewRecorder()
	apiUpdateNode(w, httptest.NewRequest(http.MethodGet, "https://panel.test/api/update-node", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /api/update-node, got %d", w.Code)
	}
}

func TestAudit27LoginSlotConcurrencyPreventsTOCTOU(t *testing.T) {
	ip := "198.51.100.77"
	middleware.UpdateLoginRateLimitConfig(60, 2, 300)
	t.Cleanup(func() {
		middleware.ClearLoginFailureRecord(ip)
		middleware.UpdateLoginRateLimitConfig(600, 5, 900)
	})

	ok1, _, _, rel1 := middleware.AcquireLoginAttemptSlot(ip)
	ok2, _, _, rel2 := middleware.AcquireLoginAttemptSlot(ip)
	ok3, _, _, rel3 := middleware.AcquireLoginAttemptSlot(ip)
	defer rel1()
	defer rel2()
	defer rel3()
	if !ok1 || !ok2 {
		t.Fatalf("expected first 2 slots allowed, got ok1=%v ok2=%v", ok1, ok2)
	}
	if ok3 {
		t.Fatal("expected 3rd concurrent login slot to be rejected when maxRetries=2")
	}
}
