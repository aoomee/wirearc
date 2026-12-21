package service

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	gormlogger "gorm.io/gorm/logger"
	"wirearc/internal/database"
)

func mockAPI24(t *testing.T, reply func(*http.Request) string) {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.cloudflare.com" {
			return nil, fmt.Errorf("unexpected host")
		}
		body := reply(r)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
}
func initCF24(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	openAuditSQLite(t)
	localLog(t)
	for k, v := range map[string]string{"cf_api_key": "fake", "cf_tunnel_name": "test", "cf_tunnel_id": "previous", "cf_tunnel_token": "fake-previous", "cf_account_id": "example", "cf_domain": "example.org", "cf_tunnel_subdomain": "test.example.org"} {
		must24(t, database.DB.Create(&database.SysConfig{Key: k, Value: v}).Error)
	}
}
func TestAudit24ReuseFailure(t *testing.T) {
	initCF24(t)
	must24(t, database.DB.Create(&database.NodePool{UUID: "owner", InstallID: "fixture", TunnelID: "shared", TunnelEnabled: true}).Error)
	deleted, disconnect := 0, 0
	mockAPI24(t, func(r *http.Request) string {
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/cfd_tunnel"):
			return `{"success":true,"result":[{"id":"shared","name":"test"}]}`
		case r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/shared/connections"):
			disconnect++
		case r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/shared"):
			deleted++
		default:
			return `{"success":false,"errors":[{"message":"temporary unavailable"}]}`
		}
		return `{"success":true}`
	})
	_, err := CreateCFTunnel()
	if err == nil || deleted != 0 || disconnect != 0 || getCFConfig("cf_tunnel_id") != "previous" {
		t.Errorf("existing node tunnel: disconnect=%d delete=%d panel_id=%s returned_error=%v", disconnect, deleted, getCFConfig("cf_tunnel_id"), err != nil)
	}
}
func TestAudit24NewTunnelToken(t *testing.T) {
	initCF24(t)
	// Only an unbound panel may allocate or adopt a different tunnel.
	must24(t, database.DB.Model(&database.SysConfig{}).Where("key = ?", "cf_tunnel_id").Update("value", "").Error)
	mockAPI24(t, func(r *http.Request) string {
		if r.Method == "POST" {
			return `{"success":true,"result":{"id":"new"}}`
		}
		if strings.HasSuffix(r.URL.Path, "/token") {
			return `{"success":false,"errors":[{"message":"temporarily unavailable"}]}`
		}
		return `{"success":true,"result":[]}`
	})
	id, err := CreateCFTunnel()
	if id != "" || err == nil || getCFConfig("cf_tunnel_id") != "" || getCFConfig("cf_tunnel_token") != "fake-previous" {
		t.Error("new panel ID committed with old run token, returned success")
	}
}
func TestAudit24DNSOwnership(t *testing.T) {
	initCF24(t)
	removed := 0
	mockAPI24(t, func(r *http.Request) string {
		if r.Method == "DELETE" {
			if strings.HasSuffix(r.URL.Path, "/foreign") {
				removed++
			}
			return `{"success":true}`
		}
		if strings.HasSuffix(r.URL.Path, "/zones") {
			return `{"success":true,"result":[{"id":"zone"}]}`
		}
		return `{"success":true,"result":[{"id":"foreign","type":"CNAME","name":"old-vmess-wst.example.org","content":"new-service.example.org"}]}`
	})
	err := DeleteCFTunnelDNSHost("old-vmess-wst.example.org", "previous")
	if err == nil || removed != 0 {
		t.Errorf("non-Tunnel CNAME delete requests=%d success=%v", removed, err == nil)
	}
}
func TestAudit24DNSFailure(t *testing.T) {
	initCF24(t)
	refused := 0
	mockAPI24(t, func(r *http.Request) string {
		if r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/record") {
			refused++
			return `{"success":false,"errors":[{"message":"write denied"}]}`
		}
		if r.Method == "DELETE" {
			return `{"success":true}`
		}
		if strings.HasSuffix(r.URL.Path, "/zones") {
			return `{"success":true,"result":[{"id":"zone"}]}`
		}
		return `{"success":true,"result":[{"id":"record","type":"CNAME","name":"test.example.org","content":"previous.cfargotunnel.com"}]}`
	})
	err := DeleteCFTunnel()
	if refused != 1 {
		t.Fatal("setup: DNS refusal missing")
	}
	if err == nil || getCFConfig("cf_tunnel_id") != "previous" || getCFConfig("cf_tunnel_subdomain") != "test.example.org" {
		t.Error("DNS deletion rejected but cleanup returned success and forgot both hostname and tunnel ID")
	}
}
func TestAudit24ConfigZeroRows(t *testing.T) {
	initCF24(t)
	// Only an unbound panel may allocate or adopt a different tunnel.
	must24(t, database.DB.Model(&database.SysConfig{}).Where("key = ?", "cf_tunnel_id").Update("value", "").Error)
	must24(t, database.DB.Exec("CREATE TRIGGER omit_key BEFORE UPDATE ON sys_config WHEN NEW.key='cf_tunnel_name' BEGIN SELECT RAISE(IGNORE); END").Error)
	err := SaveCFTunnelSettings(map[string]string{"cf_domain": "new.example.org", "cf_tunnel_name": "new"})
	if err == nil || getCFConfig("cf_domain") != "example.org" {
		t.Errorf("zero-row write: success=%v domain=%s name=%s", err == nil, getCFConfig("cf_domain"), getCFConfig("cf_tunnel_name"))
	}
}
func TestAudit24ConfigLog(t *testing.T) {
	initCF24(t)
	must24(t, database.DB.Exec("CREATE TRIGGER fail_key BEFORE UPDATE ON sys_config WHEN NEW.key='cf_api_key' BEGIN SELECT RAISE(ABORT,'write denied'); END").Error)
	var buf bytes.Buffer
	database.DB.Logger = gormlogger.New(log.New(&buf, "", 0), gormlogger.Config{LogLevel: gormlogger.Warn})
	marker := "LOCAL_DUMMY_REDACTION_MARKER_24"
	if err := SaveCFTunnelSettings(map[string]string{"cf_api_key": marker}); err == nil {
		t.Fatal("expected injected error")
	}
	if strings.Contains(buf.String(), marker) {
		t.Error("synthetic cf_api_key marker appeared in WARN SQL output on write failure")
	}
}
func TestAudit24WithdrawNode(t *testing.T) {
	db, r := auditRelay(t, "public")
	target, e := forwardNodes(db, r)
	must24(t, e)
	now := time.Now()
	forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, activeRev: r.Revision, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target)})
	get := func() string {
		body, e := ForwardProvider(forwardGroupKey(r.PeerUUID))
		must24(t, e)
		return string(body)
	}
	if !strings.Contains(get(), target.entry.IPV4) {
		t.Fatal("no active route")
	}
	fired := false
	forwardReadyCheckFn = func(id, h string) bool {
		if !fired {
			fired = true
			must24(t, db.Model(&database.NodePool{}).Where("uuid = ?", r.PeerUUID).Update("is_blocked", true).Error)
		}
		return true
	}
	overlap := get()
	if !fired || !strings.Contains(get(), "reject") {
		t.Fatal("node not blocked")
	}
	if strings.Contains(overlap, target.entry.IPV4) {
		t.Error("blocked landing still exported once during readiness check, next request rejected")
	}
}
func must24(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAudit24PanelBindingAtomic(t *testing.T) {
	initCF24(t)
	// Only an unbound panel may allocate or adopt a different tunnel.
	must24(t, database.DB.Model(&database.SysConfig{}).Where("key = ?", "cf_tunnel_id").Update("value", "").Error)
	failRead := true
	mockAPI24(t, func(r *http.Request) string {
		if r.Method != "GET" {
			t.Fatal("existing tunnel must never be recreated")
		}
		if strings.HasSuffix(r.URL.Path, "/token") {
			if failRead {
				return `{"success":false}`
			}
			return `{"success":true,"result":"new-token"}`
		}
		return `{"success":true,"result":[{"id":"existing","name":"test"}]}`
	})
	for _, phase := range []string{"read", "write", "success"} {
		failRead = phase == "read"
		if phase == "write" {
			must24(t, database.DB.Exec("CREATE TRIGGER deny_token BEFORE UPDATE ON sys_config WHEN NEW.key='cf_tunnel_token' BEGIN SELECT RAISE(ABORT,'write failed'); END").Error)
		}
		if phase == "success" {
			must24(t, database.DB.Exec("DROP TRIGGER deny_token").Error)
		}
		id, err := CreateCFTunnel()
		if phase == "success" {
			if err != nil || id != "existing" || getCFConfig("cf_tunnel_id") != id || getCFConfig("cf_tunnel_token") != "new-token" {
				t.Fatalf("binding did not commit: %v", err)
			}
		} else if err == nil || getCFConfig("cf_tunnel_id") != "" || getCFConfig("cf_tunnel_token") != "fake-previous" {
			t.Fatalf("%s failure changed binding", phase)
		}
	}
}

func TestAudit24OwnedDNS(t *testing.T) {
	initCF24(t)
	removed := 0
	mockAPI24(t, func(r *http.Request) string {
		if r.Method == "DELETE" {
			if !strings.HasSuffix(r.URL.Path, "/record") {
				t.Fatal("wrong record")
			}
			removed++
			return `{"success":true}`
		}
		if strings.HasSuffix(r.URL.Path, "/zones") {
			return `{"success":true,"result":[{"id":"zone"}]}`
		}
		return `{"success":true,"result":[{"id":"record","type":"CNAME","name":"test.example.org.","content":"previous.CFARGOTUNNEL.COM."}]}`
	})
	if err := DeleteCFTunnelDNSHost("test.example.org", "previous"); err != nil || removed != 1 {
		t.Fatalf("owned record not cleaned: %v", err)
	}
}

func TestAudit24TokenIdentity(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte(`{"a":"account","t":"bound","s":"dummy"}`))
	must24(t, validateTunnelToken("account", "bound", token))
	if validateTunnelToken("other", "bound", token) == nil || validateTunnelToken("account", "new", token) == nil {
		t.Fatal("mismatched runtime token accepted")
	}
}
