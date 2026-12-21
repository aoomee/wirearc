package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	gl "gorm.io/gorm/logger"
	"wirearc/internal/database"
)

func cf25(t *testing.T, reply func(*http.Request) string) {
	t.Helper()
	t.Chdir(t.TempDir())
	db := openAuditSQLite(t)
	localLog(t)
	for k, v := range map[string]string{"cf_api_key": "dummy", "cf_account_id": "acct", "cf_tunnel_id": "existing", "cf_domain": "example.org", "cf_tunnel_subdomain": "edge.example.org", "cf_tunnel_name": "old", "cf_tunnel_token": "dummy-old"} {
		must23(t, db.Create(&database.SysConfig{Key: k, Value: v}).Error)
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.cloudflare.com" {
			return nil, errors.New("unmocked")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(reply(r)))}, nil
	})
}

func TestReview25DNSWrite(t *testing.T) {
	for _, mode := range []string{"panel", "node"} {
		t.Run(mode, func(t *testing.T) {
			put := 0
			cf25(t, func(r *http.Request) string {
				if r.Method != "GET" {
					put++
					return `{"success":true}`
				}
				if strings.HasSuffix(r.URL.Path, "/zones") {
					return `{"success":true,"result":[{"id":"zone"}]}`
				}
				return `{"success":true,"result":[{"id":"another","type":"CNAME","name":"edge.example.org","content":"other-service.example.org"}]}`
			})
			var err error
			if mode == "panel" {
				err = BindTunnelDNS()
			} else {
				err = EnsureCFTunnelDNSHost("edge.example.org", "node")
			}
			if put > 0 || err == nil {
				t.Errorf("unrelated CNAME conflict: writes=%d success=%v", put, err == nil)
			}
		})
	}
}

func TestReview25DeleteReadError(t *testing.T) {
	deleted := 0
	cf25(t, func(r *http.Request) string {
		if r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, "/existing") {
			deleted++
		}
		return `{"success":true,"result":[]}`
	})
	failed := false
	must23(t, database.DB.Callback().Query().After("gorm:query").Register("review:id", func(tx *gorm.DB) {
		if cfg, ok := tx.Statement.Dest.(*database.SysConfig); ok && cfg.Key == "cf_tunnel_id" && !failed {
			failed = true
			*cfg = database.SysConfig{}
			tx.AddError(errors.New("temporary binding read error"))
		}
	}))
	err := DeleteCFTunnelByID("existing")
	if !failed {
		t.Fatal("setup: current binding read did not run")
	}
	if deleted != 0 || err == nil {
		t.Errorf("binding read failed, remote deletes=%d success=%v local ID=%s", deleted, err == nil, getCFConfig("cf_tunnel_id"))
	}
}

func TestReview25CredentialsLog(t *testing.T) {
	for _, table := range []string{"dns_providers", "forward_groups"} {
		t.Run(table, func(t *testing.T) {
			db := forwardMatrix(t)
			must23(t, db.Exec("CREATE TRIGGER simulated_failure BEFORE INSERT ON "+table+" BEGIN SELECT RAISE(ABORT,'write denied'); END").Error)
			var buf bytes.Buffer
			db.Logger = gl.New(log.New(&buf, "", 0), gl.Config{LogLevel: gl.Warn})
			const marker = "DUMMY_REVIEW_MARKER_25"
			var err error
			if table == "dns_providers" {
				_, err = CreateDNSProvider(DNSProviderRequest{Name: "test", Provider: "cloudflare", KeySecret: marker})
			} else {
				_, err = CreateForwardGroup(ForwardGroupRequest{Name: "test", PeerUUID: "x", Protocol: "reality", EntryPort: 12345, DDNSEnabled: true, DDNSDomain: "edge.example.org", DDNSProvider: "cloudflare", DDNSKeySecret: marker})
			}
			if err == nil || !strings.Contains(err.Error(), "write denied") {
				t.Fatalf("setup: %v", err)
			}
			if strings.Contains(buf.String(), marker) {
				t.Error("synthetic DNS secret present in Warn SQL log after rejected write")
			}
		})
	}
}

func TestReview25GroupWithdraw(t *testing.T) {
	g, rs, _ := failoverFixture(t)
	db := database.DB
	var members []database.PortForward
	must23(t, db.Where("group_id = ? AND removing = ? AND enabled = ?", g.ID, false, true).Find(&members).Error)
	if members[0].ID != g.ActiveRouteID {
		must23(t, ForceSwitchForwardGroup(context.Background(), g.ID, members[0].ID))
		g = readFailoverGroup(t, g.ID)
	}
	if len(rs) != 2 || len(managedGroupSubscriptionLinks(SubscriptionVisibilityConfig{}, g)) != 1 {
		t.Fatal("setup")
	}
	seen := 0
	forwardReadyCheckFn = func(id, hash string) bool {
		seen++
		if seen == 2 {
			must23(t, db.Model(&database.NodePool{}).Where("uuid = ?", g.PeerUUID).Update("is_blocked", true).Error)
		}
		return true
	}
	body, err := ForwardProvider(managedGroupKey(g.ID))
	must23(t, err)
	next, err := ForwardProvider(managedGroupKey(g.ID))
	must23(t, err)
	if seen != 2 || !strings.Contains(string(next), "reject") {
		t.Fatal("setup: block missing")
	}
	if strings.Contains(string(body), g.DDNSDomain) {
		t.Error("published active DDNS domain after landing was blocked during second readiness check; next response rejects")
	}
}

func TestReview25LostSwitch(t *testing.T) {
	g, rs, mock := failoverFixture(t)
	must23(t, database.DB.Exec("CREATE TRIGGER ignore_switch BEFORE UPDATE ON forward_groups WHEN NEW.active_route_id <> OLD.active_route_id BEGIN SELECT RAISE(IGNORE); END").Error)
	err := ForceSwitchForwardGroup(context.Background(), g.ID, rs[1].ID)
	latest := readFailoverGroup(t, g.ID)
	if err == nil || latest.ActiveRouteID != g.ActiveRouteID || latest.DDNSSyncedSpec != "" {
		t.Errorf("successful switch reported, stored previous IP=%s, last provider write=%s", latest.ActiveIP, mock.domains[len(mock.domains)-1])
	}
}

func TestReview25InterruptedDeletion(t *testing.T) {
	deletes := 0
	account := "wrong"
	cf25(t, func(r *http.Request) string {
		switch {
		case r.Method == "GET" && r.URL.Query().Get("is_deleted") == "true" && r.URL.Query().Get("uuid") == "existing":
			return `{"success":true,"result":[{"id":"existing","account_tag":"` + account + `","deleted_at":"2026-01-01T00:00:00Z"}]}`
		case strings.HasSuffix(r.URL.Path, "/existing"):
			deletes++
			if deletes > 1 {
				return `{"success":false}`
			}
		}
		return `{"success":true}`
	})
	db := database.DB
	must23(t, db.Exec("CREATE TRIGGER lose_confirmation BEFORE UPDATE ON sys_config WHEN NEW.key LIKE 'cf_deleted_%' AND NEW.value='confirmed' BEGIN SELECT RAISE(ABORT,'disk full'); END").Error)
	retry := func() error {
		d, err := PrepareBoundTunnelDeletion("existing")
		if err != nil {
			return err
		}
		return d.Delete()
	}
	if retry() == nil || deletes != 1 {
		t.Fatal("failed receipt was not detected")
	}
	must23(t, db.Exec("DROP TRIGGER lose_confirmation").Error)
	if retry() == nil || deletes != 2 {
		t.Fatal("accepted deletion from a different account")
	}
	account = "acct"
	must23(t, retry())
	must23(t, retry())
	if deletes != 2 {
		t.Fatal("repeated confirmed delete")
	}
}

func TestReview25TunnelDNSRepair(t *testing.T) {
	const owned = `{"id":"record","name":"EDGE.example.org.","type":"CNAME","content":"EXISTING.cfargotunnel.com."`
	for _, tc := range []struct {
		name, result, method string
		invalid              bool
	}{
		{"create", "[]", "POST", false},
		{"ready", "[" + owned + `,"proxied":true}]`, "", false},
		{"repair", "[" + owned + `,"proxied":false}]`, "PATCH", false},
		{"ambiguous", "[{},{}]", "", true},
		{"malformed", "[null]", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := ""
			cf25(t, func(r *http.Request) string {
				if strings.HasSuffix(r.URL.Path, "/zones") {
					return `{"success":true,"result":[{"id":"zone"}]}`
				}
				if r.Method == "GET" {
					return `{"success":true,"result":` + tc.result + "}"
				}
				method += r.Method
				if r.Method == "PATCH" {
					b, _ := io.ReadAll(r.Body)
					if string(b) != `{"proxied":true}` {
						t.Error("unexpected record changes")
					}
				}
				return `{"success":true}`
			})
			if err := BindTunnelDNS(); (err != nil) != tc.invalid || method != tc.method {
				t.Fatalf("method=%q err=%v", method, err)
			}
		})
	}
}

func TestReview25LostWithdrawal(t *testing.T) {
	g, rs, mock := failoverFixture(t)
	before := len(mock.domains)
	must23(t, database.DB.Exec("CREATE TRIGGER ignore_withdraw BEFORE UPDATE ON forward_groups WHEN NEW.ddns_synced_spec='' BEGIN SELECT RAISE(IGNORE); END").Error)
	err := ForceSwitchForwardGroup(context.Background(), g.ID, rs[1].ID)
	if err == nil || len(mock.domains) != before || readFailoverGroup(t, g.ID).DDNSSyncedSpec != g.DDNSSyncedSpec {
		t.Fatal("provider contacted without withdrawing old confirmation")
	}
}

func TestReview25StandaloneWithdraw(t *testing.T) {
	db := forwardMatrix(t)
	for _, entry := range []string{"a", "b"} {
		must23(t, CreateForward(ForwardRequest{EntryUUID: entry, PeerUUID: "x", EntryPort: 12345, Protocol: "reality", Mode: "public"}))
		var r database.PortForward
		must23(t, db.First(&r, "entry_uuid = ?", entry).Error)
		target, err := forwardNodes(db, r)
		must23(t, err)
		now := time.Now()
		forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, activeRev: r.Revision, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target)})
		t.Cleanup(func() { forwardHealth.Delete(r.ID) })
	}
	seen := 0
	forwardReadyCheckFn = func(id, hash string) bool {
		seen++
		if seen == 2 {
			must23(t, db.Model(&database.NodePool{}).Where("uuid = ?", "x").Update("is_blocked", true).Error)
		}
		return true
	}
	body, err := ForwardProvider(forwardGroupKey("x"))
	must23(t, err)
	if seen != 2 || !strings.Contains(string(body), "reject") {
		t.Errorf("stale standalone route, checks=%d", seen)
	}
}
