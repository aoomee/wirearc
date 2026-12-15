package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"

	"gopkg.in/yaml.v3"
)

func wgRecoveryFixture(t *testing.T) (*wgPairCoordinator, *wgFake, string) {
	t.Helper()
	c, f := newWGTest(t)
	oldDB, oldWG := database.DB, wgDefault
	database.DB, wgDefault = c.db, c
	t.Cleanup(func() { database.DB, wgDefault = oldDB, oldWG })
	p := createWG(t, c)
	wgSteps(t, c, p.ID, 8)
	return c, f, p.ID
}

func requireWGExports(t *testing.T, source string, available bool) {
	t.Helper()
	raw, err := GenerateV2RaySubBase64(false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	vless := strings.Split(source, "#")[0]
	lines := strings.Fields(string(data))
	if available {
		if len(lines) != 1 || !strings.HasPrefix(lines[0], vless+"#") {
			t.Error("expected only the verified entry in V2Ray export")
		}
	} else if len(lines) != 0 {
		t.Error("unconfirmed pair appeared in V2Ray export")
	}
	for _, role := range []int{1, 2} {
		rawYAML, err := GenerateRawNodesYAML(role, false)
		if err != nil {
			t.Fatal(err)
		}
		var provider ClashProvider
		if err := yaml.Unmarshal([]byte(rawYAML), &provider); err != nil {
			t.Fatal(err)
		}
		want := "reject"
		if available && role == 1 {
			want = "vless"
		}
		if len(provider.Proxies) != 1 || provider.Proxies[0].Type != want {
			t.Errorf("role %d must publish %s only", role, want)
		}
	}
}

func TestWGReconcileExportsAfterOutage(t *testing.T) {
	c, f, id := wgRecoveryFixture(t)
	original := wgStored(t, c, id)
	now := c.now().Add(wgActiveGraceBudget + time.Second)
	c.now = func() time.Time { return now }
	f.offline[original.PeerInstallID] = true
	wgSteps(t, c, id, 1)
	requireWGExports(t, original.RealityLink, false)
	f.offline[original.PeerInstallID] = false
	wgSteps(t, c, id, 3)
	blocked := wgStored(t, c, id)
	if !blocked.AutoRecover || blocked.Phase != "blocked" || blocked.RealityLink != "" {
		t.Fatal("expected clean blocked state")
	}
	requireWGExports(t, original.RealityLink, false)
	now = blocked.NextRetryAt
	wgSteps(t, c, id, 8)
	requireWGExports(t, original.RealityLink, false)
	wgSteps(t, c, id, 1)
	if row := wgStored(t, c, id); row.Status != "active" || row.DesiredRevision != original.DesiredRevision+1 {
		t.Fatal("automatic recovery did not finish")
	}
	if links := c.subscriptionLinks(1); len(links) != 1 || links[0] != original.RealityLink {
		t.Error("recovered pair did not publish the verified entry")
	}
	requireWGExports(t, original.RealityLink, true)
}

func TestWGReconcileLegacyEmptyLink(t *testing.T) {
	c, _, id := wgRecoveryFixture(t)
	original := wgStored(t, c, id)
	if err := c.db.Model(&database.WGPair{}).Where("id = ?", id).Update("reality_link", "").Error; err != nil {
		t.Fatal(err)
	}
	if err := c.recover(); err != nil {
		t.Fatal(err)
	}
	if len(c.subscriptionLinks(1)) != 0 {
		t.Fatal("published before live proof")
	}
	wgSteps(t, c, id, 1)
	if links := c.subscriptionLinks(1); len(links) != 1 || links[0] != original.RealityLink {
		t.Error("missing verified source after restart")
	}
}

func TestWGReconcileProbeErrorPrecedence(t *testing.T) {
	c, f, id := wgRecoveryFixture(t)
	c.send = func(ctx context.Context, install, action string, v any) (json.RawMessage, error) {
		if action == "wg-verify" {
			if install == "bbbbbbbbbbbb" {
				return nil, errWGTransient
			}
			return nil, errors.New("entry verification failed")
		}
		return f.send(ctx, install, action, v)
	}
	wgSteps(t, c, id, 1)
	if row := wgStored(t, c, id); row.Status != "cleanup_pending" || row.AutoRecover || len(c.subscriptionLinks(0)) != 0 {
		t.Error("landing timeout masked entry verification failure")
	}
}

func TestWGReconcileRecoveryDeadlineBeforeRenewal(t *testing.T) {
	c, f, id := wgRecoveryFixture(t)
	if err := c.recover(); err != nil {
		t.Fatal(err)
	}
	deadline := wgStored(t, c, id).RecoveryDeadline
	now := deadline.Add(-time.Second)
	c.now = func() time.Time { return now }
	c.send = func(ctx context.Context, install, action string, v any) (json.RawMessage, error) {
		if action == "wg-v2-status" {
			t.Error("renewal dispatched after recovery deadline")
		}
		raw, err := f.send(ctx, install, action, v)
		if action == "wg-verify" {
			now = deadline
		}
		return raw, err
	}
	wgSteps(t, c, id, 1)
	row := wgStored(t, c, id)
	if row.Status != "cleanup_pending" || !row.AutoRecover || row.RestoreDirect || len(c.subscriptionLinks(0)) != 0 {
		t.Error("deadline expiry must block and require a fresh setup")
	}
}

func TestWGReconcileRecoverySessionChange(t *testing.T) {
	for _, stage := range []string{"during recovery", "after cleanup"} {
		t.Run(stage, func(t *testing.T) {
			c, f, id := wgRecoveryFixture(t)
			if err := c.recover(); err != nil {
				t.Fatal(err)
			}
			deadline := wgStored(t, c, id).RecoveryDeadline
			if stage == "after cleanup" {
				c.now = func() time.Time { return deadline }
				wgSteps(t, c, id, 4)
				blocked := wgStored(t, c, id)
				if blocked.Phase != "blocked" || !blocked.AutoRecover {
					t.Fatal("missing transient outage setup")
				}
				c.now = func() time.Time { return blocked.NextRetryAt }
			}
			before := len(f.calls)
			c.agentStatus = func(id string) string {
				if id == "aaaaaaaaaaaa" {
					return "offline"
				}
				return "unauthenticated"
			}
			c.ready = func(string) bool { return false }
			wgSteps(t, c, id, 1)
			row := wgStored(t, c, id)
			if row.AutoRecover || row.Status == "recovering" || row.RestoreDirect || len(f.calls) != before {
				t.Error("untrusted session treated as a temporary outage")
			}
		})
	}
}

func TestWGReconcileEmptyProviderWithoutPair(t *testing.T) {
	c, _ := newWGTest(t)
	oldDB, oldWG := database.DB, wgDefault
	database.DB, wgDefault = c.db, c
	t.Cleanup(func() { database.DB, wgDefault = oldDB, oldWG })
	if err := c.db.Model(&database.NodePool{}).Where("uuid = ?", "entry").Update("is_blocked", true).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := GenerateRawNodesYAML(1, false)
	if err != nil || !strings.Contains(raw, "type: direct") {
		t.Fatal("changed the ordinary empty provider")
	}
}

func TestWGReconcileRetryBoundedByRestartWindow(t *testing.T) {
	for _, offline := range []bool{false, true} {
		c, f, id := wgRecoveryFixture(t)
		if err := c.recover(); err != nil {
			t.Fatal(err)
		}
		deadline := wgStored(t, c, id).RecoveryDeadline
		now := deadline.Add(-500 * time.Millisecond)
		c.now = func() time.Time { return now }
		f.offline["bbbbbbbbbbbb"] = offline
		f.fail = "bbbbbbbbbbbb:wg-v2-ss"
		f.failErr = errWGTransient
		wgSteps(t, c, id, 1)
		row := wgStored(t, c, id)
		if row.Status != "recovering" || !row.NextRetryAt.Equal(deadline) || !row.RecoveryDeadline.Equal(deadline) {
			t.Errorf("retry exceeded the original window (offline=%v)", offline)
		}
		now = deadline
		before := len(f.calls)
		wgSteps(t, c, id, 1)
		if row = wgStored(t, c, id); row.Status != "cleanup_pending" || !row.AutoRecover || len(f.calls) != before {
			t.Error("did not stop live checks on expiry")
		}
	}
}
