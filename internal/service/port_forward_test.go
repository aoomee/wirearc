package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

func TestPortForwardSharedLandingAndVisibility(t *testing.T) {
	c, _ := newWGTest(t)
	previous := database.DB
	database.DB = c.db
	t.Cleanup(func() { database.DB = previous })
	if err := c.db.AutoMigrate(&database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	var a, b database.NodePool
	c.db.First(&a, "uuid = ?", "entry")
	c.db.First(&b, "uuid = ?", "landing")
	// The public forwarding destination and all protocol credentials come from the landing.
	b.Links = a.Links
	b.LinkPorts = a.LinkPorts
	if err := c.db.Save(&b).Error; err != nil {
		t.Fatal(err)
	}
	a.UUID = "second"
	a.InstallID = "cccccccccccc"
	a.IPV4 = "198.51.100.3"
	if err := c.db.Create(&a).Error; err != nil {
		t.Fatal(err)
	}
	if err := c.db.Create(&database.AgentIdentity{NodeUUID: a.UUID, InstallID: a.InstallID, Bound: true, SecretHash: strings.Repeat("c", 64)}).Error; err != nil {
		t.Fatal(err)
	}
	req := ForwardRequest{"entry", "landing", 8444, "wireguard", "reality"}
	if err := CreateForward(req); err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(req); err == nil {
		t.Fatal("duplicate entry socket accepted")
	}
	req.EntryUUID = "second"
	if err := CreateForward(req); err != nil {
		t.Fatal(err)
	}
	req.EntryPort = 8445
	req.Mode = "public"
	if err := CreateForward(req); err != nil {
		t.Fatal(err)
	}
	var rows []database.PortForward
	c.db.Order("entry_uuid,entry_port").Find(&rows)
	if len(rows) != 3 || rows[0].Slot == nil || rows[1].Slot == nil || *rows[0].Slot == *rows[1].Slot || rows[2].Slot != nil {
		t.Fatalf("bad shared landing allocation: %d", len(rows))
	}
	for _, r := range rows {
		target, err := forwardNodes(c.db, r)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(forwardedLink(target, r))
		if err != nil || u.User.String() != target.link.User.String() || u.RawQuery != target.link.RawQuery || u.Hostname() != target.entry.IPV4 {
			t.Fatal("VLESS credentials or entry address changed")
		}
	}
	groups, err := forwardGroups()
	if err != nil || len(groups) != 1 {
		t.Fatalf("fallback groups=%v err=%v", groups, err)
	}
	body, err := ForwardProvider(groups[0].Key)
	if err != nil || !strings.Contains(string(body), "reject") || strings.Contains(string(body), "direct") {
		t.Fatalf("unconfirmed routes leaked: %s %v", body, err)
	}
	if err := RequestForwardRemoval(rows[0].ID); err != nil {
		t.Fatal(err)
	}
	var count int64
	c.db.Model(&database.PortForward{}).Where("removing = ?", false).Count(&count)
	if count != 2 {
		t.Fatal("removal affected sibling routes")
	}
}
func TestPortForwardWGFailureNeverUsesPublic(t *testing.T) {
	slot := 15
	r := database.PortForward{ID: "aaaaaaaaaaaaaaaa", Mode: "wireguard", Slot: &slot, EntryInstallID: "entry", PeerInstallID: "landing", EntryPort: 1443}
	target := forwardTarget{entry: database.NodePool{IPV4: "192.0.2.12"}, port: 443}
	var actions []string
	send := func(ctx context.Context, id, identity, action string, body interface{}) (json.RawMessage, error) {
		actions = append(actions, id+"/"+action)
		p := body.(wgrelay.Payload)
		if action == "wg-forward-configure" && ((id == "entry" && p.PeerEndpoint != "") || (id == "landing" && p.PeerEndpoint != target.entry.IPV4)) {
			t.Fatal("invalid reverse WG endpoints")
		}
		if action == "wg-forward-verify" {
			return nil, errors.New("no tunnel")
		}
		return json.Marshal(wgrelay.Status{PairID: r.ID, Revision: 1, PublicKey: "fake-public"})
	}
	if err := syncForward(context.Background(), r, target, send); err == nil {
		t.Fatal("broken tunnel accepted")
	}
	got := strings.Join(actions, ",")
	if len(actions) != 5 || strings.Contains(got, "public") || strings.Contains(got, "activate") {
		t.Fatalf("unexpected commands %s", got)
	}
}
