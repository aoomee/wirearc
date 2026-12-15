package service

import (
	"context"
	"slices"
	"testing"
	"time"

	"wirearc/internal/database"
	"wirearc/internal/ddns"
)

func TestForwardStateDisconnectedEntry(t *testing.T) {
	db := openAuditSQLite(t)
	entry := database.NodePool{UUID: "pre", InstallID: "test-entry", Name: "A", RoutingType: 1, IPV4: "198.51.100.11"}
	peer := database.NodePool{UUID: "dst", InstallID: "test-peer", Name: "B", RoutingType: 2, IPV4: "198.51.100.12",
		Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.12:443?security=reality"}}
	for _, node := range []*database.NodePool{&entry, &peer} {
		if err := db.Create(node).Error; err != nil {
			t.Fatal(err)
		}
	}
	g := database.ForwardGroup{ID: "audit-state", Name: "group", PeerUUID: peer.UUID, Protocol: "reality", EntryPort: 18443, AllDown: true}
	if err := db.Create(&g).Error; err != nil {
		t.Fatal(err)
	}
	r := database.PortForward{ID: "audit-cache", GroupID: g.ID, EntryUUID: entry.UUID, PeerUUID: peer.UUID, EntryPort: g.EntryPort, Enabled: true, Revision: 1, Mode: "public", Protocol: "reality", EntryInstallID: entry.InstallID, PeerInstallID: peer.InstallID, EntryIdentity: seedBoundAgent(t, db, entry)}
	if err := db.Create(&r).Error; err != nil {
		t.Fatal(err)
	}
	target, err := forwardNodes(db, r)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	obs := forwardObservation{at: now, confirmedAt: now, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target), activeRev: 1}
	forwardHealth.Store(r.ID, obs)
	t.Cleanup(func() { forwardHealth.Delete(r.ID) })
	prev := forwardReadyCheckFn
	online := true
	forwardReadyCheckFn = func(id, identity string) bool { return online && id == entry.InstallID && identity == r.EntryIdentity }
	t.Cleanup(func() { forwardReadyCheckFn = prev })
	rows, err := ForwardList()
	if err != nil || len(rows) != 1 || !rows[0].Healthy {
		t.Fatalf("online public route: %v %+v", err, rows)
	}
	obs.message = "探测超时，等待再次确认"
	forwardHealth.Store(r.ID, obs)
	rows, err = ForwardList()
	if err != nil || len(rows) != 1 || !rows[0].Healthy || rows[0].Status != obs.message {
		t.Errorf("debounced observation lost health or diagnostic: %v %+v", err, rows)
	}
	obs.message = ""
	forwardHealth.Store(r.ID, obs)
	online = false
	rows, err = ForwardList()
	if err != nil || len(rows) != 1 {
		t.Fatal("route query", err)
	}
	if rows[0].Healthy {
		t.Error("offline entry still displayed as healthy")
	}
	reconcileOneForwardGroup(context.Background(), g, now)
	var got database.ForwardGroup
	if err := db.First(&got, "id = ?", g.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.ActiveRouteID != "" || !got.AllDown {
		t.Errorf("scheduler chose disconnected entry %q", got.ActiveRouteID)
	}
	if err := ForceSwitchForwardGroup(context.Background(), g.ID, r.ID); err == nil {
		t.Error("manual switch accepted disconnected entry")
	}
}

func TestForwardStateLastMemberDisabled(t *testing.T) {
	db := openAuditSQLite(t)
	g := database.ForwardGroup{ID: "disabled-group", Name: "HK", PeerUUID: "peer", Protocol: "reality", EntryPort: 8443, ActiveRouteID: "last", ActiveIP: "198.51.100.30", ActiveEntryName: "last entry", DDNSSyncedSpec: "previous", DDNSEnabled: true, DDNSDomain: "group.example.org", DDNSProvider: "cloudflare"}
	if err := db.Create(&g).Error; err != nil {
		t.Fatal(err)
	}
	r := database.PortForward{ID: "last", GroupID: g.ID, EntryUUID: "entry", PeerUUID: "peer", EntryPort: 8443, Enabled: true, Mode: "public", Protocol: "reality"}
	if err := db.Create(&r).Error; err != nil {
		t.Fatal(err)
	}
	entry := database.NodePool{UUID: r.EntryUUID, InstallID: "ddns-entry", RoutingType: 1, IPV4: "198.51.100.41"}
	peer := database.NodePool{UUID: r.PeerUUID, InstallID: "ddns-peer", RoutingType: 2, IPV4: "198.51.100.42", Links: map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.42:443?security=reality"}}
	for _, node := range []*database.NodePool{&entry, &peer} {
		if err := db.Create(node).Error; err != nil {
			t.Fatal(err)
		}
	}
	r.EntryIdentity = seedBoundAgent(t, db, entry)
	r.EntryInstallID = entry.InstallID
	r.PeerInstallID = peer.InstallID
	if err := db.Save(&r).Error; err != nil {
		t.Fatal(err)
	}
	target, err := forwardNodes(db, r)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, link: wgHash(forwardedLink(target, r)), specHash: forwardSpecHash(r, target), activeRev: r.Revision})
	prevReady := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardHealth.Delete(r.ID); forwardReadyCheckFn = prevReady })
	mock := &blockingDDNSProvider{}
	prevFactory := ddnsProviderFactory
	ddnsProviderFactory = func(ddns.Credentials) (ddns.Provider, error) { return mock, nil }
	t.Cleanup(func() { ddnsProviderFactory = prevFactory })
	if _, err := TestForwardGroupDDNS(context.Background(), g.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(mock.domains, []string{"group.example.org->198.51.100.41"}) {
		t.Fatalf("expected current node address, got %v", mock.domains)
	}
	if err := db.Model(&r).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := TestForwardGroupDDNS(context.Background(), g.ID); err == nil || mock.calls != 1 {
		t.Errorf("manual DNS update used disabled entry: err=%v calls=%d", err, mock.calls)
	}
	reconcileOneForwardGroup(context.Background(), g, time.Now())
	var got database.ForwardGroup
	if err := db.First(&got, "id = ?", g.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.ActiveRouteID != "" || got.ActiveIP != "" || got.ActiveEntryName != "" || got.DDNSSyncedSpec != "" {
		t.Error("disabled route remains the group's current selection")
	}
	if mock.calls != 1 {
		t.Errorf("empty group made additional DNS writes: %d", mock.calls)
	}
}

func TestClashEmptyModuleSelectionPersists(t *testing.T) {
	openAuditSQLite(t)

	if got := GetActiveClashModules(); !slices.Equal(got, defaultRecommendedModules) {
		t.Fatalf("initial defaults: %v", got)
	}
	if err := SaveActiveClashModules([]string{"Google"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveActiveClashModules([]string{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got := GetActiveClashModules(); len(got) != 0 {
			t.Fatalf("read after clearing returned %v", got)
		}
	}
}
