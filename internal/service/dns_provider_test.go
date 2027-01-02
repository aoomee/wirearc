package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"wirearc/internal/database"
	"wirearc/internal/ddns"
)

func setupDNSProviderTestDB(t *testing.T) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&database.WGPair{}, &database.NodePool{}, &database.SysConfig{}, &database.DNSProvider{}, &database.ForwardGroup{}, &database.PortForward{}); err != nil {
		t.Fatal(err)
	}
	oldDB := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = oldDB })
}

func TestDNSProviderPoolAndDomainConflictGuards(t *testing.T) {
	setupDNSProviderTestDB(t)

	// Seed panel URL, tunnel domain, and a VLESS landing node.
	database.DB.Create(&database.SysConfig{Key: "panel_url", Value: "https://panel.example.com:8443"})
	database.DB.Create(&database.SysConfig{Key: "cf_tunnel_subdomain", Value: "tunnel.example.com"})
	landing := database.NodePool{
		UUID:         "land-dns-1",
		InstallID:    "inst-land-1",
		Name:         "日本落地",
		RoutingType:  2,
		IPV4:         "198.51.100.20",
		TunnelDomain: "node-tunnel.example.com",
		Links: map[string]string{
			"reality": "vless://11111111-1111-4111-8111-111111111111@198.51.100.20:443?security=reality&pbk=abc&sni=example.com#land",
		},
	}
	if err := database.DB.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}

	// 1. Create a global DNS provider and verify secrets are never serialized in JSON views.
	dp, err := CreateDNSProvider(DNSProviderRequest{
		Name:      "阿里云主号",
		Provider:  ddns.ProviderAliDNS,
		KeyID:     "LTAI5tSecretKeyID",
		KeySecret: "SuperSecretAliKey999",
	})
	if err != nil {
		t.Fatalf("CreateDNSProvider failed: %v", err)
	}
	if dp.KeyIDHint == "" || strings.Contains(dp.KeyIDHint, "SecretKeyID") {
		t.Fatalf("expected masked key_id_hint, got %q", dp.KeyIDHint)
	}
	rawJSON, _ := json.Marshal(dp)
	if strings.Contains(string(rawJSON), "SuperSecretAliKey999") || strings.Contains(string(rawJSON), "LTAI5tSecretKeyID") {
		t.Fatalf("DNSProviderView leaked raw credentials: %s", string(rawJSON))
	}

	// 2. Domain conflict guards: panel_url, cf_tunnel_subdomain, and node tunnel_domain must be rejected.
	for _, blockedDomain := range []string{"panel.example.com", "tunnel.example.com", "node-tunnel.example.com"} {
		_, err := CreateForwardGroup(ForwardGroupRequest{
			Name:           "冲突测试组",
			PeerUUID:       landing.UUID,
			Protocol:       "reality",
			EntryPort:      18443,
			Strategy:       "failover",
			DDNSEnabled:    true,
			DDNSProviderID: dp.ID,
			DDNSDomain:     blockedDomain,
		})
		if err == nil {
			t.Fatalf("expected conflict error for reserved domain %q", blockedDomain)
		}
	}

	// 3. Create valid ForwardGroup referencing the global DNS provider.
	grp, err := CreateForwardGroup(ForwardGroupRequest{
		Name:           "香港主力中转",
		PeerUUID:       landing.UUID,
		Protocol:       "reality",
		EntryPort:      18443,
		Strategy:       "failover",
		DDNSEnabled:    true,
		DDNSProviderID: dp.ID,
		DDNSDomain:     "hk-relay.example.com",
	})
	if err != nil {
		t.Fatalf("CreateForwardGroup failed: %v", err)
	}
	if grp.DDNSProviderID != dp.ID || grp.DDNSProvider != ddns.ProviderAliDNS {
		t.Fatalf("expected provider binding %s/%s, got %s/%s", dp.ID, ddns.ProviderAliDNS, grp.DDNSProviderID, grp.DDNSProvider)
	}

	// 4. Duplicate entry domain on another ForwardGroup must be rejected.
	if _, err := CreateForwardGroup(ForwardGroupRequest{
		Name:           "第二中转组",
		PeerUUID:       landing.UUID,
		Protocol:       "reality",
		EntryPort:      18444,
		Strategy:       "failover",
		DDNSEnabled:    true,
		DDNSProviderID: dp.ID,
		DDNSDomain:     "HK-RELAY.example.com",
	}); err == nil {
		t.Fatalf("expected duplicate entry domain error across forward groups")
	}

	// 5. Credential resolution uses global DNSProvider and rotates automatically on update.
	var captured ddns.Credentials
	oldFactory := ddnsProviderFactory
	ddnsProviderFactory = func(c ddns.Credentials) (ddns.Provider, error) {
		captured = c
		return stubDDNSProvider{}, nil
	}
	t.Cleanup(func() { ddnsProviderFactory = oldFactory })

	if err := applyGroupDDNS(context.Background(), grp, "203.0.113.10"); err != nil {
		t.Fatalf("applyGroupDDNS failed: %v", err)
	}
	if captured.Provider != ddns.ProviderAliDNS || captured.KeyID != "LTAI5tSecretKeyID" || captured.KeySecret != "SuperSecretAliKey999" {
		t.Fatalf("unexpected resolved credentials: %+v", captured)
	}

	if _, err := UpdateDNSProvider(DNSProviderRequest{
		ID:        dp.ID,
		Name:      "阿里云主号-已轮换",
		Provider:  ddns.ProviderAliDNS,
		KeySecret: "RotatedAliSecret888",
	}); err != nil {
		t.Fatalf("UpdateDNSProvider failed: %v", err)
	}
	if err := applyGroupDDNS(context.Background(), grp, "203.0.113.11"); err != nil {
		t.Fatalf("applyGroupDDNS after rotate failed: %v", err)
	}
	if captured.KeySecret != "RotatedAliSecret888" || captured.KeyID != "LTAI5tSecretKeyID" {
		t.Fatalf("expected rotated secret with preserved key_id, got %+v", captured)
	}

	// 6. Deleting a referenced DNSProvider must be rejected until the group is deleted.
	if err := DeleteDNSProvider(dp.ID); err == nil {
		t.Fatalf("expected delete guard while ForwardGroup references DNSProvider")
	}
	if err := DeleteForwardGroup(grp.ID); err != nil {
		t.Fatalf("DeleteForwardGroup failed: %v", err)
	}
	if err := DeleteDNSProvider(dp.ID); err != nil {
		t.Fatalf("DeleteDNSProvider after group deletion failed: %v", err)
	}
}

type stubDDNSProvider struct{}

func (stubDDNSProvider) Name() string { return "stub" }
func (stubDDNSProvider) UpsertRecord(context.Context, ddns.RecordConfig, string) error {
	return nil
}
