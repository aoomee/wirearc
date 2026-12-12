package service

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
	"wirearc/internal/database"
)

func forwardMatrix(t *testing.T) *gorm.DB {
	t.Helper()
	db := openAuditSQLite(t)
	for i, id := range []string{"a", "b", "x", "y"} {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		n := database.NodePool{UUID: id, InstallID: strings.Repeat(id, 12), Name: "front", IPV4: ip, RoutingType: 1}
		if i >= 2 {
			n.Name = id
			n.RoutingType = 2
			n.Links = map[string]string{"reality": "vless://11111111-1111-4111-8111-111111111111@" + ip + ":443?security=reality&type=tcp"}
		}
		if err := db.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
		seedBoundAgent(t, db, n)
	}
	prev := forwardReadyCheckFn
	forwardReadyCheckFn = func(string, string) bool { return true }
	t.Cleanup(func() { forwardReadyCheckFn = prev })
	return db
}

func TestForwardMatrixSharedEndpoints(t *testing.T) {
	for _, mode := range []string{"public", "wireguard"} {
		t.Run(mode, func(t *testing.T) {
			db := forwardMatrix(t)
			add := func(entry, peer string, port int) error {
				return CreateForward(ForwardRequest{EntryUUID: entry, PeerUUID: peer, EntryPort: port, Protocol: "reality", Mode: mode})
			}
			for _, entry := range []string{"a", "b"} {
				if err := add(entry, "x", 10001); err != nil {
					t.Fatal(err)
				}
				if err := add(entry, "y", 10001); err == nil {
					t.Fatal("shared entry socket accepted")
				}
				if err := add(entry, "y", 10002); err != nil {
					t.Fatal(err)
				}
			}
			var rows []database.PortForward
			if err := db.Order("entry_uuid,entry_port").Find(&rows).Error; err != nil || len(rows) != 4 {
				t.Fatal("matrix", err)
			}
			slots := map[int]bool{}
			for _, r := range rows {
				target, err := forwardNodes(db, r)
				if err != nil || target.port != 443 {
					t.Fatal("landing", err)
				}
				if mode == "wireguard" {
					if r.Slot == nil || slots[*r.Slot] {
						t.Fatal("tunnel slot reused")
					}
					slots[*r.Slot] = true
				}
				now := time.Now()
				forwardHealth.Store(r.ID, forwardObservation{at: now, confirmedAt: now, activeRev: r.Revision, specHash: forwardSpecHash(r, target), link: wgHash(forwardedLink(target, r))})
				t.Cleanup(func() { forwardHealth.Delete(r.ID) })
			}
			check := func(peer string, port, count int) {
				t.Helper()
				body, err := ForwardProvider(forwardGroupKey(peer))
				if err != nil {
					t.Fatal(err)
				}
				var p ClashProvider
				if err := yaml.Unmarshal(body, &p); err != nil || len(p.Proxies) != count {
					t.Fatalf("peer %s count=%d err=%v", peer, len(p.Proxies), err)
				}
				names, hosts := map[string]bool{}, map[string]bool{}
				for _, n := range p.Proxies {
					if n.Port != port || hosts[n.Server] {
						t.Fatalf("wrong route for %s: %s:%d", peer, n.Server, n.Port)
					}
					if names[n.Name] {
						t.Errorf("duplicate provider name %q", n.Name)
					}
					names[n.Name], hosts[n.Server] = true, true
				}
			}
			check("x", 10001, 2)
			check("y", 10002, 2)
			off := false
			if err := UpdateForwardMember(ForwardMemberUpdate{ID: rows[0].ID, Enabled: &off}); err != nil {
				t.Fatal(err)
			}
			check("x", 10001, 1)
			check("y", 10002, 2)
		})
	}
}

func TestForwardMatrixGroupNames(t *testing.T) {
	db := forwardMatrix(t)
	for i, name := range []string{"HK", "HK", "总模式", "DIRECT"} {
		if err := db.Create(&database.ForwardGroup{ID: fmt.Sprint(i), Name: name, PeerUUID: "x", Protocol: "reality", EntryPort: 10000 + i}).Error; err != nil {
			t.Fatal(err)
		}
	}
	body, err := RenderClashConfig("https://example.org/a", "https://example.org/b", "https://example.org", "t")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []struct {
			Name string   `yaml:"name"`
			Use  []string `yaml:"use"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{"DIRECT": true, "总模式": true}
	count := 0
	for _, g := range doc.Groups {
		if len(g.Use) != 1 || !strings.HasPrefix(g.Use[0], "forward-") {
			continue
		}
		count++
		if seen[g.Name] {
			t.Errorf("duplicate group %q", g.Name)
		}
		seen[g.Name] = true
	}
	if count != 4 {
		t.Fatal("lost groups", count)
	}
}

func TestForwardMatrixGroupMutation(t *testing.T) {
	db := forwardMatrix(t)
	g, err := CreateForwardGroup(ForwardGroupRequest{Name: "g", PeerUUID: "x", Protocol: "reality", EntryPort: 10001})
	if err != nil {
		t.Fatal(err)
	}
	// Member creation must not use a group snapshot taken before its transaction.
	outside := false
	if err := db.Callback().Query().After("gorm:query").Register("check_group_tx", func(tx *gorm.DB) {
		if tx.Statement.Table == "forward_groups" {
			if _, ok := tx.Statement.ConnPool.(gorm.TxCommitter); !ok {
				outside = true
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := CreateForward(ForwardRequest{GroupID: g.ID, EntryUUID: "a", Mode: "public"}); err != nil {
		t.Fatal(err)
	}
	if outside {
		t.Error("group read outside transaction")
	}
	var r database.PortForward
	if err := db.First(&r, "group_id = ?", g.ID).Error; err != nil {
		t.Fatal(err)
	}
	forwardHealth.Store(r.ID, forwardObservation{activeRev: 1})
	t.Cleanup(func() { forwardHealth.Delete(r.ID) })
	if err := db.Exec("CREATE TRIGGER keep_group BEFORE DELETE ON forward_groups BEGIN SELECT RAISE(ABORT,'busy'); END").Error; err != nil {
		t.Fatal(err)
	}
	if DeleteForwardGroup(g.ID) == nil {
		t.Fatal("delete failure hidden")
	}
	if _, ok := forwardHealth.Load(r.ID); !ok {
		t.Error("rollback lost member health")
	}
	forwardReadyCheckFn = func(string, string) bool { return false }
	runForward(context.Background(), r)
	routes, err := ForwardList()
	if err != nil || len(routes) != 1 || routes[0].Healthy || !strings.Contains(routes[0].Status, "离线") {
		t.Error("offline route diagnostic missing", err)
	}

	if err := db.Exec("DROP TRIGGER keep_group").Error; err != nil {
		t.Fatal(err)
	}
	if err := DeleteForwardGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := forwardHealth.Load(r.ID); ok {
		t.Fatal("deleted group retained cached health")
	}
	if err := db.First(&r, "id = ?", r.ID).Error; err != nil || !r.Removing || r.GroupID != "" {
		t.Fatal("member not queued for cleanup", err)
	}
	if err := CreateForward(ForwardRequest{GroupID: g.ID, EntryUUID: "b", Mode: "public"}); err == nil {
		t.Fatal("added member to deleted group")
	}
}
