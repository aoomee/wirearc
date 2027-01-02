package service

import (
	"strings"
	"testing"
	"time"
	"wirearc/internal/database"
)

func TestCanvasApplyAtomicAndVersioned(t *testing.T) {
	legacy, rs, _ := failoverFixture(t)
	db := database.DB
	branch := CanvasChange{PeerUUID: "dst", Protocol: "reality", Port: 18443, Entries: []CanvasEntry{{"a", "public"}, {"b", "public"}}}
	q := CanvasRequest{Name: "华南专线", Changes: []CanvasChange{branch, branch}}
	if _, err := ApplyCanvas(q); err == nil {
		t.Fatal("duplicate socket accepted")
	}
	var count int64
	if err := db.Model(&database.PortForward{}).Count(&count).Error; err != nil || count != 2 {
		t.Fatal("partial save", count, err)
	}
	q.Changes[1].Port = 19443
	q.Changes[1].Entries = []CanvasEntry{{"a", "wireguard"}}
	if _, err := ApplyCanvas(q); err == nil {
		t.Fatal("unbound landing accepted")
	}
	q.Changes[1].Entries = []CanvasEntry{{"a", "public"}}
	id, err := ApplyCanvas(q)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := ListForwardGroups()
	if err != nil || len(groups) != 3 {
		t.Fatalf("groups %d: %v", len(groups), err)
	}
	var old, other ForwardGroupView
	for _, g := range groups {
		if g.ID == legacy.ID {
			old = g
			continue
		}
		if g.CanvasID != id || g.CanvasName != q.Name || g.CanvasVersion == "" {
			t.Fatal("bad canvas metadata")
		}
		if g.EntryPort == 18443 {
			other = g
		}
	}
	change := CanvasChange{ID: legacy.ID, Version: old.CanvasVersion, PeerUUID: "dst", Protocol: "reality", Port: 10001, Entries: []CanvasEntry{{"a", "public"}}}
	edit := CanvasRequest{ID: id, Name: "bad", Changes: []CanvasChange{change}}
	if _, err := ApplyCanvas(edit); err == nil {
		t.Fatal("accepted foreign group")
	}
	edit.ID = legacy.ID
	forwardGroupOps.Store(legacy.ID, make(chan struct{}))
	_, busyErr := ApplyCanvas(edit)
	forwardGroupOps.Delete(legacy.ID)
	if busyErr == nil {
		t.Fatal("changed a group during a selection operation")
	}
	if g := readFailoverGroup(t, legacy.ID); g.CanvasID != "" {
		t.Fatal("failed edit changed legacy canvas metadata")
	}
	if _, err := ApplyCanvas(edit); err != nil {
		t.Fatal("legacy upgrade", err)
	}
	if _, err := ApplyCanvas(edit); err == nil {
		t.Fatal("stale edit accepted")
	}
	g := readFailoverGroup(t, legacy.ID)
	if g.CanvasID != legacy.ID || g.CanvasName != legacy.Name || g.DDNSKeySecret != legacy.DDNSKeySecret || g.ActiveRouteID != rs[0].ID {
		t.Fatal("legacy state not preserved")
	}
	var r database.PortForward
	if err := db.First(&r, "id = ?", rs[1].ID).Error; err != nil || !r.Removing {
		t.Fatal("missing cleanup", err)
	}
	del := CanvasChange{ID: other.ID, Version: other.CanvasVersion, PeerUUID: "dst", Protocol: "reality", Port: 18443, Delete: true}
	if _, err := ApplyCanvas(CanvasRequest{ID: id, Name: q.Name, Changes: []CanvasChange{del}}); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&database.PortForward{}).Where("entry_port = ? AND removing = ? AND group_id = ''", 18443, true).Count(&count).Error; err != nil || count != 2 {
		t.Fatal("not all listeners queued", count, err)
	}
}

func TestCanvasReportsOnlyFreshSamples(t *testing.T) {
	_, rs, _ := failoverFixture(t)
	raw, _ := forwardHealth.Load(rs[0].ID)
	obs := raw.(forwardObservation)
	rate := 0.0
	obs.throughputBPS = &rate
	obs.latencyMs = 15
	forwardHealth.Store(rs[0].ID, obs)
	view := func() ForwardView {
		rows, err := ForwardList()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range rows {
			if v.ID == rs[0].ID {
				return v
			}
		}
		t.Fatal("route missing")
		return ForwardView{}
	}
	v := view()
	if v.SampledAt == 0 || v.ThroughputBPS == nil || *v.ThroughputBPS != 0 || v.LatencyMs != 15 {
		t.Fatalf("idle rate missing %+v", v)
	}
	obs.confirmedAt = time.Now().Add(-time.Hour)
	forwardHealth.Store(rs[0].ID, obs)
	if v := view(); v.ThroughputBPS != nil || v.SampledAt != 0 {
		t.Fatal("stale sample exposed")
	}
}

func TestForwardOrderAtomicAndVersioned(t *testing.T) {
	g, rs, _ := failoverFixture(t)
	db := database.DB
	groups, err := ListForwardGroups()
	if err != nil || len(groups) != 1 {
		t.Fatal("group snapshot", err)
	}
	order := ForwardOrder{GroupID: g.ID, Version: groups[0].CanvasVersion, IDs: []string{rs[1].ID, rs[0].ID}}
	check := func(first, second int) {
		t.Helper()
		for i, want := range []int{first, second} {
			var row database.PortForward
			if err := db.First(&row, "id = ?", rs[i].ID).Error; err != nil || row.Priority != want {
				t.Fatalf("member %d priority %d want %d: %v", i, row.Priority, want, err)
			}
		}
	}
	for _, ids := range [][]string{{rs[1].ID}, {rs[1].ID, rs[1].ID}, {rs[1].ID, "foreign"}} {
		bad := order
		bad.IDs = ids
		if err := ReorderForwardGroup(t.Context(), bad); err == nil {
			t.Fatal("invalid order accepted", ids)
		}
		check(1, 2)
	}
	if err := db.Exec("CREATE TRIGGER reject_second BEFORE UPDATE OF priority ON port_forwards WHEN NEW.priority = 20 BEGIN SELECT RAISE(ABORT, 'second write'); END").Error; err != nil {
		t.Fatal(err)
	}
	if err := ReorderForwardGroup(t.Context(), order); err == nil || !strings.Contains(err.Error(), "second write") {
		t.Fatal("expected second write failure", err)
	}
	check(1, 2)
	if err := db.Exec("DROP TRIGGER reject_second").Error; err != nil {
		t.Fatal(err)
	}
	if err := ReorderForwardGroup(t.Context(), order); err != nil {
		t.Fatal(err)
	}
	check(20, 10)
	if err := ReorderForwardGroup(t.Context(), order); err == nil {
		t.Fatal("stale order accepted")
	}
}

func TestRenameCanvasAtomic(t *testing.T) {
	legacy, _, _ := failoverFixture(t)
	if err := RenameCanvas(legacy.ID, ""); err == nil {
		t.Fatal("empty rename accepted")
	}
	forwardGroupOps.Store(legacy.ID, make(chan struct{}))
	busyErr := RenameCanvas(legacy.ID, "并发重命名")
	forwardGroupOps.Delete(legacy.ID)
	if busyErr == nil {
		t.Fatal("renamed while group op busy")
	}
	if err := RenameCanvas(legacy.ID, "新线路名称"); err != nil {
		t.Fatalf("RenameCanvas single group: %v", err)
	}
	g := readFailoverGroup(t, legacy.ID)
	if g.CanvasID != legacy.ID || g.CanvasName != "新线路名称" || g.Name != "新线路名称" {
		t.Fatalf("unexpected renamed group: %+v", g)
	}
	// Multi-branch canvas rename updates all branches with port suffix.
	id, err := ApplyCanvas(CanvasRequest{
		Name: "旧专线",
		Changes: []CanvasChange{
			{PeerUUID: "dst", Protocol: "reality", Port: 18443, Entries: []CanvasEntry{{"a", "public"}}},
			{PeerUUID: "dst", Protocol: "reality", Port: 18444, Entries: []CanvasEntry{{"b", "public"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := RenameCanvas(id, "双分支专线"); err != nil {
		t.Fatalf("RenameCanvas multi-branch: %v", err)
	}
	var groups []database.ForwardGroup
	if err := database.DB.Where("canvas_id = ?", id).Order("entry_port ASC").Find(&groups).Error; err != nil || len(groups) != 2 {
		t.Fatalf("expected 2 groups after rename, got %d (%v)", len(groups), err)
	}
	if groups[0].CanvasName != "双分支专线" || groups[0].Name != "双分支专线 · 18443" || groups[1].Name != "双分支专线 · 18444" {
		t.Fatalf("unexpected multi-branch renamed groups: %+v", groups)
	}
}
