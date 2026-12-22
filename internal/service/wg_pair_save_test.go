package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"nhooyr.io/websocket"

	"wirearc/internal/database"
)

func TestWGSaveConcurrentForwardReadinessSQLite(t *testing.T) {
	hub := identityTestDB(t)
	c, _ := newWGTest(t)
	database.DB = c.db
	c.readyDB = WGAgentV2ReadyWithDB
	pool, err := c.db.DB()
	if err != nil {
		t.Fatal(err)
	}

	other := database.NodePool{UUID: "forward", InstallID: "dddddddddddd", Name: "other entry"}
	if err := c.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	pin := seedBoundAgent(t, c.db, other)
	var bindings []database.AgentIdentity
	if err := c.db.Find(&bindings).Error; err != nil {
		t.Fatal(err)
	}
	for _, binding := range bindings {
		conn := new(websocket.Conn)
		hub.agentConns[binding.InstallID] = conn
		hub.agentSessions[conn] = agentSession{
			installID: binding.InstallID, secretHash: binding.SecretHash,
			authenticated: true, wg: true, wgV2: true, forwarding: true,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	checkDone := make(chan bool, 1)
	readDone := make(chan error, 1)
	var count int64
	// Pause the save after it has acquired SQLite's sole connection. Wait
	// until both normal operations have actually queued before continuing.
	err = c.db.Callback().Query().After("gorm:query").Register("test:overlap_save", func(q *gorm.DB) {
		if q.Statement.Table != "wg_pairs" || q.Statement.Context != ctx {
			return
		}
		waits := pool.Stats().WaitCount
		go func() { checkDone <- forwardAgentReady(other.InstallID, pin) }()
		go func() { readDone <- c.db.WithContext(ctx).Model(&database.NodePool{}).Count(&count).Error }()
		for pool.Stats().WaitCount < waits+2 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	dto, saveErr := c.save(ctx, WGPairPush{UUID: "entry", PeerUUID: "landing", EntryPort: 8443, Revision: 1, Enabled: true})
	select {
	case ready := <-checkDone:
		if !ready {
			t.Error("concurrent forward lost its authenticated session")
		}
	case <-ctx.Done():
		t.Fatal("forward readiness stalled during pair save", ctx.Err())
	}
	select {
	case err := <-readDone:
		if err != nil || count != 3 {
			t.Fatalf("ordinary query: rows=%d err=%v", count, err)
		}
	case <-ctx.Done():
		t.Fatal("ordinary query stalled during pair save", ctx.Err())
	}
	if saveErr != nil || dto.Status != "pending" || dto.Phase != "guard_a" {
		t.Fatalf("save: status=%s phase=%s err=%v", dto.Status, dto.Phase, saveErr)
	}
}

func TestWGSaveRejectsBindingChangeDuringReadiness(t *testing.T) {
	for _, side := range []string{"entry", "landing"} {
		t.Run(side, func(t *testing.T) {
			c, _ := newWGTest(t)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var changed bool
			c.readyDB = func(_ *gorm.DB, installID string) bool {
				if installID == "bbbbbbbbbbbb" {
					// Both sessions just passed readiness, but the binding changed before commit.
					if err := requireSingleWrite(c.db.WithContext(ctx).Model(&database.AgentIdentity{}).Where("node_uuid = ?", side).Update("secret_hash", strings.Repeat("d", 64))); err != nil {
						t.Fatal(err)
					}
					changed = true
				}
				return true
			}
			_, err := c.save(ctx, WGPairPush{UUID: "entry", PeerUUID: "landing", Revision: 1, Enabled: true})
			if !changed || !errors.Is(err, ErrWGUnavailable) {
				t.Fatalf("binding changed=%v err=%v", changed, err)
			}
			for _, model := range []any{&database.WGPair{}, &database.WGPairNode{}} {
				var count int64
				if err := c.db.Model(model).Count(&count).Error; err != nil || count != 0 {
					t.Fatalf("unexpected %T rows=%d err=%v", model, count, err)
				}
			}
		})
	}
}

func TestWGSaveOfflineReplayAndDisable(t *testing.T) {
	c, _ := newWGTest(t)
	pair := createWG(t, c)
	c.ready = func(string) bool { return false }
	replay, err := c.save(context.Background(), WGPairPush{UUID: "entry", PeerUUID: "landing", Revision: 1, Enabled: true})
	if err != nil || replay.ID != pair.ID {
		t.Fatalf("offline retry: %+v, %v", replay, err)
	}
	disabled, err := c.save(context.Background(), WGPairPush{UUID: "entry", Revision: 2})
	if err != nil || disabled.Status != "cleanup_pending" || disabled.Phase != "block_a" {
		t.Fatalf("offline disable: %+v, %v", disabled, err)
	}
}
