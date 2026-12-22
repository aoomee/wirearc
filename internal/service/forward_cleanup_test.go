package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

func TestForwardRotationGuardsBothBoundSides(t *testing.T) {
	for _, mode := range []string{"public", "wireguard"} {
		t.Run(mode, func(t *testing.T) {
			db, r := auditRelay(t, mode)
			for _, id := range []string{r.EntryUUID, r.PeerUUID} {
				token, _, err := IssueAgentEnrollment(id, true)
				if mode == "public" && id == r.PeerUUID {
					if err != nil || token == "" {
						t.Fatal("public destination should not be pinned", err)
					}
					continue
				}
				if !errors.Is(err, ErrForwardRotation) || token != "" {
					t.Fatalf("rotation of %s: %v", id, err)
				}
			}
			if _, err := forwardNodes(db, r); err != nil {
				t.Fatal("failed rotation changed a pin", err)
			}
			must23(t, RequestForwardRemoval(r.ID))
			if _, _, err := IssueAgentEnrollment(r.EntryUUID, true); !errors.Is(err, ErrForwardRotation) {
				t.Fatal("rotation during cleanup", err)
			}
			must23(t, db.First(&r).Error)
			runForward(context.Background(), r) // never dispatched, both sides already clean
			if _, _, err := IssueAgentEnrollment(r.EntryUUID, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestForwardCleanupAfterReenrollment(t *testing.T) {
	for _, mode := range []string{"public", "wireguard"} {
		t.Run(mode, func(t *testing.T) {
			db, r := auditRelay(t, mode)
			must23(t, db.Model(&r).Updates(map[string]any{"entry_removed": false, "peer_removed": mode == "public"}).Error)
			if ConfirmForwardCleanup(r.ID, "invalid") == nil {
				t.Fatal("active route accepted a new identity")
			}
			if mode == "public" {
				// Imported public routes may have no landing credential at all.
				must23(t, db.Model(&r).Update("peer_identity", nil).Error)
			}
			must23(t, RequestForwardRemoval(r.ID))
			rebind := func(uuid, install string) string {
				must23(t, RevokeAgentIdentity(uuid))
				views, err := ForwardList()
				must23(t, err)
				if views[0].CleanupConfirmation != "" {
					t.Fatal("revoked identity eligible for cleanup")
				}
				token, _, err := IssueAgentEnrollment(uuid, true)
				must23(t, err)
				secret, err := RedeemAgentEnrollment(install, token)
				must23(t, err)
				return wgHash(agentHash(secret))
			}
			confirmation := func() string {
				views, err := ForwardList()
				must23(t, err)
				if len(views) != 1 || views[0].Healthy || views[0].CleanupConfirmation == "" {
					t.Fatal("expected explicit confirmation on a withdrawn route")
				}
				return views[0].CleanupConfirmation
			}
			rebind(r.EntryUUID, r.EntryInstallID)
			stale := confirmation()
			pins := map[string]string{r.EntryInstallID: rebind(r.EntryUUID, r.EntryInstallID)}
			if mode == "wireguard" {
				pins[r.PeerInstallID] = rebind(r.PeerUUID, r.PeerInstallID)
			}
			if ConfirmForwardCleanup(r.ID, stale) == nil {
				t.Fatal("accepted stale confirmation")
			}
			must23(t, db.First(&r).Error)
			if r.EntryIdentity == pins[r.EntryInstallID] {
				t.Fatal("silently adopted new binding")
			}
			approval := confirmation()
			must23(t, ConfirmForwardCleanup(r.ID, approval))
			if ConfirmForwardCleanup(r.ID, approval) == nil {
				t.Fatal("confirmation was reusable")
			}
			prev := forwardSendFn
			t.Cleanup(func() { forwardSendFn = prev })
			calls := map[string]int{}
			forwardSendFn = func(_ context.Context, install, pin, action string, arg any) (json.RawMessage, error) {
				want := "wg-forward-remove"
				if mode == "public" {
					want = "wg-forward-stop"
				}
				if pin == "" || pins[install] != pin || action != want {
					t.Fatalf("unapproved command to %s: %s", install, action)
				}
				calls[install]++
				ref := arg.(wgrelay.Payload)
				if install == r.EntryInstallID && calls[install] == 1 {
					ref.Revision--
				}
				return json.Marshal(wgrelay.Status{PairID: ref.PairID, Revision: ref.Revision, Phase: "removed"})
			}
			for range 2 {
				must23(t, db.First(&r).Error)
				if !r.Removing || r.EntryRemoved {
					t.Fatal("accepted stale reply or resumed forwarding")
				}
				runForward(context.Background(), r)
			}
			if PortForwardNodeInUse(r.EntryUUID) || calls[r.EntryInstallID] != 2 || (mode == "wireguard" && calls[r.PeerInstallID] != 1) {
				t.Fatalf("cleanup incomplete or repeated: %v", calls)
			}
		})
	}
}

func TestForwardCleanupRejectsReplacementInstallation(t *testing.T) {
	db, r := auditRelay(t, "public")
	must23(t, db.Model(&r).Updates(map[string]any{"entry_removed": false, "removing": true}).Error)
	must23(t, db.Model(&database.NodePool{}).Where("uuid = ?", r.EntryUUID).Update("install_id", strings.Repeat("z", 12)).Error)
	views, err := ForwardList()
	must23(t, err)
	if views[0].CleanupConfirmation != "" || ConfirmForwardCleanup(r.ID, "") == nil {
		t.Fatal("cleanup transferred to different installation")
	}
}

func TestForwardGroupRejectsOverlongDomainBeforeSave(t *testing.T) {
	db := forwardMatrix(t)
	req := ForwardGroupRequest{Name: "demo", PeerUUID: "x", Protocol: "reality", EntryPort: 19999, Strategy: ForwardStrategyFailover, DDNSDomain: strings.Repeat("a", 243) + ".example.org"}
	for _, enabled := range []bool{true, false} {
		req.DDNSEnabled = enabled
		if err := validateForwardGroupReq(db, &req); err == nil || !strings.Contains(err.Error(), "253") {
			t.Fatalf("unexpected domain check: %v", err)
		}
	}
}

func TestForwardCleanupCatchesUpAfterRestore(t *testing.T) {
	for _, mode := range []string{"public", "wireguard"} {
		for _, op := range []string{"disable", "delete"} {
			t.Run(mode+"/"+op, func(t *testing.T) {
				db, r := auditRelay(t, mode)
				must23(t, db.Model(&r).Updates(map[string]any{"entry_removed": nil, "peer_removed": mode == "public"}).Error)
				if op == "disable" {
					on := false
					must23(t, UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &on}))
				} else {
					must23(t, RequestForwardRemoval(r.ID))
				}
				prev := forwardSendFn
				t.Cleanup(func() { forwardSendFn = prev })
				done := map[string]bool{}
				var last uint64
				var calls int
				forwardSendFn = func(_ context.Context, install, pin, action string, arg any) (json.RawMessage, error) {
					ref := arg.(wgrelay.Payload)
					calls++
					if ref.PairID != r.ID || done[install] || ref.Revision < last {
						t.Fatal("repeated an acknowledged stop or sent an invalid reference", ref, install)
					}
					last = ref.Revision
					if mode == "public" {
						if install != r.EntryInstallID || pin != r.EntryIdentity || action != "wg-forward-stop" {
							t.Fatal("unexpected public stop")
						}
						if last < 35 {
							return nil, wgrelay.ErrStaleRevision
						}
					} else {
						if action != "wg-forward-remove" || !((install == r.EntryInstallID && pin == r.EntryIdentity) || (install == r.PeerInstallID && pin == r.PeerIdentity)) {
							t.Fatal("unexpected WG removal")
						}
						if install == r.PeerInstallID && last < 35 {
							return nil, wgrelay.ErrRevisionConflict
						}
					}
					done[install] = true
					return json.Marshal(wgrelay.Status{PairID: ref.PairID, Revision: last, Phase: "removed"})
				}
				for range 4 {
					forwardHealth.Delete(r.ID) // drop health between worker cycles
					var current database.PortForward
					must23(t, db.First(&current, "id = ?", r.ID).Error)
					calls = 0
					runForward(context.Background(), current)
					if calls > 5 {
						t.Fatalf("too many commands in a cycle: %d", calls)
					}
					if last >= 35 {
						break
					}
				}
				if !done[r.EntryInstallID] || (mode == "wireguard" && !done[r.PeerInstallID]) {
					t.Fatal("did not catch up", last)
				}
				if op == "delete" {
					if PortForwardNodeInUse(r.EntryUUID) {
						t.Fatal("confirmed route was retained")
					}
					return
				}
				must23(t, db.First(&r).Error)
				if r.Enabled || !r.EntryRemoved || !r.PeerRemoved || r.Revision != last {
					t.Fatal("stop not persisted")
				}
				on := true
				must23(t, UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &on}))
				must23(t, db.First(&r).Error)
				if !r.Enabled || r.Revision <= last {
					t.Fatal("reused stop revision on re-enable")
				}
			})
		}
	}
}

func TestForwardDisabledNeedsPositiveConfirmation(t *testing.T) {
	for _, r := range []database.PortForward{
		{Mode: "public"},
		{Mode: "wireguard", EntryRemoved: true},
		{Mode: "wireguard", PeerRemoved: true},
	} {
		if forwardDisabledConfirmed(r) {
			t.Fatal("missing installation treated as confirmed stop")
		}
	}
}

func TestForwardCleanupRejectsObsoleteResults(t *testing.T) {
	for _, event := range []string{"timeout", "untyped", "re-enable", "rebind", "wrong pair"} {
		t.Run(event, func(t *testing.T) {
			db, r := auditRelay(t, "public")
			must23(t, db.Model(&r).Updates(map[string]any{"entry_removed": false, "enabled": false}).Error)
			must23(t, db.First(&r).Error)
			prev := forwardSendFn
			t.Cleanup(func() { forwardSendFn = prev })
			calls := 0
			want := r.Revision
			forwardSendFn = func(_ context.Context, _, _, _ string, arg any) (json.RawMessage, error) {
				calls++
				switch event {
				case "timeout":
					return nil, context.DeadlineExceeded
				case "untyped":
					return nil, errors.New("stale response from endpoint")
				case "re-enable":
					on := true
					must23(t, UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &on}))
					want++
				case "rebind":
					must23(t, db.Model(&database.PortForward{}).Where("id = ?", r.ID).Update("entry_identity", "replacement").Error)
				case "wrong pair":
					return json.Marshal(wgrelay.Status{PairID: "another", Revision: arg.(wgrelay.Payload).Revision, Phase: "removed"})
				}
				return nil, wgrelay.ErrStaleRevision
			}
			runForward(context.Background(), r)
			must23(t, db.First(&r).Error)
			if calls != 1 || r.EntryRemoved || r.Revision != want || r.Enabled != (event == "re-enable") {
				t.Fatalf("obsolete result changed route: calls=%d, rev=%d, removed=%v", calls, r.Revision, r.EntryRemoved)
			}
		})
	}
}

func TestForwardQuotaStopAfterRestore(t *testing.T) {
	db, r := auditRelay(t, "public")
	must23(t, db.Model(&r).Updates(map[string]any{"revision": 3, "entry_removed": false}).Error)
	must23(t, db.First(&r).Error)
	prev := forwardSendFn
	t.Cleanup(func() { forwardSendFn = prev })
	stop := &forwardQuotaStop{peerDone: true}
	obs := forwardObservation{activeRev: r.Revision, quotaStop: stop}
	forwardSendFn = func(context.Context, string, string, string, any) (json.RawMessage, error) {
		return nil, wgrelay.ErrStaleRevision
	}
	dispatch := func() {
		stop.dispatch(r)
		stop.mu.Lock()
		stop.mu.Unlock()
	}
	forwardHealth.Store(r.ID, obs)
	dispatch()
	if _, ok := forwardHealth.Load(r.ID); ok {
		t.Fatal("stuck retrying a rejected quota stop")
	}
	newer := forwardObservation{activeRev: r.Revision + 2, quotaStop: &forwardQuotaStop{}}
	forwardHealth.Store(r.ID, newer)
	dispatch()
	if v, ok := forwardHealth.Load(r.ID); !ok || v != newer {
		t.Fatal("late quota error discarded newer state")
	}
}

func TestForwardDeletionAfterColdStart(t *testing.T) {
	for _, mode := range []string{"public", "wireguard"} {
		t.Run(mode, func(t *testing.T) {
			db, r := auditRelay(t, mode)
			forgetForwardStops(r.ID) // old database flags, no receipts in this process
			t.Cleanup(func() { forgetForwardStops(r.ID) })
			must23(t, RequestForwardRemoval(r.ID))
			prev := forwardSendFn
			t.Cleanup(func() { forwardSendFn = prev })
			offline := true
			calls := map[string]int{}
			forwardSendFn = func(_ context.Context, install, identity, action string, arg any) (json.RawMessage, error) {
				ref := arg.(wgrelay.Payload)
				calls[install]++
				if install == r.EntryInstallID {
					if identity != r.EntryIdentity || action != map[string]string{"public": "wg-forward-stop", "wireguard": "wg-forward-remove"}[mode] {
						t.Fatal("unexpected entry command")
					}
					if offline {
						return nil, errWGTransient
					}
				} else if mode != "wireguard" || install != r.PeerInstallID || identity != r.PeerIdentity || action != "wg-forward-remove" {
					t.Fatal("unexpected landing command")
				}
				return json.Marshal(wgrelay.Status{PairID: ref.PairID, Revision: ref.Revision, Phase: "removed"})
			}
			must23(t, db.First(&r).Error)
			runForward(context.Background(), r)
			must23(t, db.First(&r).Error)
			if !r.Removing || r.EntryRemoved || !r.PeerRemoved {
				t.Fatal("did not retain unconfirmed entry")
			}
			offline = false
			runForward(context.Background(), r)
			if PortForwardNodeInUse(r.EntryUUID) || calls[r.EntryInstallID] != 2 || (mode == "wireguard" && calls[r.PeerInstallID] != 1) {
				t.Fatalf("cleanup incomplete or repeated: %v", calls)
			}
			r.EntryRemoved = true
			if entry, peer := forwardStoppedSides(r); entry || (mode == "wireguard" && peer) {
				t.Fatal("deleted route retained receipts")
			}
		})
	}
}

func TestForwardQuotaIgnoresRestoredStopFlags(t *testing.T) {
	_, r := auditRelay(t, "wireguard")
	forgetForwardStops(r.ID)
	prev := forwardSendFn
	t.Cleanup(func() { forwardSendFn = prev })
	var calls []string
	forwardSendFn = func(_ context.Context, install, identity, action string, arg any) (json.RawMessage, error) {
		ref := arg.(wgrelay.Payload)
		calls = append(calls, install)
		return json.Marshal(wgrelay.Status{PairID: ref.PairID, Revision: ref.Revision, Phase: "removed"})
	}
	if !reserveForwardStop(r) {
		t.Fatal("quota stop not reserved")
	}
	v, ok := forwardHealth.Load(r.ID)
	if !ok {
		t.Fatal("missing quota stop")
	}
	stop := v.(forwardObservation).quotaStop
	stop.mu.Lock()
	defer stop.mu.Unlock()
	if !stop.entryDone || !stop.peerDone || len(calls) != 2 || calls[0] != r.EntryInstallID || calls[1] != r.PeerInstallID {
		t.Fatalf("quota stop skipped restored endpoints: %v", calls)
	}
}
