package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

func TestForwardRecoveryMatrix(t *testing.T) {
	for _, mode := range []string{"public", "wireguard"} {
		faults := []string{"none", "entryOffline", "badPair", "badRev", "wrongPhase", "lostReply", "restart"}
		flags := []int{2, 3}
		if mode == "wireguard" {
			faults = append(faults, "peerOffline")
			flags = []int{0, 1, 2, 3}
		}
		for _, flag := range flags {
			for _, op := range []string{"disable", "remove", "deleteGroup", "resumeDeletion"} {
				for _, fault := range faults {
					for _, lag := range []int{0, 33} {
						t.Run(fmt.Sprintf("%s/%d/%s/%s/lag%d", mode, flag, op, fault, lag), func(t *testing.T) {
							checkRecoveryCase(t, mode, flag, op, fault, lag)
						})
					}
				}
			}
		}
	}
}

func TestForwardRebindAndPartialCleanup(t *testing.T) {
	for _, mode := range []string{"public", "wireguard"} {
		roles := []string{"entry"}
		if mode == "wireguard" {
			roles = append(roles, "peer", "both")
		}
		for _, role := range roles {
			for _, reboot := range []bool{true, false} {
				for _, grouped := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/%s/restart=%t/group=%t", mode, role, reboot, grouped), func(t *testing.T) {
						checkRebindCase(t, mode, role, reboot, grouped)
					})
				}
			}
		}
	}
}

func checkRecoveryCase(t *testing.T, mode string, flag int, op, fault string, lag int) {
	db, r := auditRelay(t, mode)
	defer forgetForwardStops(r.ID)
	forgetForwardStops(r.ID)
	prev := forwardSendFn
	defer func() { forwardSendFn = prev }()
	props := map[string]any{"entry_removed": flag&1 == 1, "peer_removed": flag&2 == 2, "revision": 3}
	if op == "deleteGroup" {
		g := database.ForwardGroup{ID: "auditgroup", Name: "case", PeerUUID: r.PeerUUID, Protocol: r.Protocol, EntryPort: r.EntryPort}
		must23(t, db.Create(&g).Error)
		props["group_id"] = g.ID
	}
	if op == "resumeDeletion" {
		props["removing"] = true
		props["enabled"] = false
	}
	must23(t, db.Model(&r).Updates(props).Error)
	switch op {
	case "disable":
		on := false
		must23(t, UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &on}))
	case "remove":
		must23(t, RequestForwardRemoval(r.ID))
	case "deleteGroup":
		must23(t, DeleteForwardGroup("auditgroup"))
	}
	offline := true
	rev := map[string]uint64{r.EntryInstallID: uint64(3 + lag), r.PeerInstallID: uint64(3 + lag/2)}
	stopped := map[string]bool{}
	forwardSendFn = func(_ context.Context, id, hash, action string, arg any) (json.RawMessage, error) {
		p := arg.(wgrelay.Payload)
		entry := id == r.EntryInstallID
		if p.PairID != r.ID || hash == "" || (entry && hash != r.EntryIdentity) || (!entry && (id != r.PeerInstallID || hash != r.PeerIdentity || mode != "wireguard")) {
			t.Fatal("binding")
		}
		if (mode == "public" && action != "wg-forward-stop") || (mode == "wireguard" && action != "wg-forward-remove") {
			t.Fatal(action)
		}
		if offline && ((fault == "entryOffline" && entry) || (fault == "peerOffline" && !entry)) {
			return nil, errWGTransient
		}
		if p.Revision < rev[id] {
			if mode == "public" {
				return nil, wgrelay.ErrStaleRevision
			}
			return nil, wgrelay.ErrRevisionConflict
		}
		rev[id] = p.Revision
		s := wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "removed"}
		if offline && entry {
			switch fault {
			case "badPair":
				s.PairID = "other"
			case "badRev":
				s.Revision--
			case "wrongPhase":
				s.Phase = "prepared"
			case "lostReply":
				return nil, errors.New("lost reply")
			default:
				stopped[id] = true
			}
		} else {
			stopped[id] = true
		}
		return json.Marshal(s)
	}
	for k := 0; k < 12; k++ {
		if fault == "restart" && k == 1 {
			forgetForwardStops(r.ID)
			forwardHealth.Delete(r.ID)
		}
		var row database.PortForward
		must23(t, db.First(&row, "id=?", r.ID).Error)
		runForward(context.Background(), row)
		views, e := ForwardList()
		must23(t, e)
		if len(views) > 0 && views[0].Healthy {
			t.Fatal("published withdrawn route")
		}
		if len(views) == 0 || (op == "disable" && views[0].Status == "已停用") {
			if !stopped[r.EntryInstallID] || (mode == "wireguard" && !stopped[r.PeerInstallID]) {
				t.Fatal("premature confirmation")
			}
			if (len(views) == 0) == (op == "disable") {
				t.Fatal("wrong final state")
			}
			if op == "disable" {
				on := true
				must23(t, UpdateForwardMember(ForwardMemberUpdate{ID: r.ID, Enabled: &on}))
				must23(t, db.First(&row).Error)
				if !row.Enabled || row.Revision <= rev[r.EntryInstallID] || row.Revision <= rev[r.PeerInstallID] {
					t.Fatal("reused stop rev")
				}
			} else {
				must23(t, CreateForward(ForwardRequest{EntryUUID: r.EntryUUID, PeerUUID: r.PeerUUID, EntryPort: r.EntryPort, Mode: mode, Protocol: r.Protocol}))
				var after database.PortForward
				must23(t, db.First(&after).Error)
				forgetForwardStops(after.ID)
			}
			return
		}
		if k == 3 {
			offline = false
		}
	}
	t.Fatal("never finished")
}

func checkRebindCase(t *testing.T, mode, role string, reboot, grouped bool) {
	db, r := auditRelay(t, mode)
	forgetForwardStops(r.ID)
	defer forgetForwardStops(r.ID)
	if grouped {
		g := database.ForwardGroup{ID: "auditgroup", Name: "case", PeerUUID: r.PeerUUID, Protocol: r.Protocol, EntryPort: r.EntryPort}
		must23(t, db.Create(&g).Error)
		must23(t, db.Model(&r).Update("group_id", g.ID).Error)
		must23(t, DeleteForwardGroup(g.ID))
	} else {
		must23(t, RequestForwardRemoval(r.ID))
	}
	pins := map[string]string{r.EntryInstallID: r.EntryIdentity, r.PeerInstallID: r.PeerIdentity}
	rebind := func(uuid, id string) {
		must23(t, RevokeAgentIdentity(uuid))
		tok, _, e := IssueAgentEnrollment(uuid, true)
		must23(t, e)
		sec, e := RedeemAgentEnrollment(id, tok)
		must23(t, e)
		pins[id] = wgHash(agentHash(sec))
	}
	if role != "peer" {
		rebind(r.EntryUUID, r.EntryInstallID)
	}
	if role != "entry" {
		rebind(r.PeerUUID, r.PeerInstallID)
	}
	approved := false
	prev := forwardSendFn
	defer func() { forwardSendFn = prev }()
	forwardSendFn = func(_ context.Context, id, pin, action string, arg any) (json.RawMessage, error) {
		if action != "wg-forward-stop" && action != "wg-forward-remove" {
			t.Fatal("unexpected setup")
		}
		if pin != pins[id] {
			return nil, ErrAgentIdentity
		}
		if !approved && (id == r.EntryInstallID && role != "peer" || id == r.PeerInstallID && role != "entry") {
			t.Fatal("new binding used before confirmation")
		}
		p := arg.(wgrelay.Payload)
		return json.Marshal(wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Phase: "removed"})
	}
	tick := func() {
		var row database.PortForward
		must23(t, db.First(&row).Error)
		runForward(context.Background(), row)
	}
	tick()
	if reboot {
		forgetForwardStops(r.ID)
		forwardHealth.Delete(r.ID)
	}
	list, e := ForwardList()
	must23(t, e)
	if len(list) != 1 || list[0].Healthy || list[0].CleanupConfirmation == "" {
		t.Fatal("lost cleanup approval")
	}
	must23(t, ConfirmForwardCleanup(r.ID, list[0].CleanupConfirmation))
	approved = true
	tick()
	if PortForwardNodeInUse(r.EntryUUID) {
		t.Fatal("cleanup stuck after explicit rebind")
	}
}
