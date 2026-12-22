package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

type ForwardRecoveryRequest struct {
	EntryUUID    string `json:"entry_uuid"`
	PeerUUID     string `json:"peer_uuid"`
	EntryPort    int    `json:"entry_port"`
	ID           string `json:"id,omitempty"`
	Confirmation string `json:"confirmation,omitempty"`
}

type ForwardRecoveryCandidate struct {
	ID           string `json:"id"`
	Entry        bool   `json:"entry"`
	Peer         bool   `json:"peer"`
	Confirmation string `json:"confirmation"`
}

type recoveryEndpoint struct {
	UUID, Install, Pin, Role, IP string
}

var errForwardRecovery = errors.New("线路或 Agent 状态已变化，请重新检查 WG 残留")

func recoveryEndpoints(ctx context.Context, req ForwardRecoveryRequest) ([2]recoveryEndpoint, error) {
	ends := [2]recoveryEndpoint{{UUID: req.EntryUUID, Role: "entry"}, {UUID: req.PeerUUID, Role: "landing"}}
	db := database.DB.WithContext(ctx)
	for i := range ends {
		e := &ends[i]
		var node database.NodePool
		if e.UUID == "" || db.Where("uuid = ? AND routing_type = ?", e.UUID, i+1).First(&node).Error != nil {
			return ends, errForwardRecovery
		}
		pin, err := wgDefault.identityState(db, node, false)
		if err != nil || node.InstallID == "" || !forwardReadyCheckFn(node.InstallID, pin) {
			return ends, errors.New("请确认前置和落地 Agent 均已绑定并在线")
		}
		e.Install, e.Pin, e.IP = node.InstallID, pin, node.IPV4
	}
	if ends[0].Install == ends[1].Install {
		return ends, errForwardRecovery
	}
	return ends, nil
}

// Include disabled and removing rows. An unknown database state is never
// evidence that an agent record is abandoned.
func knownForwardIDs(ctx context.Context) (map[string]bool, error) {
	db := database.DB.WithContext(ctx)
	known := map[string]bool{}
	for _, model := range []any{&database.PortForward{}, &database.WGPair{}} {
		var ids []string
		if db.Model(model).Pluck("id", &ids).Error != nil {
			return nil, errForwardRecovery
		}
		for _, id := range ids {
			known[id] = true
		}
	}
	return known, nil
}

// An inspection is scoped to two explicitly selected bound agents and one TCP
// port. Only an explicit second request can retire a specific missing ID.
func RecoverForward(ctx context.Context, req ForwardRecoveryRequest) ([]ForwardRecoveryCandidate, error) {
	if req.EntryPort < 1 || req.EntryPort > 65535 || (req.ID == "") != (req.Confirmation == "") {
		return nil, errForwardRecovery
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ends, err := recoveryEndpoints(ctx, req)
	if err != nil {
		return nil, err
	}
	type pair [2]wgrelay.ForwardRecord
	found := map[string]pair{}
	for i, e := range ends {
		raw, err := sendBoundCommand(ctx, e.Install, e.Pin, "wg-forward-inspect", wgrelay.ForwardRecord{EntryPort: req.EntryPort, Role: e.Role})
		var reports []wgrelay.ForwardRecord
		if err != nil || json.Unmarshal(raw, &reports) != nil || reports == nil {
			return nil, errors.New("检查失败，请确认两端 Agent 已升级并支持 WG 残留检查")
		}
		for _, rec := range reports {
			if _, err := hex.DecodeString(rec.PairID); err != nil || len(rec.PairID) != 32 || rec.Role != e.Role || rec.EntryPort != req.EntryPort || len(rec.Fingerprint) != 64 {
				return nil, errForwardRecovery
			}
			p := found[rec.PairID]
			if p[i].PairID != "" {
				return nil, errForwardRecovery
			}
			p[i] = rec
			found[rec.PairID] = p
		}
	}
	known, err := knownForwardIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := []ForwardRecoveryCandidate{}
	for id, p := range found {
		// Multiple entries can share a landing and the same TCP port. Never
		// offer an unrelated landing record. A matching entry tombstone
		// proves ownership even after a partial cleanup or IP change.
		if known[id] || (p[0].PairID == "" && (p[1].PeerEndpoint == "" || p[1].PeerEndpoint != ends[0].IP)) {
			continue
		}
		entry := p[0].PairID != "" && !p[0].Removed
		peer := p[1].PairID != "" && !p[1].Removed
		if !entry && !peer {
			continue
		}
		raw, _ := json.Marshal(struct {
			Ends    [2]recoveryEndpoint
			Records pair
		}{ends, p})
		item := ForwardRecoveryCandidate{ID: id, Entry: entry, Peer: peer, Confirmation: wgHash(string(raw))}
		if req.ID == "" {
			out = append(out, item)
			continue
		}
		if id != req.ID || item.Confirmation != req.Confirmation {
			continue
		}
		// Stop the entry first. If the other side fails, a rescan will expose
		// just the remaining record and require a new confirmation.
		for i, e := range ends {
			rec := p[i]
			if rec.PairID == "" || rec.Removed {
				continue
			}
			current, err := recoveryEndpoints(ctx, req)
			if err != nil || current != ends {
				return nil, errForwardRecovery
			}
			ids, err := knownForwardIDs(ctx)
			if err != nil || ids[id] {
				return nil, errForwardRecovery
			}
			data, err := sendBoundCommand(ctx, e.Install, e.Pin, "wg-forward-retire", rec)
			var status wgrelay.Status
			if err != nil || json.Unmarshal(data, &status) != nil || status.PairID != id || status.Revision != rec.Revision || status.Role != e.Role || status.Phase != "removed" || status.ProxyListening {
				return nil, errors.New("未确认全部清理结果，请重新检查剩余记录")
			}
		}
		select {
		case forwardWakeCh <- struct{}{}:
		default:
		}
		return out, nil
	}
	if req.ID != "" {
		return nil, errForwardRecovery
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
