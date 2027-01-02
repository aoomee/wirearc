package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
)

type ForwardRecoveryRequest struct {
	EntryUUID    string `json:"entry_uuid,omitempty"`
	PeerUUID     string `json:"peer_uuid,omitempty"`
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

type ForwardRecoveryScanItem struct {
	EntryUUID    string `json:"entry_uuid,omitempty"`
	EntryName    string `json:"entry_name,omitempty"`
	PeerUUID     string `json:"peer_uuid,omitempty"`
	PeerName     string `json:"peer_name,omitempty"`
	EntryPort    int    `json:"entry_port"`
	ID           string `json:"id"`
	Entry        bool   `json:"entry"`
	Peer         bool   `json:"peer"`
	Confirmation string `json:"confirmation"`
}

type ForwardRecoveryScanResult struct {
	Records []ForwardRecoveryScanItem `json:"records"`
	Scanned int                       `json:"scanned"`
	Skipped []string                  `json:"skipped,omitempty"`
}

type recoveryEndpoint struct {
	UUID, Install, Pin, Role, IP string
}

var errForwardRecovery = errors.New("线路或 Agent 状态已变化，请重新检查 WG 残留")

func recoveryConfirmation(ends [2]recoveryEndpoint, recs [2]wgrelay.ForwardRecord) string {
	raw, _ := json.Marshal(struct {
		Ends    [2]recoveryEndpoint
		Records [2]wgrelay.ForwardRecord
	}{ends, recs})
	return wgHash(string(raw))
}

func resolveRecoveryEndpoint(ctx context.Context, uuid string, role string) (recoveryEndpoint, error) {
	e := recoveryEndpoint{UUID: uuid, Role: role}
	db := database.DB.WithContext(ctx)
	var node database.NodePool
	if e.UUID == "" || db.Where("uuid = ? AND routing_type IN ?", e.UUID, []int{1, 2}).First(&node).Error != nil {
		return e, errForwardRecovery
	}
	pin, err := wgDefault.identityState(db, node, false)
	if err != nil || node.InstallID == "" || !forwardReadyCheckFn(node.InstallID, pin) {
		return e, errors.New("请确认前置和落地 Agent 均已绑定并在线")
	}
	e.Install, e.Pin, e.IP = node.InstallID, pin, node.IPV4
	return e, nil
}

func recoveryEndpoints(ctx context.Context, req ForwardRecoveryRequest) ([2]recoveryEndpoint, error) {
	var ends [2]recoveryEndpoint
	singleSideRetire := req.ID != "" && ((req.EntryUUID != "") != (req.PeerUUID != ""))
	if req.EntryUUID == "" && req.PeerUUID == "" {
		return ends, errForwardRecovery
	}
	roles := [2]string{"entry", "landing"}
	for i, uuid := range [2]string{req.EntryUUID, req.PeerUUID} {
		if uuid == "" {
			if !singleSideRetire {
				return ends, errForwardRecovery
			}
			continue
		}
		e, err := resolveRecoveryEndpoint(ctx, uuid, roles[i])
		if err != nil {
			return ends, err
		}
		ends[i] = e
	}
	if ends[0].Install != "" && ends[0].Install == ends[1].Install {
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

func validRecoveryRecord(rec wgrelay.ForwardRecord, role string, expectedPort int) bool {
	if _, err := hex.DecodeString(rec.PairID); err != nil || len(rec.PairID) != 32 || rec.Role != role || len(rec.Fingerprint) != 64 {
		return false
	}
	if rec.EntryPort < 1 || rec.EntryPort > 65535 {
		return false
	}
	if expectedPort > 0 && rec.EntryPort != expectedPort {
		return false
	}
	return true
}

// ScanForwardResiduals performs a read-only scan across all bound, online
// entry and landing agents to discover orphaned transparent WG forwards that
// are no longer tracked in the panel database. Retiring any discovered item
// still requires an explicit confirmed RecoverForward call.
func ScanForwardResiduals(ctx context.Context) (ForwardRecoveryScanResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	db := database.DB.WithContext(ctx)
	var allNodes []database.NodePool
	if err := db.Where("routing_type IN ?", []int{1, 2}).Order("routing_type ASC, name ASC, uuid ASC").Find(&allNodes).Error; err != nil {
		return ForwardRecoveryScanResult{}, errForwardRecovery
	}
	known, err := knownForwardIDs(ctx)
	if err != nil {
		return ForwardRecoveryScanResult{}, err
	}

	type scannedNode struct {
		node    database.NodePool
		install string
		pin     string
	}
	var active []scannedNode
	var skipped []string
	nodeNames := map[string]string{}
	for _, n := range allNodes {
		label := n.Name
		if label == "" {
			label = n.UUID
		}
		nodeNames[n.UUID] = label
		pin, err := wgDefault.identityState(db, n, false)
		if err != nil || n.InstallID == "" || !forwardReadyCheckFn(n.InstallID, pin) {
			skipped = append(skipped, label+"（离线或未绑定）")
			continue
		}
		active = append(active, scannedNode{node: n, install: n.InstallID, pin: pin})
	}

	type nodeReport struct {
		sn      scannedNode
		ends    [2]recoveryEndpoint
		records [2][]wgrelay.ForwardRecord
		err     error
	}
	reports := make([]nodeReport, len(active))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	roles := [2]string{"entry", "landing"}
	for i, sn := range active {
		wg.Add(1)
		go func(i int, sn scannedNode) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rep := nodeReport{sn: sn}
			for idx, role := range roles {
				end := recoveryEndpoint{UUID: sn.node.UUID, Install: sn.install, Pin: sn.pin, Role: role, IP: sn.node.IPV4}
				raw, err := sendBoundCommand(ctx, end.Install, end.Pin, "wg-forward-inspect", wgrelay.ForwardRecord{EntryPort: 0, Role: role})
				var recs []wgrelay.ForwardRecord
				if err != nil || json.Unmarshal(raw, &recs) != nil || recs == nil {
					rep.err = errors.New("检查失败或 Agent 需升级")
					reports[i] = rep
					return
				}
				for _, rec := range recs {
					if !validRecoveryRecord(rec, role, 0) {
						rep.err = errForwardRecovery
						reports[i] = rep
						return
					}
				}
				rep.ends[idx] = end
				rep.records[idx] = recs
			}
			reports[i] = rep
		}(i, sn)
	}
	wg.Wait()

	// Track uniquely identifiable endpoints by IP for single-side orphan matching.
	byIP := [2]map[string][]recoveryEndpoint{{}, {}}
	type foundPair struct {
		port    int
		ends    [2]recoveryEndpoint
		recs    [2]wgrelay.ForwardRecord
		invalid bool
	}
	found := map[string]*foundPair{}
	scanned := 0
	for _, rep := range reports {
		label := nodeNames[rep.sn.node.UUID]
		if rep.err != nil {
			skipped = append(skipped, label+"（"+rep.err.Error()+"）")
			continue
		}
		scanned++
		for idx := 0; idx < 2; idx++ {
			end := rep.ends[idx]
			if end.IP != "" {
				byIP[idx][end.IP] = append(byIP[idx][end.IP], end)
			}
			for _, rec := range rep.records[idx] {
				if known[rec.PairID] {
					continue
				}
				fp := found[rec.PairID]
				if fp == nil {
					fp = &foundPair{port: rec.EntryPort}
					found[rec.PairID] = fp
				}
				if fp.port != rec.EntryPort || fp.recs[idx].PairID != "" {
					fp.invalid = true
					continue
				}
				fp.ends[idx] = end
				fp.recs[idx] = rec
			}
		}
	}

	out := []ForwardRecoveryScanItem{}
	for id, fp := range found {
		if fp.invalid {
			continue
		}
		entryAlive := fp.recs[0].PairID != "" && !fp.recs[0].Removed
		peerAlive := fp.recs[1].PairID != "" && !fp.recs[1].Removed
		if !entryAlive && !peerAlive {
			continue
		}
		// Attach a uniquely matched partner endpoint when only one side still holds a record,
		// so confirmation matches the dual-endpoint RecoverForward contract cleanly.
		if fp.ends[0].UUID == "" && fp.recs[1].PeerEndpoint != "" {
			if candidates := byIP[0][fp.recs[1].PeerEndpoint]; len(candidates) == 1 && candidates[0].Install != fp.ends[1].Install {
				fp.ends[0] = candidates[0]
			}
		}
		if fp.ends[1].UUID == "" && fp.recs[0].PeerEndpoint != "" {
			if candidates := byIP[1][fp.recs[0].PeerEndpoint]; len(candidates) == 1 && candidates[0].Install != fp.ends[0].Install {
				fp.ends[1] = candidates[0]
			}
		}
		out = append(out, ForwardRecoveryScanItem{
			EntryUUID:    fp.ends[0].UUID,
			EntryName:    nodeNames[fp.ends[0].UUID],
			PeerUUID:     fp.ends[1].UUID,
			PeerName:     nodeNames[fp.ends[1].UUID],
			EntryPort:    fp.port,
			ID:           id,
			Entry:        entryAlive,
			Peer:         peerAlive,
			Confirmation: recoveryConfirmation(fp.ends, fp.recs),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EntryPort != out[j].EntryPort {
			return out[i].EntryPort < out[j].EntryPort
		}
		return out[i].ID < out[j].ID
	})
	sort.Strings(skipped)
	return ForwardRecoveryScanResult{
		Records: out,
		Scanned: scanned,
		Skipped: skipped,
	}, nil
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
		if e.UUID == "" {
			continue
		}
		raw, err := sendBoundCommand(ctx, e.Install, e.Pin, "wg-forward-inspect", wgrelay.ForwardRecord{EntryPort: req.EntryPort, Role: e.Role})
		var reports []wgrelay.ForwardRecord
		if err != nil || json.Unmarshal(raw, &reports) != nil || reports == nil {
			return nil, errors.New("检查失败，请确认两端 Agent 已升级并支持 WG 残留检查")
		}
		for _, rec := range reports {
			if !validRecoveryRecord(rec, e.Role, req.EntryPort) {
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
		if known[id] || (ends[0].UUID != "" && p[0].PairID == "" && (p[1].PeerEndpoint == "" || p[1].PeerEndpoint != ends[0].IP)) {
			continue
		}
		entry := p[0].PairID != "" && !p[0].Removed
		peer := p[1].PairID != "" && !p[1].Removed
		if !entry && !peer {
			continue
		}
		item := ForwardRecoveryCandidate{ID: id, Entry: entry, Peer: peer, Confirmation: recoveryConfirmation(ends, p)}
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
			if e.UUID == "" || rec.PairID == "" || rec.Removed {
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
