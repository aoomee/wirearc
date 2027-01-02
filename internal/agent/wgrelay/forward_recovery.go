package wgrelay

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
)

// ForwardRecord exposes only the fields needed to identify and fence a
// transparent forward. Its ownership token and key material stay on the agent.
type ForwardRecord struct {
	PairID       string `json:"pair_id"`
	Role         string `json:"role"`
	EntryPort    int    `json:"entry_port"`
	Revision     uint64 `json:"revision"`
	PeerEndpoint string `json:"peer_endpoint,omitempty"`
	Removed      bool   `json:"removed,omitempty"`
	Fingerprint  string `json:"fingerprint"`
}

func recoveryRecord(r *record) (ForwardRecord, bool) {
	if r == nil || r.Config.Topology != TransparentTopology || len(r.Config.PairID) != 32 || !pairPattern.MatchString(r.Config.PairID) {
		return ForwardRecord{}, false
	}
	raw, _ := json.Marshal(r)
	p := r.Config
	return ForwardRecord{
		PairID: p.PairID, Role: p.Role, EntryPort: p.EntryPort, Revision: p.Revision,
		PeerEndpoint: p.PeerEndpoint, Removed: r.Phase == "removed", Fingerprint: fmt.Sprintf("%x", sha256.Sum256(raw)),
	}, true
}

// RecoverForward never renews a lease. On a cold agent, take the same exclusive
// state lock but do not replay any kernel configuration just to inspect it.
func RecoverForward(ctx context.Context, m *Manager, dir, action string, raw json.RawMessage) (json.RawMessage, error) {
	var query ForwardRecord
	if json.Unmarshal(raw, &query) != nil || query.EntryPort < 0 || query.EntryPort > 65535 || (query.Role != "entry" && query.Role != "landing") {
		return nil, errors.New("invalid forwarding query")
	}
	if action != "inspect" && query.EntryPort < 1 {
		return nil, errors.New("invalid forwarding query")
	}
	if m == nil {
		var err error
		m, err = openManager(dir, false)
		if err != nil {
			return nil, err
		}
		defer m.Close()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch action {
	case "inspect":
		// Unknown ownership cannot establish the absence of a route.
		if len(m.invalid) > 0 {
			return nil, stateError("incomplete inventory")
		}
		matches := []ForwardRecord{}
		for _, r := range m.records {
			if r.Config.Role != query.Role || (query.EntryPort > 0 && r.Config.EntryPort != query.EntryPort) {
				continue
			}
			if info, ok := recoveryRecord(r); ok {
				matches = append(matches, info)
			}
		}
		return json.Marshal(matches)
	case "retire":
		r := m.records[query.PairID]
		info, ok := recoveryRecord(r)
		if !ok || info.Removed || info != query {
			return nil, ErrRevisionConflict
		}
		return m.remove(ctx, Payload{PairID: info.PairID, Revision: info.Revision}, r)
	default:
		return nil, errors.New("unknown forward recovery action")
	}
}
