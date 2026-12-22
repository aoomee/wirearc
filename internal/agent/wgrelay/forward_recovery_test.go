package wgrelay

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestForwardRecoveryOnlyExactTransparentRecord(t *testing.T) {
	f := &fakeRunner{}
	m := newManager(t.TempDir(), f)
	ctx := context.Background()
	p := testPayload()
	p.PairID = strings.Repeat("1", 32)
	p.Topology = TransparentTopology
	if _, err := m.Execute(ctx, "wg-prepare", payload(p)); err != nil {
		t.Fatal(err)
	}
	call := func(action string, q ForwardRecord) (json.RawMessage, error) {
		raw, _ := json.Marshal(q)
		return RecoverForward(ctx, m, "", action, raw)
	}
	q := ForwardRecord{EntryPort: p.EntryPort, Role: p.Role}
	original := m.records[p.PairID]
	for i, topology := range []string{"reality_ss_v2", ""} {
		other := *original
		other.Config.PairID = strings.Repeat([]string{"2", "3"}[i], 32)
		other.Config.Topology = topology
		m.records[other.Config.PairID] = &other
	}
	f.calls = nil
	data, err := call("inspect", q)
	var reports []ForwardRecord
	if err != nil || json.Unmarshal(data, &reports) != nil || len(reports) != 1 || reports[0].PairID != p.PairID || strings.Contains(string(data), original.Token) || strings.Contains(string(data), original.PublicKey) {
		t.Fatal("inspection leaked or crossed topology", err)
	}
	q = reports[0]
	original.Config.Revision++
	if _, err = call("retire", q); err == nil {
		t.Fatal("stale revision accepted")
	}
	original.Config.Revision--
	original.Config.Topology = "reality_ss_v2"
	if _, err = call("retire", q); err == nil || len(f.calls) != 0 {
		t.Fatal("wrong topology touched host")
	}
	original.Config.Topology = TransparentTopology
	if _, err = call("retire", q); err != nil || original.Phase != "removed" {
		t.Fatal("stop failed", err)
	}
	if _, err = call("retire", q); err == nil {
		t.Fatal("replayed confirmation")
	}
}
