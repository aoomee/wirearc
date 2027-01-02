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

func TestForwardRecoveryInspectAllPortsReadOnly(t *testing.T) {
	f := &fakeRunner{}
	m := newManager(t.TempDir(), f)
	ctx := context.Background()
	p1 := testPayload()
	p1.PairID = strings.Repeat("a", 32)
	p1.Topology = TransparentTopology
	p1.EntryPort = 18443
	if _, err := m.Execute(ctx, "wg-prepare", payload(p1)); err != nil {
		t.Fatal(err)
	}
	p2 := testPayload()
	p2.PairID = strings.Repeat("b", 32)
	p2.Topology = TransparentTopology
	p2.LocalAddress = "10.202.0.5/32"
	p2.PeerAddress = "10.202.0.6/32"
	p2.ListenPort = 51831
	p2.EntryPort = 18444
	if _, err := m.Execute(ctx, "wg-prepare", payload(p2)); err != nil {
		t.Fatal(err)
	}
	// Non-transparent topology must still be excluded during all-port scan.
	other := *m.records[p1.PairID]
	other.Config.PairID = strings.Repeat("c", 32)
	other.Config.Topology = "reality_ss_v2"
	m.records[other.Config.PairID] = &other

	raw, _ := json.Marshal(ForwardRecord{EntryPort: 0, Role: p1.Role})
	data, err := RecoverForward(ctx, m, "", "inspect", raw)
	if err != nil {
		t.Fatalf("all-port inspect failed: %v", err)
	}
	var reports []ForwardRecord
	if err := json.Unmarshal(data, &reports); err != nil || len(reports) != 2 {
		t.Fatalf("expected 2 transparent records, got %d (%v)", len(reports), err)
	}
	// Retire must still reject port 0.
	if _, err := RecoverForward(ctx, m, "", "retire", raw); err == nil {
		t.Fatal("retire must reject EntryPort=0")
	}
}
