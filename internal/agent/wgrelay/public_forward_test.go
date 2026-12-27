package wgrelay

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
)

func TestPublicForwardsRevisionFencingAndValidation(t *testing.T) {
	var pf PublicForwards
	defer pf.Close()

	// Reject private/loopback destinations before opening any listener.
	for _, bad := range []Payload{
		{PairID: "0123456789abcdef", Revision: 1, EntryPort: 28443, TargetPort: 443, PeerEndpoint: "127.0.0.1"},
		{PairID: "0123456789abcdef", Revision: 1, EntryPort: 28443, TargetPort: 443, PeerEndpoint: "10.0.0.1"},
		{PairID: "0123456789abcdef", Revision: 1, EntryPort: 28443, TargetPort: 443, PeerEndpoint: "192.168.1.5"},
	} {
		raw, _ := json.Marshal(bad)
		if _, err := pf.Apply(context.Background(), raw, false); err == nil {
			t.Fatalf("expected private/loopback destination %s to be rejected", bad.PeerEndpoint)
		}
	}

	// Seed an active public route at revision 5 directly to test revision fencing deterministically
	// without requiring external public internet reachability in unit tests.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	p5 := Payload{PairID: "0123456789abcdef", Revision: 5, EntryPort: port, TargetPort: 443, PeerEndpoint: "198.51.100.10"}
	pf.routes = map[string]publicRoute{
		p5.PairID: {config: p5, proxy: startProxy(l, func(ctx context.Context) (net.Conn, error) { return nil, errors.New("unused") })},
	}
	if !pf.HasLiveRoutes() {
		t.Fatal("live route not detected")
	}

	// Stale remove (rev 4 < 5) must be rejected and leave listener alive.
	staleStop, _ := json.Marshal(Payload{PairID: p5.PairID, Revision: 4})
	if _, err := pf.Apply(context.Background(), staleStop, true); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision for stale stop, got %v", err)
	}
	if _, ok := pf.routes[p5.PairID]; !ok {
		t.Fatal("stale stop deleted active public forward")
	}

	// Same-revision config conflict must be rejected.
	conflict, _ := json.Marshal(Payload{PairID: p5.PairID, Revision: 5, EntryPort: port, TargetPort: 8443, PeerEndpoint: "198.51.100.10"})
	if _, err := pf.Apply(context.Background(), conflict, false); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("expected ErrRevisionConflict, got %v", err)
	}

	// Valid remove at rev 6 stops listener and records tombstone.
	validStop, _ := json.Marshal(Payload{PairID: p5.PairID, Revision: 6})
	st, err := pf.Apply(context.Background(), validStop, true)
	if err != nil || st.Phase != "removed" {
		t.Fatalf("expected clean removal at rev 6, got st=%+v err=%v", st, err)
	}
	if _, ok := pf.routes[p5.PairID]; ok || pf.HasLiveRoutes() {
		t.Fatal("route still present after removal")
	}

	// Stale apply at rev 6 (equal to tombstone) or rev 5 must be rejected.
	for _, rev := range []uint64{5, 6} {
		raw, _ := json.Marshal(Payload{PairID: p5.PairID, Revision: rev, EntryPort: port, TargetPort: 443, PeerEndpoint: "198.51.100.10"})
		if _, err := pf.Apply(context.Background(), raw, false); !errors.Is(err, ErrStaleRevision) {
			t.Fatalf("expected ErrStaleRevision for rev %d after tombstone rev 6, got %v", rev, err)
		}
	}
}
