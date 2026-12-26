package wgrelay

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreIsolatesBrokenRecordOnSharedExit(t *testing.T) {
	for _, ext := range []string{".key", ".json"} {
		t.Run(ext, func(t *testing.T) { testBrokenSibling(t, ext) })
	}
}
func testBrokenSibling(t *testing.T, ext string) {
	dir := t.TempDir()
	f := &fakeRunner{}
	m := newManager(dir, f)
	ctx := context.Background()

	randPub := func() string {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}

	goodID := "0123456789abcdef0123456789abcde1"
	badID := "0123456789abcdef0123456789abcde2"

	seedRoute := func(id, local, peer, endpoint string, listenPort int) {
		t.Helper()
		p := Payload{
			Topology:      TransparentTopology,
			PairID:        id,
			Revision:      1,
			Role:          "landing",
			LocalAddress:  local,
			PeerAddress:   peer,
			ListenPort:    listenPort,
			PeerPort:      listenPort,
			PeerEndpoint:  endpoint,
			PeerPublicKey: randPub(),
			EntryPort:     18000 + listenPort%1000,
			TargetPort:    443,
		}
		raw, _ := json.Marshal(p)
		if _, err := m.Execute(ctx, "wg-prepare", raw); err != nil {
			t.Fatalf("wg-prepare(%s): %v", id, err)
		}
		if _, err := m.Execute(ctx, "wg-configure", raw); err != nil {
			t.Fatalf("wg-configure(%s): %v", id, err)
		}
	}

	seedRoute(goodID, "10.210.0.2/32", "10.210.0.1/32", "198.51.100.1", 51821)
	seedRoute(badID, "10.210.0.4/32", "10.210.0.3/32", "198.51.100.2", 51822)

	// Corrupt only the bad route's state to simulate corruption on a shared exit.
	if err := os.WriteFile(filepath.Join(dir, badID+ext), []byte("corrupt-key-data"), 0600); err != nil {
		t.Fatal(err)
	}

	reopened := newManager(dir, &fakeRunner{})
	if err := reopened.load(); err != nil {
		t.Fatal(err)
	}
	if err := reopened.restore(); err != nil {
		t.Fatalf("restore must isolate single broken record instead of failing shared exit manager: %v", err)
	}
	defer reopened.Close()

	if ext == ".json" {
		raw, _ := json.Marshal(Payload{PairID: badID, Revision: 2})
		for _, action := range []string{"wg-status", "wg-remove"} {
			if _, err := reopened.Execute(ctx, action, raw); err == nil {
				t.Fatal("corrupt record must not be treated as absent")
			}
		}
		b, err := os.ReadFile(filepath.Join(dir, badID+ext))
		if err != nil || string(b) != "corrupt-key-data" {
			t.Fatal("corrupt state overwritten")
		}
	} else if reopened.records[badID].Phase != "failed" {
		t.Fatalf("expected broken record marked failed, got %q", reopened.records[badID].Phase)
	}
	if reopened.records[goodID].Phase != "configured" {
		t.Fatalf("expected healthy sibling record restored to configured, got %q", reopened.records[goodID].Phase)
	}
}
