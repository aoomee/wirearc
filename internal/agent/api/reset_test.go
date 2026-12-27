package api

import (
	"slices"
	"testing"

	"wirearc/internal/agent/singbox"
)

func TestResetCredentialsWithDisabledAndDraftProtocols(t *testing.T) {
	pc := &singbox.ProtocolConfig{}
	pc.SetEnabled("socks5", true)
	pc.Socks5.Password = "before"
	pc.Trojan.Password = "disabled"
	for _, batch := range [][]string{nil, {"trojan"}, {"socks5", "invalid"}} {
		if _, err := ResetCredentials(pc, batch); err == nil || pc.Socks5.Password != "before" || pc.Trojan.Password != "disabled" {
			t.Fatalf("invalid batch %v changed credentials or returned success", batch)
		}
	}
	got, err := ResetCredentials(pc, []string{"trojan", "socks5", "ss", "socks5"})
	if err != nil || !slices.Equal(got, []string{"socks5"}) {
		t.Fatalf("rotated %v: %v", got, err)
	}
	if pc.Socks5.Password == "" || pc.Socks5.Password == "before" || pc.Trojan.Password != "disabled" || pc.SS.Password != "" {
		t.Fatal("reset did not isolate deployed credentials")
	}
}
