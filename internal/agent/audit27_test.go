package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"wirearc/internal/agent/wgrelay"
)

func TestAudit27TunnelYAMLAndSafeCloudflaredInstall(t *testing.T) {
	yml := renderTunnelConfigYAML("tun-1\ningress:\n  - service: ssh://127.0.0.1:22", "/etc/wirearc-tunnel/credentials.json", []tunnelRoutePayload{
		{Hostname: "a.example.com\n  - service: tcp://127.0.0.1:22", Service: "http://127.0.0.1:8080"},
	})
	var parsed struct {
		Tunnel  string `yaml:"tunnel"`
		Ingress []struct {
			Hostname string `yaml:"hostname"`
			Service  string `yaml:"service"`
		} `yaml:"ingress"`
	}
	if err := yaml.Unmarshal([]byte(yml), &parsed); err != nil {
		t.Fatalf("rendered tunnel YAML invalid: %v\n%s", err, yml)
	}
	if len(parsed.Ingress) != 2 || parsed.Ingress[0].Service != "http://127.0.0.1:8080" || parsed.Ingress[1].Service != "http_status:404" {
		t.Fatalf("YAML injection altered ingress rules: %+v\n%s", parsed.Ingress, yml)
	}

	cmd := installCloudflaredCommand()
	if strings.Contains(cmd, "/tmp/cloudflared.wirearc") {
		t.Fatalf("installCloudflaredCommand still uses predictable /tmp path:\n%s", cmd)
	}
	if !strings.Contains(cmd, "mktemp -d") || !strings.Contains(cmd, "chmod 700") {
		t.Fatalf("installCloudflaredCommand must stage in a 0700 mktemp directory:\n%s", cmd)
	}
}

func TestAudit27PublicForwardsRejectsSpecialUseIPv4(t *testing.T) {
	var pf wgrelay.PublicForwards
	for _, endpoint := range []string{"100.64.0.1", "198.18.0.1", "240.0.0.1", "127.0.0.1", "10.0.0.1"} {
		raw, _ := json.Marshal(wgrelay.Payload{
			PairID:       "0123456789abcdef",
			Revision:     1,
			EntryPort:    20001,
			PeerEndpoint: endpoint,
			TargetPort:   443,
		})
		if _, err := pf.Apply(context.Background(), raw, false); err == nil {
			t.Fatalf("expected special-use IPv4 %s to be rejected", endpoint)
		}
	}
}
