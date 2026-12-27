package service

import (
	"strings"
	"testing"

	"wirearc/internal/agent/links"
	"wirearc/internal/agent/singbox"
)

func TestAuditProtocolEndpoints(t *testing.T) {
	localLog(t)
	const id = "11111111-1111-4111-8111-111111111111"
	cfg := singbox.DefaultProtocolConfig()
	for _, proto := range singbox.AllProtocols {
		cfg.SetEnabled(proto, true)
	}
	cfg.SS.Port, cfg.SS.Password = 8443, "+/0123456789abcdefghig=="
	cfg.TUIC.Port, cfg.TUIC.Password, cfg.TUIC.UUID = 8443, "fixture", id
	cfg.Reality.Port, cfg.Reality.UUID, cfg.Reality.PublicKey, cfg.Reality.ShortID = 8443, id, strings.Repeat("A", 43), "0123456789abcdef"
	cfg.HY2.Port, cfg.HY2.Password = 8443, "fixture"
	cfg.Socks5.Port, cfg.Socks5.Username, cfg.Socks5.Password = 8443, "fixture", "fixture"
	cfg.Trojan.Port, cfg.Trojan.Password = 8443, "fixture"
	cfg.AnyTLS.Port, cfg.AnyTLS.Password = 8443, id
	cfg.VMess.UUID = id
	cfg.VMess.TCPPort, cfg.VMess.WSPort, cfg.VMess.HTTPPort, cfg.VMess.QUICPort, cfg.VMess.WSTPort, cfg.VMess.HUTPort = 8443, 8443, 8443, 8443, 8443, 8443
	cfg.VlessTLS.UUID, cfg.VlessTLS.WSTPort, cfg.VlessTLS.HUTPort = id, 8443, 8443
	cfg.TrojanTLS.Password, cfg.TrojanTLS.WSTPort, cfg.TrojanTLS.HUTPort = "fixture", 8443, 8443
	for _, host := range []string{"198.51.100.10", "2001:db8::c", "edge.example.org"} {
		generated := links.NewGenerator(host, "审计 + test", cfg).GenerateAllMap()
		for _, proto := range singbox.AllProtocols {
			t.Run(host+"/"+proto, func(t *testing.T) {
				link := generated[proto]
				if link == "" {
					t.Fatal("missing generated link")
				}
				if reported, port, ok := inspectReportedLink(link, "", ""); !ok || reported != link || port != 8443 {
					t.Fatal("Agent-generated endpoint rejected or changed during reporting")
				}
				n := ParseLinkToClashNode(link, "")
				if n == nil {
					t.Fatal("missing parsed node")
				}
				if bareHost(n.Server) != host || n.Port != 8443 {
					t.Errorf("parsed endpoint %s %d", n.Server, n.Port)
				}
			})
		}
	}
}
