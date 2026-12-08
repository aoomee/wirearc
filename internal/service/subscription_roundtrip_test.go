package service

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"wirearc/internal/agent/links"
	"wirearc/internal/agent/singbox"
	"wirearc/internal/database"
)

func TestExportShadowsocksIPv6AndCredentials(t *testing.T) {
	const host = "2001:db8::17"
	const password = "sample+key?token"
	const name = "HK+01"
	p := map[string]interface{}{"type": "ss", "server": host, "port": 8388, "cipher": "aes-128-gcm", "password": password}
	link := convertClashProxyToLink(p, name)
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != net.JoinHostPort(host, "8388") {
		t.Errorf("incorrect IPv6 authority %q", u.Host)
	}
	node := ParseLinkToClashNode(link, "")
	if node == nil || node.Server != host || node.Port != 8388 || node.Password != password || node.Name != name {
		t.Errorf("IPv6 export did not round-trip")
	}

	for _, auth := range []string{
		"aes-128-gcm:sample+key%3Ftoken",
		url.PathEscape(base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:" + password))),
	} {
		n := ParseLinkToClashNode("ss://"+auth+"@[2001:db8::17]:8388#HK+01", "")
		if n == nil || n.Server != host || n.Password != password || n.Name != name {
			t.Error("userinfo, IPv6 host or label changed in URI conversion")
		}
	}
}

func TestExportSSLegacyUserInfo(t *testing.T) {
	const creds = "aes-128-gcm:demo+%2F"
	for _, userInfo := range []string{creds, base64.StdEncoding.EncodeToString([]byte(creds))} {
		payload := base64.StdEncoding.EncodeToString([]byte(userInfo + "@relay.example.org:8388"))
		node := ParseLinkToClashNode("ss://"+payload+"#HK%2B1", "")
		if node == nil || node.Password != "demo+%2F" || node.Name != "HK+1" {
			t.Error("legacy credentials or display name changed")
		}
	}
}

func TestExportSS2022AgentAndAirport(t *testing.T) {
	const method = "2022-blake3-aes-128-gcm"
	const psk = "+/0123456789abcdefghig=="
	const name = "HK + IPv6"
	const host = "2001:db8::7"
	cfg := &singbox.ProtocolConfig{SS: singbox.SSConfig{Port: 8443, Method: method, Password: psk}}
	cfg.SetEnabled(singbox.ProtoSS, true)
	agentLinks := links.NewGenerator(host, name, cfg).GenerateAllMap()
	airportLink := convertClashProxyToLink(map[string]interface{}{"type": "ss", "server": host, "port": 8443, "cipher": method, "password": psk}, name)
	for _, link := range []string{agentLinks[singbox.ProtoSS], airportLink} {
		u, err := url.Parse(link)
		if err != nil || u.User == nil || u.User.Username() != method {
			t.Fatal("AEAD-2022 userinfo must start with the cipher name")
		}
		pass, ok := u.User.Password()
		if !ok || pass != psk || u.Hostname() != host || u.Fragment != name {
			t.Fatal("wrong AEAD-2022 credentials, endpoint or display name")
		}
		n := ParseLinkToClashNode(link, "")
		if n == nil || n.Password != psk || n.Cipher != method {
			t.Fatal("exported key did not survive import")
		}
	}
}

func TestExportVMessHTTPUpgradeRoundTrip(t *testing.T) {
	for _, upgrade := range []bool{true, false} {
		p := map[string]interface{}{
			"type": "vmess", "server": "edge.example.org", "port": 443, "uuid": "11111111-2222-4333-8444-555555555555", "tls": true, "network": "ws",
			"ws-opts": map[string]interface{}{"v2ray-http-upgrade": upgrade, "path": "/entry", "headers": map[string]interface{}{"Host": "up.example.org"}},
		}
		link := convertClashProxyToLink(p, "example")
		n := ParseLinkToClashNode(link, "")
		if n == nil {
			t.Fatal("missing VMess node")
		}
		path, host, got := extractWSOpts(n)
		if got != upgrade || path != "/entry" || host != "up.example.org" {
			t.Errorf("upgrade=%t: got %t path=%q host=%q", upgrade, got, path, host)
		}
	}
}

func TestExportReservedNodeNames(t *testing.T) {
	setupMultiClientSubDB(t)
	for i, name := range []string{"direct", "DIRECT", "🚀 节点选择", "♻️ 自动选择", "🐟 漏网之鱼", "🚀 节点选择 #2"} {
		link := RenameNodeLink("trojan://demo@relay.example.org:443", name)
		if err := database.DB.Create(&database.CustomNode{ID: strconv.Itoa(i), Link: link, RoutingType: 1}).Error; err != nil {
			t.Fatal(err)
		}
	}
	conf, err := GenerateSingboxSub(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		Outbounds []struct {
			Tag       string
			Type      string
			Outbounds []string
		}
	}
	if err := json.Unmarshal([]byte(conf), &profile); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ob := range profile.Outbounds {
		if seen[ob.Tag] {
			t.Errorf("duplicate sing-box outbound tag %q", ob.Tag)
		}
		seen[ob.Tag] = true
		if ob.Type == "urltest" {
			for _, tag := range ob.Outbounds {
				if tag == ob.Tag || tag == "direct" || tag == "🚀 节点选择" {
					t.Errorf("unexpected urltest member %q", tag)
				}
			}
		}
	}
	conf, err = GenerateSurgeSub("https://panel.example.org", "token", false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	inProxies := false
	for _, line := range strings.Split(conf, "\n") {
		if strings.HasPrefix(line, "[") {
			inProxies = line == "[Proxy]"
			continue
		}
		if !inProxies {
			continue
		}
		name, _, ok := strings.Cut(line, " = ")
		if ok && (name == "DIRECT" || name == "🚀 节点选择" || name == "♻️ 自动选择" || name == "🐟 漏网之鱼") {
			t.Errorf("Surge proxy shadows policy %q", name)
		}
	}
}
