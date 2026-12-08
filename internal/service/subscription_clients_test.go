package service

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"wirearc/internal/database"
	"wirearc/internal/logger"
)

func setupMultiClientSubDB(t *testing.T) {
	t.Helper()
	db := openAuditSQLite(t)
	if err := db.AutoMigrate(&database.WGPair{}, &database.WGPairNode{}, &database.CustomNode{}); err != nil {
		t.Fatal(err)
	}
	prev := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = prev })

	ssAuth := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:ss-pass"))
	vmessJSON := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VMessNode","add":"198.51.100.10","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.org","path":"/ws","tls":"tls","sni":"ws.example.org"}`))

	node := database.NodePool{
		UUID:        "multi-node-1",
		InstallID:   "multi1234567",
		Name:        "HK,Core=1",
		Region:      "HK",
		RoutingType: 1,
		IPMode:      1,
		IPV4:        "198.51.100.10",
		Links: map[string]string{
			"reality":    "vless://11111111-2222-4333-8444-555555555555@198.51.100.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=TestPubKey123&sid=abcd#HK",
			"ss":         "ss://" + ssAuth + "@198.51.100.10:8388#HK",
			"trojan_wst": "trojan://tr-pass@198.51.100.10:8443?sni=tr.example.org&type=ws&path=/tr&host=tr.example.org#HK",
			"vmess_wst":  "vmess://" + vmessJSON,
			"hy2":        "hysteria2://hy2-pass@198.51.100.10:9443?sni=hy2.example.org&insecure=1#HK",
			"tuic":       "tuic://11111111-2222-4333-8444-555555555555:tuic-pass@198.51.100.10:10443?sni=tuic.example.org&alpn=h3&congestion_control=bbr#HK",
			"anytls":     "anytls://any-pass@198.51.100.10:11443?sni=any.example.org&fp=chrome#HK",
			"vless_wst":  "vless://11111111-2222-4333-8444-555555555555@198.51.100.10:12443?encryption=none&security=tls&sni=vl.example.org&type=ws&path=/vl&host=vl.example.org#HK",
		},
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
}

func TestGenerateSurgeAndSurfboardSub(t *testing.T) {
	setupMultiClientSubDB(t)

	conf, err := GenerateSurgeSub("https://panel.example.org", "tok123", false, false, false, nil)
	if err != nil {
		t.Fatalf("GenerateSurgeSub conf failed: %v", err)
	}
	if !strings.HasPrefix(conf, "#!MANAGED-CONFIG https://panel.example.org/sub/surge?token=tok123 ") {
		t.Fatalf("missing MANAGED-CONFIG header: %s", conf)
	}
	for _, want := range []string{
		"[General]",
		"[Proxy]",
		"[Proxy Group]",
		"[Rule]",
		"vless, 198.51.100.10, 443, username=11111111-2222-4333-8444-555555555555, flow=xtls-rprx-vision, sni=www.microsoft.com, reality-public-key=TestPubKey123, reality-short-id=abcd",
		"vless, 198.51.100.10, 12443, username=11111111-2222-4333-8444-555555555555, ws=true, ws-path=/vl, ws-headers=Host:vl.example.org, tls=true, sni=vl.example.org",
		"anytls, 198.51.100.10, 11443, password=any-pass, sni=any.example.org",
		"ss, 198.51.100.10, 8388, encrypt-method=aes-256-gcm, password=ss-pass",
		"trojan, 198.51.100.10, 8443, password=tr-pass, sni=tr.example.org",
		"vmess, 198.51.100.10, 443, username=11111111-2222-4333-8444-555555555555",
		"hysteria2, 198.51.100.10, 9443, password=hy2-pass",
		"tuic-v5, 198.51.100.10, 10443, uuid=11111111-2222-4333-8444-555555555555",
		"HK·Core-1",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("Surge config missing %q:\n%s", want, conf)
		}
	}

	listOut, err := GenerateSurgeSub("https://panel.example.org", "tok123", false, true, false, nil)
	if err != nil {
		t.Fatalf("GenerateSurgeSub list failed: %v", err)
	}
	if strings.Contains(listOut, "[General]") || strings.Contains(listOut, "#!MANAGED-CONFIG") {
		t.Fatalf("Surge list mode must omit profile sections:\n%s", listOut)
	}
	if !strings.Contains(listOut, "reality-public-key=TestPubKey123") || !strings.Contains(listOut, "ss, 198.51.100.10, 8388") {
		t.Fatalf("Surge list mode missing VLESS REALITY or SS proxy:\n%s", listOut)
	}

	sbOut, err := GenerateSurgeSub("https://panel.example.org", "tok123", false, false, true, nil)
	if err != nil {
		t.Fatalf("GenerateSurgeSub surfboard failed: %v", err)
	}
	if !strings.Contains(sbOut, "target=surfboard") {
		t.Errorf("Surfboard header missing target=surfboard:\n%s", sbOut)
	}
	if strings.Contains(sbOut, "tuic-v5") || strings.Contains(sbOut, "reality-public-key") || strings.Contains(sbOut, "anytls,") {
		t.Errorf("Surfboard output should skip tuic-v5, vless, and anytls:\n%s", sbOut)
	}
}

func TestGenerateSingboxSub(t *testing.T) {
	setupMultiClientSubDB(t)

	out, err := GenerateSingboxSub(false, nil)
	if err != nil {
		t.Fatalf("GenerateSingboxSub failed: %v", err)
	}
	var parsed struct {
		Outbounds []map[string]interface{} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid sing-box JSON: %v\n%s", err, out)
	}
	seenTypes := map[string]bool{}
	foundReality := false
	for _, ob := range parsed.Outbounds {
		typ, _ := ob["type"].(string)
		seenTypes[typ] = true
		if typ == "vless" {
			if tlsMap, ok := ob["tls"].(map[string]interface{}); ok {
				if realMap, ok := tlsMap["reality"].(map[string]interface{}); ok && realMap["public_key"] == "TestPubKey123" {
					foundReality = true
				}
			}
		}
	}
	for _, wantType := range []string{"selector", "urltest", "direct", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls"} {
		if !seenTypes[wantType] {
			t.Errorf("sing-box outbounds missing type %q (got %v)", wantType, seenTypes)
		}
	}
	if !foundReality {
		t.Errorf("sing-box VLESS outbound missing reality public_key:\n%s", out)
	}
}

func TestGenerateLoonAndQXSub(t *testing.T) {
	setupMultiClientSubDB(t)

	loon, err := GenerateLoonSub(false, nil)
	if err != nil {
		t.Fatalf("GenerateLoonSub failed: %v", err)
	}
	for _, want := range []string{
		`Shadowsocks, 198.51.100.10, 8388, aes-256-gcm, "ss-pass"`,
		`VLESS, 198.51.100.10, 443, "11111111-2222-4333-8444-555555555555"`,
		"public-key=TestPubKey123",
		"short-id=abcd",
		`Hysteria2, 198.51.100.10, 9443, "hy2-pass"`,
		`TUIC, 198.51.100.10, 10443, "11111111-2222-4333-8444-555555555555", "tuic-pass", version=5`,
	} {
		if !strings.Contains(loon, want) {
			t.Errorf("Loon output missing %q:\n%s", want, loon)
		}
	}

	qx, err := GenerateQXSub(false, nil)
	if err != nil {
		t.Fatalf("GenerateQXSub failed: %v", err)
	}
	for _, want := range []string{
		"shadowsocks=198.51.100.10:8388, method=aes-256-gcm, password=ss-pass",
		"trojan=198.51.100.10:8443, password=tr-pass, over-tls=true, tls-host=tr.example.org",
		"vmess=198.51.100.10:443, method=chacha20-poly1305, password=11111111-2222-4333-8444-555555555555",
		"vless=198.51.100.10:12443, method=none, password=11111111-2222-4333-8444-555555555555",
	} {
		if !strings.Contains(qx, want) {
			t.Errorf("Quantumult X output missing %q:\n%s", want, qx)
		}
	}
	if strings.Contains(qx, "TestPubKey123") || strings.Contains(qx, "hy2-pass") {
		t.Errorf("Quantumult X should skip REALITY and Hysteria2:\n%s", qx)
	}
}

func TestSurgeManagedRefreshLandingSelection(t *testing.T) {
	setupMultiClientSubDB(t)
	for _, landing := range []bool{false, true} {
		conf, err := GenerateSurgeSub("https://panel.example.org", "token+test", false, false, true, &landing)
		if err != nil {
			t.Fatal(err)
		}
		header, _, _ := strings.Cut(conf, "\n")
		fields := strings.Fields(header)
		if len(fields) < 2 {
			t.Fatal(header)
		}
		u, err := url.Parse(fields[1])
		if err != nil {
			t.Fatal(err)
		}
		query := u.Query()
		if query.Get("target") != "surfboard" || query.Get("token") != "token+test" || query.Get("include_landing") != strconv.FormatBool(landing) {
			t.Errorf("invalid refresh query for landing=%t: %s", landing, u.RawQuery)
		}
	}
}
