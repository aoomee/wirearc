package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

var ErrNoClientProxies = errors.New("当前没有此客户端可用的代理节点")

func collectClientNodes(useFlag bool, includeLandingOverride *bool) ([]*ClashNode, error) {
	links, err := collectSubscriptionLinks(useFlag, includeLandingOverride)
	if err != nil {
		return nil, err
	}
	nodes := make([]*ClashNode, 0, len(links))
	for _, raw := range links {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		n := ParseLinkToClashNode(raw, "")
		if n == nil || strings.TrimSpace(n.Server) == "" || n.Port <= 0 {
			continue
		}
		sanitizeClashNodeForClient(n)
		if strings.TrimSpace(n.Server) == "" {
			continue
		}
		nodes = append(nodes, n)
	}
	return nodes, nil
}

func stripClientControlChars(s string) string {
	if s == "" {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func stripClientParamToken(s string) string {
	s = stripClientControlChars(strings.TrimSpace(s))
	return strings.NewReplacer(",", "", "=", "").Replace(s)
}

func sanitizeClashNodeForClient(n *ClashNode) {
	if n == nil {
		return
	}
	n.Name = stripClientControlChars(n.Name)
	n.Type = stripClientParamToken(n.Type)
	n.Server = stripClientParamToken(n.Server)
	n.UUID = stripClientParamToken(n.UUID)
	n.Password = stripClientControlChars(n.Password)
	n.Username = stripClientControlChars(n.Username)
	n.Cipher = stripClientParamToken(n.Cipher)
	n.Network = stripClientParamToken(n.Network)
	n.Flow = stripClientParamToken(n.Flow)
	n.SNI = stripClientParamToken(n.SNI)
	n.ServerName = stripClientParamToken(n.ServerName)
	n.Obfs = stripClientParamToken(n.Obfs)
	n.ObfsPassword = stripClientControlChars(n.ObfsPassword)
	n.ClientFingerprint = stripClientParamToken(n.ClientFingerprint)
	n.CongestionController = stripClientParamToken(n.CongestionController)
	n.UDPRelayMode = stripClientParamToken(n.UDPRelayMode)
	for i := range n.ALPN {
		n.ALPN[i] = stripClientParamToken(n.ALPN[i])
	}
	if n.WSOpts != nil {
		if p, ok := n.WSOpts["path"].(string); ok {
			n.WSOpts["path"] = stripClientControlChars(p)
		}
		switch h := n.WSOpts["headers"].(type) {
		case map[string]string:
			for k, v := range h {
				h[k] = stripClientControlChars(v)
			}
		case map[string]interface{}:
			for k, v := range h {
				if sv, ok := v.(string); ok {
					h[k] = stripClientControlChars(sv)
				}
			}
		}
	}
	if n.GRPCOpts != nil {
		if svc, ok := n.GRPCOpts["grpc-service-name"].(string); ok {
			n.GRPCOpts["grpc-service-name"] = stripClientControlChars(svc)
		}
	}
	if n.RealityOpts != nil {
		for k, v := range n.RealityOpts {
			if sv, ok := v.(string); ok {
				n.RealityOpts[k] = stripClientParamToken(sv)
			}
		}
	}
}

func sanitizeClientName(name string, stripINI bool) string {
	s := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(name))
	if stripINI {
		s = strings.NewReplacer(",", "·", "=", "-").Replace(s)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "WireArc Node"
	}
	return s
}

func dedupeName(base string, seen map[string]int) string {
	count := seen[base]
	if count == 0 {
		seen[base] = 1
		return base
	}
	for {
		count++
		candidate := fmt.Sprintf("%s #%d", base, count)
		if seen[candidate] == 0 {
			seen[base] = count
			seen[candidate] = 1
			return candidate
		}
	}
}

func bareHost(server string) string {
	return strings.Trim(strings.TrimSpace(server), "[]")
}

func effectiveNodeSNI(n *ClashNode) string {
	if s := strings.TrimSpace(n.SNI); s != "" {
		return s
	}
	return strings.TrimSpace(n.ServerName)
}

func extractWSOpts(n *ClashNode) (path, host string, isHTTPUpgrade bool) {
	if n == nil || n.WSOpts == nil {
		return "", "", false
	}
	if p, ok := n.WSOpts["path"].(string); ok {
		path = strings.TrimSpace(p)
	}
	if v, ok := n.WSOpts["v2ray-http-upgrade"].(bool); ok {
		isHTTPUpgrade = v
	}
	switch h := n.WSOpts["headers"].(type) {
	case map[string]string:
		host = strings.TrimSpace(h["Host"])
		if host == "" {
			host = strings.TrimSpace(h["host"])
		}
	case map[string]interface{}:
		if hv, ok := h["Host"].(string); ok {
			host = strings.TrimSpace(hv)
		} else if hv, ok := h["host"].(string); ok {
			host = strings.TrimSpace(hv)
		}
	}
	return path, host, isHTTPUpgrade
}

func extractGRPCOpts(n *ClashNode) string {
	if n == nil || n.GRPCOpts == nil {
		return ""
	}
	if s, ok := n.GRPCOpts["grpc-service-name"].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func extractRealityOpts(n *ClashNode) (publicKey, shortID string, enabled bool) {
	if n == nil || len(n.RealityOpts) == 0 {
		return "", "", false
	}
	if pk, ok := n.RealityOpts["public-key"].(string); ok {
		publicKey = strings.TrimSpace(pk)
	}
	if sid, ok := n.RealityOpts["short-id"].(string); ok {
		shortID = strings.TrimSpace(sid)
	}
	return publicKey, shortID, publicKey != ""
}

func formatSurgeValue(v string) string {
	v = stripClientControlChars(v)
	if strings.ContainsAny(v, ",=\" ") {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`) + `"`
	}
	return v
}

func formatQuotedParam(v string) string {
	v = stripClientControlChars(v)
	return `"` + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`) + `"`
}

func formatSurgeProxyLine(name string, n *ClashNode, surfboard bool) (string, bool) {
	host := bareHost(n.Server)
	port := n.Port
	sni := effectiveNodeSNI(n)

	switch strings.ToLower(strings.TrimSpace(n.Type)) {
	case "vless":
		if surfboard || n.UUID == "" {
			return "", false
		}
		parts := []string{
			"vless",
			host,
			strconv.Itoa(port),
			"username=" + n.UUID,
		}
		if n.Flow != "" {
			parts = append(parts, "flow="+n.Flow)
		}
		pbk, sid, isReality := extractRealityOpts(n)
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			parts = append(parts, "ws=true")
			if isUpgrade {
				parts = append(parts, "ws-http-upgrade=true")
			}
			if wsPath != "" {
				parts = append(parts, "ws-path="+wsPath)
			}
			if wsHost != "" {
				parts = append(parts, "ws-headers=Host:"+wsHost)
			}
		} else if strings.EqualFold(n.Network, "grpc") {
			parts = append(parts, "grpc=true")
			if svc := extractGRPCOpts(n); svc != "" {
				parts = append(parts, "grpc-service-name="+svc)
			}
		}
		if isReality {
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			parts = append(parts, "reality-public-key="+pbk)
			if sid != "" {
				parts = append(parts, "reality-short-id="+sid)
			}
		} else if n.TLS {
			parts = append(parts, "tls=true")
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if n.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "anytls":
		if surfboard || n.Password == "" {
			return "", false
		}
		parts := []string{
			"anytls",
			host,
			strconv.Itoa(port),
			"password=" + formatSurgeValue(n.Password),
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if n.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "ss":
		cipher := strings.TrimSpace(n.Cipher)
		if cipher == "" || n.Password == "" {
			return "", false
		}
		parts := []string{
			"ss",
			host,
			strconv.Itoa(port),
			"encrypt-method=" + cipher,
			"password=" + formatSurgeValue(n.Password),
			"udp-relay=true",
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "trojan":
		if n.Password == "" {
			return "", false
		}
		if strings.EqualFold(n.Network, "grpc") {
			return "", false
		}
		parts := []string{
			"trojan",
			host,
			strconv.Itoa(port),
			"password=" + formatSurgeValue(n.Password),
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if n.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			parts = append(parts, "ws=true")
			if wsPath != "" {
				parts = append(parts, "ws-path="+wsPath)
			}
			if wsHost != "" {
				parts = append(parts, "ws-headers=Host:"+wsHost)
			}
		}
		parts = append(parts, "udp-relay=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "vmess":
		if n.UUID == "" {
			return "", false
		}
		if strings.EqualFold(n.Network, "grpc") || strings.EqualFold(n.Network, "http") || strings.EqualFold(n.Network, "quic") {
			return "", false
		}
		cipher := strings.TrimSpace(n.Cipher)
		if cipher == "" {
			cipher = "auto"
		}
		parts := []string{
			"vmess",
			host,
			strconv.Itoa(port),
			"username=" + n.UUID,
			"encrypt-method=" + cipher,
			"vmess-aead=true",
		}
		if n.TLS {
			parts = append(parts, "tls=true")
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if n.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			parts = append(parts, "ws=true")
			if wsPath != "" {
				parts = append(parts, "ws-path="+wsPath)
			}
			if wsHost != "" {
				parts = append(parts, "ws-headers=Host:"+wsHost)
			}
		}
		parts = append(parts, "udp-relay=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "hysteria2":
		if n.Password == "" {
			return "", false
		}
		parts := []string{
			"hysteria2",
			host,
			strconv.Itoa(port),
			"password=" + formatSurgeValue(n.Password),
			"download-bandwidth=100",
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if n.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		if n.Obfs != "" && n.ObfsPassword != "" {
			parts = append(parts, "obfs="+n.Obfs, "obfs-password="+formatSurgeValue(n.ObfsPassword))
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "tuic":
		if surfboard || n.UUID == "" || n.Password == "" {
			return "", false
		}
		parts := []string{
			"tuic-v5",
			host,
			strconv.Itoa(port),
			"uuid=" + n.UUID,
			"password=" + formatSurgeValue(n.Password),
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if len(n.ALPN) > 0 {
			parts = append(parts, "alpn="+n.ALPN[0])
		}
		if n.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "socks5":
		parts := []string{"socks5", host, strconv.Itoa(port)}
		if n.Username != "" || n.Password != "" {
			parts = append(parts, formatSurgeValue(n.Username), formatSurgeValue(n.Password))
		}
		parts = append(parts, "udp-relay=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "http":
		scheme := "http"
		if n.TLS {
			scheme = "https"
		}
		parts := []string{scheme, host, strconv.Itoa(port)}
		if n.Username != "" || n.Password != "" {
			parts = append(parts, formatSurgeValue(n.Username), formatSurgeValue(n.Password))
		}
		if n.TLS {
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if n.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	default:
		return "", false
	}
}

// GenerateSurgeSub 生成 Surge / Surge Mac / Surfboard 订阅。
// listOnly=true 时仅输出供 policy-path 引用的纯节点列表；否则输出完整 #!MANAGED-CONFIG 配置。
func GenerateSurgeSub(baseURL, token string, useFlag bool, listOnly bool, surfboard bool, includeLandingOverride *bool) (string, error) {
	nodes, err := collectClientNodes(useFlag, includeLandingOverride)
	if err != nil {
		return "", err
	}

	seen := map[string]int{"DIRECT": 1, "REJECT": 1}
	if !listOnly {
		seen["🚀 节点选择"] = 1
		seen["♻️ 自动选择"] = 1
		seen["🐟 漏网之鱼"] = 1
	}
	proxyLines := make([]string, 0, len(nodes))
	proxyNames := make([]string, 0, len(nodes))
	skipped := 0

	for _, n := range nodes {
		name := dedupeName(sanitizeClientName(n.Name, true), seen)
		line, ok := formatSurgeProxyLine(name, n, surfboard)
		if !ok {
			skipped++
			continue
		}
		proxyLines = append(proxyLines, line)
		proxyNames = append(proxyNames, name)
	}

	var b strings.Builder
	if listOnly {
		if skipped > 0 {
			fmt.Fprintf(&b, "# Skipped %d node(s) using protocols unsupported by this client\n", skipped)
		}
		for _, line := range proxyLines {
			b.WriteString(line)
			b.WriteByte('\n')
		}
		return b.String(), nil
	}

	if len(proxyLines) == 0 {
		return "", ErrNoClientProxies
	}

	refreshQuery := url.Values{"token": {token}}
	if surfboard {
		refreshQuery.Set("target", "surfboard")
	}
	if includeLandingOverride != nil {
		refreshQuery.Set("include_landing", strconv.FormatBool(*includeLandingOverride))
	}
	selfURL := strings.TrimRight(baseURL, "/") + "/sub/surge?" + refreshQuery.Encode()
	fmt.Fprintf(&b, "#!MANAGED-CONFIG %s interval=3600 strict=false\n\n", selfURL)

	b.WriteString("[General]\n")
	b.WriteString("loglevel = notify\n")
	b.WriteString("dns-server = 223.5.5.5, 119.29.29.29, system\n")
	b.WriteString("skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local\n")
	b.WriteString("ipv6 = true\n\n")

	b.WriteString("[Proxy]\n")
	if skipped > 0 {
		fmt.Fprintf(&b, "# Skipped %d node(s) using protocols unsupported by this client\n", skipped)
	}
	for _, line := range proxyLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}

	b.WriteString("\n[Proxy Group]\n")
	joined := strings.Join(proxyNames, ", ")
	fmt.Fprintf(&b, "🚀 节点选择 = select, ♻️ 自动选择, %s, DIRECT\n", joined)
	fmt.Fprintf(&b, "♻️ 自动选择 = url-test, %s, url=http://www.gstatic.com/generate_204, interval=300, tolerance=50\n", joined)
	b.WriteString("🐟 漏网之鱼 = select, 🚀 节点选择, DIRECT\n")

	b.WriteString("\n[Rule]\n")
	if baseURL != "" && token != "" {
		cleanBase := strings.TrimRight(baseURL, "/")
		if strings.TrimSpace(ParseCustomRules(GetCustomDirectRules())) != "" {
			fmt.Fprintf(&b, "RULE-SET,%s/sub/rules/direct?token=%s,DIRECT\n", cleanBase, url.QueryEscape(token))
		}
		for _, rule := range GetCustomProxyRules() {
			if strings.TrimSpace(ParseCustomRules(rule.Content)) != "" {
				fmt.Fprintf(&b, "RULE-SET,%s/sub/rules/proxy/%s?token=%s,🚀 节点选择\n", cleanBase, rule.ID, url.QueryEscape(token))
			}
		}
	}
	b.WriteString("GEOIP,LAN,DIRECT,no-resolve\n")
	b.WriteString("GEOIP,CN,DIRECT\n")
	b.WriteString("FINAL,🐟 漏网之鱼,dns-failed\n")

	return b.String(), nil
}

func buildSingboxOutbound(tag string, n *ClashNode) (map[string]interface{}, bool) {
	host := bareHost(n.Server)
	sni := effectiveNodeSNI(n)

	buildTLS := func(forceEnabled bool) map[string]interface{} {
		pbk, sid, isReality := extractRealityOpts(n)
		if !forceEnabled && !n.TLS && !isReality {
			return nil
		}
		tlsCfg := map[string]interface{}{
			"enabled": true,
		}
		if sni != "" {
			tlsCfg["server_name"] = sni
		}
		if n.SkipCertVerify {
			tlsCfg["insecure"] = true
		}
		if len(n.ALPN) > 0 {
			tlsCfg["alpn"] = n.ALPN
		}
		if fp := strings.TrimSpace(n.ClientFingerprint); fp != "" {
			tlsCfg["utls"] = map[string]interface{}{
				"enabled":     true,
				"fingerprint": fp,
			}
		} else if isReality {
			tlsCfg["utls"] = map[string]interface{}{
				"enabled":     true,
				"fingerprint": "chrome",
			}
		}
		if isReality {
			tlsCfg["reality"] = map[string]interface{}{
				"enabled":    true,
				"public_key": pbk,
				"short_id":   sid,
			}
		}
		return tlsCfg
	}

	buildTransport := func() map[string]interface{} {
		switch strings.ToLower(strings.TrimSpace(n.Network)) {
		case "ws":
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				tr := map[string]interface{}{"type": "httpupgrade"}
				if wsPath != "" {
					tr["path"] = wsPath
				}
				if wsHost != "" {
					tr["host"] = wsHost
				}
				return tr
			}
			tr := map[string]interface{}{"type": "ws"}
			if wsPath != "" {
				tr["path"] = wsPath
			}
			if wsHost != "" {
				tr["headers"] = map[string]string{"Host": wsHost}
			}
			return tr
		case "grpc":
			tr := map[string]interface{}{"type": "grpc"}
			if svc := extractGRPCOpts(n); svc != "" {
				tr["service_name"] = svc
			}
			return tr
		case "http":
			tr := map[string]interface{}{"type": "http"}
			if n.HTTPOpts != nil {
				if paths, ok := n.HTTPOpts["path"].([]string); ok && len(paths) > 0 && paths[0] != "" {
					tr["path"] = paths[0]
				}
				if hdrs, ok := n.HTTPOpts["headers"].(map[string]interface{}); ok {
					if hosts, ok := hdrs["Host"].([]string); ok && len(hosts) > 0 {
						tr["host"] = hosts
					}
				}
			}
			return tr
		case "quic":
			return map[string]interface{}{"type": "quic"}
		default:
			return nil
		}
	}

	switch strings.ToLower(strings.TrimSpace(n.Type)) {
	case "vless":
		if n.UUID == "" {
			return nil, false
		}
		out := map[string]interface{}{
			"type":        "vless",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
			"uuid":        n.UUID,
		}
		if n.Flow != "" {
			out["flow"] = n.Flow
		}
		if n.PacketEncoding != "" {
			out["packet_encoding"] = n.PacketEncoding
		}
		if tlsCfg := buildTLS(false); tlsCfg != nil {
			out["tls"] = tlsCfg
		}
		if tr := buildTransport(); tr != nil {
			out["transport"] = tr
		}
		return out, true

	case "vmess":
		if n.UUID == "" {
			return nil, false
		}
		sec := strings.TrimSpace(n.Cipher)
		if sec == "" {
			sec = "auto"
		}
		alterID := 0
		if n.AlterId != nil {
			alterID = *n.AlterId
		}
		out := map[string]interface{}{
			"type":        "vmess",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
			"uuid":        n.UUID,
			"security":    sec,
			"alter_id":    alterID,
		}
		if tlsCfg := buildTLS(false); tlsCfg != nil {
			out["tls"] = tlsCfg
		}
		if tr := buildTransport(); tr != nil {
			out["transport"] = tr
		}
		return out, true

	case "trojan":
		if n.Password == "" {
			return nil, false
		}
		out := map[string]interface{}{
			"type":        "trojan",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
			"password":    n.Password,
			"tls":         buildTLS(true),
		}
		if tr := buildTransport(); tr != nil {
			out["transport"] = tr
		}
		return out, true

	case "ss":
		if n.Cipher == "" || n.Password == "" {
			return nil, false
		}
		return map[string]interface{}{
			"type":        "shadowsocks",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
			"method":      n.Cipher,
			"password":    n.Password,
		}, true

	case "hysteria2":
		if n.Password == "" {
			return nil, false
		}
		out := map[string]interface{}{
			"type":        "hysteria2",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
			"password":    n.Password,
			"tls":         buildTLS(true),
		}
		if n.Obfs != "" && n.ObfsPassword != "" {
			out["obfs"] = map[string]interface{}{
				"type":     n.Obfs,
				"password": n.ObfsPassword,
			}
		}
		return out, true

	case "tuic":
		if n.UUID == "" || n.Password == "" {
			return nil, false
		}
		out := map[string]interface{}{
			"type":        "tuic",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
			"uuid":        n.UUID,
			"password":    n.Password,
			"tls":         buildTLS(true),
		}
		if n.CongestionController != "" {
			out["congestion_control"] = n.CongestionController
		}
		if n.UDPRelayMode != "" {
			out["udp_relay_mode"] = n.UDPRelayMode
		}
		return out, true

	case "anytls":
		if n.Password == "" {
			return nil, false
		}
		return map[string]interface{}{
			"type":        "anytls",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
			"password":    n.Password,
			"tls":         buildTLS(true),
		}, true

	case "socks5":
		out := map[string]interface{}{
			"type":        "socks",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
		}
		if n.Username != "" {
			out["username"] = n.Username
		}
		if n.Password != "" {
			out["password"] = n.Password
		}
		return out, true

	case "http":
		out := map[string]interface{}{
			"type":        "http",
			"tag":         tag,
			"server":      host,
			"server_port": n.Port,
		}
		if n.Username != "" {
			out["username"] = n.Username
		}
		if n.Password != "" {
			out["password"] = n.Password
		}
		if tlsCfg := buildTLS(false); tlsCfg != nil {
			out["tls"] = tlsCfg
		}
		return out, true

	default:
		return nil, false
	}
}

// GenerateSingboxSub 生成 sing-box JSON 订阅配置（完整支持 VLESS REALITY、VMess、Trojan、SS、Hysteria2、TUIC、AnyTLS）。
func GenerateSingboxSub(useFlag bool, includeLandingOverride *bool) (string, error) {
	nodes, err := collectClientNodes(useFlag, includeLandingOverride)
	if err != nil {
		return "", err
	}

	seen := map[string]int{"direct": 1, "🚀 节点选择": 1, "♻️ 自动选择": 1}
	proxyOutbounds := make([]map[string]interface{}, 0, len(nodes))
	nodeTags := make([]string, 0, len(nodes))

	for _, n := range nodes {
		tag := dedupeName(sanitizeClientName(n.Name, false), seen)
		if out, ok := buildSingboxOutbound(tag, n); ok {
			proxyOutbounds = append(proxyOutbounds, out)
			nodeTags = append(nodeTags, tag)
		}
	}

	if len(nodeTags) == 0 {
		return "", ErrNoClientProxies
	}
	selectorOutbounds := make([]string, 0, len(nodeTags)+2)
	selectorOutbounds = append(selectorOutbounds, "♻️ 自动选择")
	selectorOutbounds = append(selectorOutbounds, nodeTags...)
	selectorOutbounds = append(selectorOutbounds, "direct")

	outbounds := make([]map[string]interface{}, 0, len(proxyOutbounds)+3)
	outbounds = append(outbounds,
		map[string]interface{}{
			"type":      "selector",
			"tag":       "🚀 节点选择",
			"outbounds": selectorOutbounds,
			"default":   "♻️ 自动选择",
		},
		map[string]interface{}{
			"type":      "urltest",
			"tag":       "♻️ 自动选择",
			"outbounds": nodeTags,
			"url":       "https://www.gstatic.com/generate_204",
			"interval":  "5m",
			"tolerance": 50,
		},
	)
	outbounds = append(outbounds, proxyOutbounds...)
	outbounds = append(outbounds, map[string]interface{}{
		"type": "direct",
		"tag":  "direct",
	})

	cfg := map[string]interface{}{
		"log": map[string]interface{}{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]interface{}{
			"servers": []map[string]interface{}{
				{
					"tag":         "remote",
					"type":        "https",
					"server":      "1.1.1.1",
					"server_port": 443,
					"path":        "/dns-query",
					"detour":      "🚀 节点选择",
				},
				{
					"tag":         "local",
					"type":        "udp",
					"server":      "223.5.5.5",
					"server_port": 53,
				},
			},
			"final": "remote",
		},
		"inbounds": []map[string]interface{}{
			{
				"type":        "mixed",
				"tag":         "mixed-in",
				"listen":      "127.0.0.1",
				"listen_port": 7890,
			},
		},
		"outbounds": outbounds,
		"route": map[string]interface{}{
			"auto_detect_interface":   true,
			"default_domain_resolver": "local",
			"final":                   "🚀 节点选择",
			"rules": []map[string]interface{}{
				{
					"action": "sniff",
				},
				{
					"protocol": "dns",
					"action":   "hijack-dns",
				},
				{
					"ip_is_private": true,
					"outbound":      "direct",
				},
			},
		},
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

func formatLoonProxyLine(name string, n *ClashNode) (string, bool) {
	host := bareHost(n.Server)
	port := n.Port
	sni := effectiveNodeSNI(n)

	switch strings.ToLower(strings.TrimSpace(n.Type)) {
	case "ss":
		if n.Cipher == "" || n.Password == "" {
			return "", false
		}
		parts := []string{
			"Shadowsocks",
			host,
			strconv.Itoa(port),
			n.Cipher,
			formatQuotedParam(n.Password),
			"udp=true",
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "trojan":
		if n.Password == "" {
			return "", false
		}
		parts := []string{
			"Trojan",
			host,
			strconv.Itoa(port),
			formatQuotedParam(n.Password),
		}
		if sni != "" {
			parts = append(parts, "tls-name="+sni)
		}
		if n.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			parts = append(parts, "transport=ws")
			if wsPath != "" {
				parts = append(parts, "path="+wsPath)
			}
			if wsHost != "" {
				parts = append(parts, "host="+wsHost)
			}
		} else if strings.EqualFold(n.Network, "grpc") {
			parts = append(parts, "transport=grpc")
			if svc := extractGRPCOpts(n); svc != "" {
				parts = append(parts, "grpc-service-name="+svc)
			}
		}
		parts = append(parts, "udp=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "vmess":
		if n.UUID == "" {
			return "", false
		}
		if strings.EqualFold(n.Network, "grpc") || strings.EqualFold(n.Network, "http") || strings.EqualFold(n.Network, "quic") {
			return "", false
		}
		cipher := strings.TrimSpace(n.Cipher)
		if cipher == "" {
			cipher = "auto"
		}
		parts := []string{
			"VMess",
			host,
			strconv.Itoa(port),
			cipher,
			formatQuotedParam(n.UUID),
		}
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			parts = append(parts, "transport=ws")
			if wsPath != "" {
				parts = append(parts, "path="+wsPath)
			}
			if wsHost != "" {
				parts = append(parts, "host="+wsHost)
			}
		} else {
			parts = append(parts, "transport=tcp")
		}
		if n.TLS {
			parts = append(parts, "over-tls=true")
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if n.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		parts = append(parts, "udp=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "vless":
		if n.UUID == "" {
			return "", false
		}
		parts := []string{
			"VLESS",
			host,
			strconv.Itoa(port),
			formatQuotedParam(n.UUID),
		}
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			parts = append(parts, "transport=ws")
			if wsPath != "" {
				parts = append(parts, "path="+wsPath)
			}
			if wsHost != "" {
				parts = append(parts, "host="+wsHost)
			}
		} else if strings.EqualFold(n.Network, "grpc") {
			parts = append(parts, "transport=grpc")
			if svc := extractGRPCOpts(n); svc != "" {
				parts = append(parts, "grpc-service-name="+svc)
			}
		} else {
			parts = append(parts, "transport=tcp")
		}
		if n.Flow != "" {
			parts = append(parts, "flow="+n.Flow)
		}
		pbk, sid, isReality := extractRealityOpts(n)
		if n.TLS || isReality {
			parts = append(parts, "over-tls=true")
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if n.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		if isReality {
			parts = append(parts, "public-key="+pbk)
			if sid != "" {
				parts = append(parts, "short-id="+sid)
			}
		}
		parts = append(parts, "udp=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "hysteria2":
		if n.Password == "" {
			return "", false
		}
		parts := []string{
			"Hysteria2",
			host,
			strconv.Itoa(port),
			formatQuotedParam(n.Password),
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if n.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		if n.Obfs != "" && n.ObfsPassword != "" {
			parts = append(parts, "salamander-password="+formatQuotedParam(n.ObfsPassword))
		}
		parts = append(parts, "udp=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "tuic":
		if n.UUID == "" || n.Password == "" {
			return "", false
		}
		parts := []string{
			"TUIC",
			host,
			strconv.Itoa(port),
			formatQuotedParam(n.UUID),
			formatQuotedParam(n.Password),
			"version=5",
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if len(n.ALPN) > 0 {
			parts = append(parts, "alpn="+n.ALPN[0])
		}
		if n.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		parts = append(parts, "udp=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "socks5":
		parts := []string{"SOCKS5", host, strconv.Itoa(port)}
		if n.Username != "" || n.Password != "" {
			parts = append(parts, formatQuotedParam(n.Username), formatQuotedParam(n.Password))
		}
		parts = append(parts, "udp=true")
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	case "http":
		scheme := "HTTP"
		if n.TLS {
			scheme = "HTTPS"
		}
		parts := []string{scheme, host, strconv.Itoa(port)}
		if n.Username != "" || n.Password != "" {
			parts = append(parts, formatQuotedParam(n.Username), formatQuotedParam(n.Password))
		}
		if n.TLS {
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if n.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		return fmt.Sprintf("%s = %s", name, strings.Join(parts, ", ")), true

	default:
		return "", false
	}
}

// GenerateLoonSub 生成 Loon 远程节点列表订阅（支持 VLESS REALITY、SS、Trojan、VMess、Hysteria2、TUIC）。
func GenerateLoonSub(useFlag bool, includeLandingOverride *bool) (string, error) {
	nodes, err := collectClientNodes(useFlag, includeLandingOverride)
	if err != nil {
		return "", err
	}
	seen := make(map[string]int, len(nodes))
	var b strings.Builder
	for _, n := range nodes {
		name := dedupeName(sanitizeClientName(n.Name, true), seen)
		if line, ok := formatLoonProxyLine(name, n); ok {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String(), nil
}

func formatQXProxyLine(name string, n *ClashNode) (string, bool) {
	addr := net.JoinHostPort(bareHost(n.Server), strconv.Itoa(n.Port))
	sni := effectiveNodeSNI(n)

	switch strings.ToLower(strings.TrimSpace(n.Type)) {
	case "ss":
		if n.Cipher == "" || n.Password == "" {
			return "", false
		}
		return fmt.Sprintf("shadowsocks=%s, method=%s, password=%s, fast-open=false, udp-relay=true, tag=%s",
			addr, n.Cipher, n.Password, name), true

	case "trojan":
		if n.Password == "" || strings.EqualFold(n.Network, "grpc") {
			return "", false
		}
		parts := []string{
			"trojan=" + addr,
			"password=" + n.Password,
			"over-tls=true",
		}
		if sni != "" {
			parts = append(parts, "tls-host="+sni)
		}
		parts = append(parts, fmt.Sprintf("tls-verification=%t", !n.SkipCertVerify))
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			parts = append(parts, "obfs=wss")
			if wsHost != "" {
				parts = append(parts, "obfs-host="+wsHost)
			}
			if wsPath != "" {
				parts = append(parts, "obfs-uri="+wsPath)
			}
		}
		parts = append(parts, "fast-open=false", "udp-relay=true", "tag="+name)
		return strings.Join(parts, ", "), true

	case "vmess":
		if n.UUID == "" || strings.EqualFold(n.Network, "grpc") || strings.EqualFold(n.Network, "http") || strings.EqualFold(n.Network, "quic") {
			return "", false
		}
		method := strings.TrimSpace(n.Cipher)
		if method == "" || method == "auto" {
			method = "chacha20-poly1305"
		}
		parts := []string{
			"vmess=" + addr,
			"method=" + method,
			"password=" + n.UUID,
			"aead=true",
		}
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			if n.TLS {
				parts = append(parts, "obfs=wss")
				parts = append(parts, fmt.Sprintf("tls-verification=%t", !n.SkipCertVerify))
			} else {
				parts = append(parts, "obfs=ws")
			}
			if wsHost != "" {
				parts = append(parts, "obfs-host="+wsHost)
			} else if sni != "" {
				parts = append(parts, "obfs-host="+sni)
			}
			if wsPath != "" {
				parts = append(parts, "obfs-uri="+wsPath)
			}
		} else if n.TLS {
			parts = append(parts, "obfs=over-tls")
			if sni != "" {
				parts = append(parts, "obfs-host="+sni)
			}
			parts = append(parts, fmt.Sprintf("tls-verification=%t", !n.SkipCertVerify))
		}
		parts = append(parts, "fast-open=false", "udp-relay=true", "tag="+name)
		return strings.Join(parts, ", "), true

	case "vless":
		_, _, isReality := extractRealityOpts(n)
		if n.UUID == "" || isReality || strings.EqualFold(n.Network, "grpc") {
			return "", false
		}
		parts := []string{
			"vless=" + addr,
			"method=none",
			"password=" + n.UUID,
		}
		if strings.EqualFold(n.Network, "ws") {
			wsPath, wsHost, isUpgrade := extractWSOpts(n)
			if isUpgrade {
				return "", false
			}
			if n.TLS {
				parts = append(parts, "obfs=wss")
				parts = append(parts, fmt.Sprintf("tls-verification=%t", !n.SkipCertVerify))
			} else {
				parts = append(parts, "obfs=ws")
			}
			if wsHost != "" {
				parts = append(parts, "obfs-host="+wsHost)
			} else if sni != "" {
				parts = append(parts, "obfs-host="+sni)
			}
			if wsPath != "" {
				parts = append(parts, "obfs-uri="+wsPath)
			}
		} else if n.TLS {
			parts = append(parts, "obfs=over-tls")
			if sni != "" {
				parts = append(parts, "obfs-host="+sni)
			}
			parts = append(parts, fmt.Sprintf("tls-verification=%t", !n.SkipCertVerify))
		}
		parts = append(parts, "fast-open=false", "udp-relay=true", "tag="+name)
		return strings.Join(parts, ", "), true

	case "http":
		parts := []string{"http=" + addr}
		if n.Username != "" {
			parts = append(parts, "username="+n.Username)
		}
		if n.Password != "" {
			parts = append(parts, "password="+n.Password)
		}
		if n.TLS {
			parts = append(parts, "over-tls=true")
			if sni != "" {
				parts = append(parts, "tls-host="+sni)
			}
			parts = append(parts, fmt.Sprintf("tls-verification=%t", !n.SkipCertVerify))
		}
		parts = append(parts, "fast-open=false", "udp-relay=false", "tag="+name)
		return strings.Join(parts, ", "), true

	case "socks5":
		parts := []string{"socks5=" + addr}
		if n.Username != "" {
			parts = append(parts, "username="+n.Username)
		}
		if n.Password != "" {
			parts = append(parts, "password="+n.Password)
		}
		parts = append(parts, "fast-open=false", "udp-relay=true", "tag="+name)
		return strings.Join(parts, ", "), true

	default:
		return "", false
	}
}

// GenerateQXSub 生成 Quantumult X 远程节点列表订阅。
func GenerateQXSub(useFlag bool, includeLandingOverride *bool) (string, error) {
	nodes, err := collectClientNodes(useFlag, includeLandingOverride)
	if err != nil {
		return "", err
	}
	seen := make(map[string]int, len(nodes))
	var b strings.Builder
	skipped := 0
	for _, n := range nodes {
		name := dedupeName(sanitizeClientName(n.Name, true), seen)
		if line, ok := formatQXProxyLine(name, n); ok {
			b.WriteString(line)
			b.WriteByte('\n')
		} else {
			skipped++
		}
	}
	if skipped > 0 {
		return fmt.Sprintf("# Skipped %d node(s) unsupported by Quantumult X (e.g. REALITY/Hysteria2/TUIC)\n", skipped) + b.String(), nil
	}
	return b.String(), nil
}
