package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"wirearc/internal/database"
	"wirearc/internal/logger"
	"wirearc/internal/sharelink"

	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// DeleteAirportSubscription 删除关联的节点和订阅本身，并清理可能存在于内存中的测试废土
func DeleteAirportSubscription(subID string) error {
	return database.DB.Transaction(func(tx *gorm.DB) error {
		// 1. 删除关联的节点
		if err := tx.Where("sub_id = ?", subID).Delete(&database.AirportNode{}).Error; err != nil {
			return fmt.Errorf("删除节点失败: %w", err)
		}
		// 2. 删除订阅本身
		if err := tx.Where("id = ?", subID).Delete(&database.AirportSub{}).Error; err != nil {
			return fmt.Errorf("删除订阅失败: %w", err)
		}
		return nil
	})
}

const maxAirportSubBodyBytes = 16 << 20 // 16 MiB 上限，防止大响应 OOM

// airportBlockPrivateIPs defaults to true in production to block SSRF against
// loopback, RFC1918, link-local, and cloud metadata endpoints. Unit tests using
// local httptest servers may temporarily override it.
var airportBlockPrivateIPs = true

func isDisallowedAirportIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		if netip.MustParsePrefix("100.64.0.0/10").Contains(ip) ||
			netip.MustParsePrefix("198.18.0.0/15").Contains(ip) ||
			netip.MustParsePrefix("240.0.0.0/4").Contains(ip) {
			return true
		}
	}
	return false
}

func validateAirportSubURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return errors.New("订阅链接无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("订阅链接仅支持 http/https 协议")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("订阅链接缺少主机名")
	}
	if airportBlockPrivateIPs {
		if ip, err := netip.ParseAddr(host); err == nil && isDisallowedAirportIP(ip) {
			return fmt.Errorf("订阅链接不允许访问内网或本机地址")
		}
	}
	return nil
}

func newAirportHTTPClient(timeout time.Duration) *http.Client {
	var tr http.RoundTripper
	if _, isStdTransport := http.DefaultTransport.(*http.Transport); !isStdTransport && http.DefaultTransport != nil {
		// Allow unit tests to inject a mock http.RoundTripper via http.DefaultTransport.
		tr = http.DefaultTransport
	} else {
		dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
		tr = &http.Transport{
			IdleConnTimeout: 30 * time.Second,
			Proxy:           nil,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if !airportBlockPrivateIPs {
					return dialer.DialContext(ctx, network, address)
				}
				host, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, err
				}
				for _, ip := range ips {
					if isDisallowedAirportIP(ip) {
						return nil, fmt.Errorf("禁止访问内网或保留地址 (%s)", ip.String())
					}
				}
				var lastErr error
				for _, ip := range ips {
					conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if dialErr == nil {
						return conn, nil
					}
					lastErr = dialErr
				}
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, fmt.Errorf("无法解析目标地址: %s", host)
			},
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("订阅重定向次数过多")
			}
			// The original path or query may carry a subscription token.
			req.Header.Del("Referer")
			return validateAirportSubURL(req.URL.String())
		},
	}
}

// SyncAirportSubscription 执行订阅更新核心逻辑
func SyncAirportSubscription(subID string) error {
	var sub database.AirportSub
	if err := database.DB.First(&sub, "id = ?", subID).Error; err != nil {
		return err
	}
	if err := validateAirportSubURL(sub.URL); err != nil {
		return err
	}

	client := newAirportHTTPClient(15 * time.Second)
	defer client.CloseIdleConnections()

	// 1. 第一次请求：伪装成 Clash，专门骗取流量信息 Header
	var clashUsage string
	reqClash, err := http.NewRequest("GET", sub.URL, nil)
	if err == nil {
		reqClash.Header.Set("User-Agent", "Clash/1.18.0")
		if respClash, err := client.Do(reqClash); err == nil {
			if respClash.StatusCode >= 200 && respClash.StatusCode < 300 {
				clashUsage = respClash.Header.Get("Subscription-Userinfo")
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(respClash.Body, 4096))
			respClash.Body.Close() // 只要 Header，直接丢弃容易解析失败的 YAML Body
		}
	}

	// 2. 第二次请求：伪装成 v2rayN，强制获取最稳定的 Base64 节点数据
	reqV2ray, err := http.NewRequest("GET", sub.URL, nil)
	if err != nil {
		return errors.New("订阅链接无效")
	}
	reqV2ray.Header.Set("User-Agent", "v2rayN/6.31")

	respV2ray, err := client.Do(reqV2ray)
	if err != nil {
		// url.Error includes the full request URL, including credentials.
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("订阅请求超时")
		}
		return errors.New("订阅请求失败，请检查订阅地址和网络连接")
	}
	defer respV2ray.Body.Close()

	if respV2ray.StatusCode != http.StatusOK || respV2ray.Header.Get("Content-Range") != "" {
		return fmt.Errorf("订阅响应异常: HTTP %d", respV2ray.StatusCode)
	}

	// Apply the fallback first so each valid Clash field takes precedence.
	applyAirportUsage(&sub, respV2ray.Header.Get("Subscription-Userinfo"))
	applyAirportUsage(&sub, clashUsage)

	bodyBytes, err := io.ReadAll(io.LimitReader(respV2ray.Body, maxAirportSubBodyBytes+1))
	if err != nil {
		return fmt.Errorf("读取订阅内容失败: %w", err)
	}
	if len(bodyBytes) > maxAirportSubBodyBytes {
		return fmt.Errorf("订阅响应体积超过限制 (%d MB)", maxAirportSubBodyBytes>>20)
	}
	content := string(bodyBytes)

	// 3. 解析节点链接 (自动识别 Base64 或 Clash)
	var newLinks []NodeItem
	if isClashYAML(content) {
		newLinks, err = parseClashYAML(bodyBytes)
		if err != nil {
			return errors.New("解析 Clash 订阅 YAML 失败，请检查订阅格式")
		}
	} else {
		newLinks = parseBase64Sub(content)
	}

	if len(newLinks) == 0 {
		if logger.Log != nil {
			logger.Log.Warn("订阅未解析到任何节点", "sub_name", sub.Name)
		}
		return errors.New("订阅未解析到任何有效节点")
	}

	// Validate the complete replacement before changing node or usage data.
	var filterConf database.SysConfig
	if err := database.DB.Where("key = ?", "airport_filter_invalid").Limit(1).Find(&filterConf).Error; err != nil {
		return fmt.Errorf("读取机场过滤设置失败: %w", err)
	}
	nodesToInsert := make([]database.AirportNode, 0, len(newLinks))
	for i, item := range newLinks {
		if filterConf.Value == "true" && isInvalidNode(item.Name, item.Server, item.Port) {
			continue
		}
		nodesToInsert = append(nodesToInsert, database.AirportNode{
			SubID:         subID,
			Name:          item.Name,
			Protocol:      item.Protocol,
			Link:          item.Link,
			OriginalIndex: i,
		})
	}
	if len(nodesToInsert) == 0 {
		return errors.New("过滤后没有可用节点，已取消更新")
	}

	return database.DB.Transaction(func(tx *gorm.DB) error {
		// 先原子校验并更新父订阅（检查存在性、URL 与版本号），防止与删除或编辑 URL 并发冲突导致孤儿节点。
		parentRes := tx.Model(&database.AirportSub{}).
			Where("id = ? AND url = ? AND version = ?", sub.ID, sub.URL, sub.Version).
			Updates(map[string]interface{}{
				"upload":     sub.Upload,
				"download":   sub.Download,
				"total":      sub.Total,
				"expire":     sub.Expire,
				"version":    gorm.Expr("version + 1"),
				"updated_at": time.Now(),
			})
		if parentRes.Error != nil {
			return parentRes.Error
		}
		if parentRes.RowsAffected == 0 {
			return errors.New("订阅已被删除或变更，已放弃写入")
		}

		var oldNodes []database.AirportNode
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("sub_id = ?", subID).
			Order("original_index ASC, id ASC").Find(&oldNodes).Error; err != nil {
			return err
		}

		if err := tx.Where("sub_id = ?", subID).Delete(&database.AirportNode{}).Error; err != nil {
			return err
		}

		preserveAirportNodeRouting(oldNodes, nodesToInsert)
		return tx.Omit(clause.Associations).CreateInBatches(&nodesToInsert, 100).Error
	})
}

func applyAirportUsage(sub *database.AirportSub, header string) {
	for _, field := range strings.Split(header, ";") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			sub.Upload = n
		case "download":
			sub.Download = n
		case "total":
			sub.Total = n
		case "expire":
			sub.Expire = n
		}
	}
}

// preserveAirportNodeRouting 按一对一匹配保留旧节点的路由状态，避免同名节点之间串台或误启用。
func preserveAirportNodeRouting(oldNodes, newNodes []database.AirportNode) {
	if len(oldNodes) == 0 || len(newNodes) == 0 {
		return
	}
	matchedNew := make([]bool, len(newNodes))
	usedOld := make([]bool, len(oldNodes))

	// 第一轮：按完整 Link 精确一对一匹配，区分同名但不同服务器的节点。
	byLink := make(map[string][]int, len(oldNodes))
	for i, n := range oldNodes {
		if n.Link != "" {
			byLink[n.Link] = append(byLink[n.Link], i)
		}
	}
	newLinkCounts := make(map[string]int, len(newNodes))
	for _, node := range newNodes {
		newLinkCounts[node.Link]++
	}
	for link, queue := range byLink {
		if len(queue) != newLinkCounts[link] {
			delete(byLink, link)
		}
	}
	matches := 0
	for i := range newNodes {
		if newNodes[i].Link == "" {
			continue
		}
		queue := byLink[newNodes[i].Link]
		if len(queue) == 0 {
			continue
		}
		oldIdx := queue[0]
		byLink[newNodes[i].Link] = queue[1:]
		usedOld[oldIdx] = true
		matchedNew[i] = true
		newNodes[i].ID = oldNodes[oldIdx].ID
		newNodes[i].RoutingType = oldNodes[oldIdx].RoutingType
		matches++
	}
	if matches == len(newNodes) || matches == len(oldNodes) {
		return
	}

	// Count identities across both complete snapshots. An exact match elsewhere
	// must not make two originally ambiguous names appear unique.
	type identity struct{ name, protocol, endpoint string }
	uniqueIndex := func(nodes []database.AirportNode, key func(database.AirportNode) identity) map[identity]int {
		index := make(map[identity]int, len(nodes))
		for i, node := range nodes {
			k := key(node)
			if _, exists := index[k]; exists {
				index[k] = -1
			} else {
				index[k] = i
			}
		}
		return index
	}
	matchUnique := func(key func(database.AirportNode) identity) {
		oldIndex := uniqueIndex(oldNodes, key)
		newIndex := uniqueIndex(newNodes, key)
		for k, i := range newIndex {
			j, found := oldIndex[k]
			if k == (identity{}) || !found || i < 0 || j < 0 || matchedNew[i] || usedOld[j] {
				continue
			}
			newNodes[i].RoutingType = oldNodes[j].RoutingType
			matchedNew[i], usedOld[j] = true, true
		}
	}
	matchUnique(func(n database.AirportNode) identity {
		proxy := ParseLinkToClashNode(n.Link, "")
		if proxy == nil || proxy.Server == "" || proxy.Port <= 0 || proxy.Port > 65535 {
			return identity{}
		}
		host := strings.TrimSuffix(strings.ToLower(strings.Trim(proxy.Server, "[]")), ".")
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		}
		return identity{n.Name, n.Protocol, net.JoinHostPort(host, strconv.Itoa(proxy.Port))}
	})
	matchUnique(func(n database.AirportNode) identity { return identity{name: n.Name, protocol: n.Protocol} })
	matchUnique(func(n database.AirportNode) identity { return identity{name: n.Name} })
}

// NodeItem 临时解析结构
type NodeItem struct {
	Name     string
	Protocol string
	Link     string
	Server   string
	Port     int
}

// ------------------- [无效节点过滤引擎] -------------------
// isInvalidNode 判断节点是否为虚假广告/无效信息节点 (名称+结构多维鉴定)
func isInvalidNode(name string, server string, port int) bool {
	// 1. [结构级防伪] 端口非法
	if port <= 0 || port > 65535 {
		return true
	}

	// 2. [结构级防伪] 拦截常见的虚假占位 IP
	dummyServers := map[string]bool{
		"127.0.0.1": true, "0.0.0.0": true, "localhost": true,
		"1.1.1.1": true, "8.8.8.8": true, "1.0.0.1": true,
		"114.114.114.114": true,
	}
	if dummyServers[server] {
		return true
	}

	// 3. [正则防伪] 匹配日期范围特征，拦截如: "2.17 - 2.19"
	datePattern := regexp.MustCompile(`\d{1,4}[-./]\d{1,2}\s*[-~至]\s*\d{1,4}[-./]\d{1,2}`)
	if datePattern.MatchString(name) {
		return true
	}

	// 4. [正则防伪] 拦截名称中包含域名或 IP 地址的占位节点
	ipPattern := regexp.MustCompile(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`)
	if ipPattern.MatchString(name) {
		return true
	}

	domainPattern := regexp.MustCompile(`(?i)[a-zA-Z0-9-]+\.(com|cn|net|org|xyz|io|me|top|pw|cc|info|biz|tv|ws|co|uk)`)
	if domainPattern.MatchString(name) {
		return true
	}

	// 5. [常规防伪] 广告及到期提示关键字
	keywords := []string{
		"到期", "剩余", "流量", "过期", "官网", "套餐", "重置",
		"更新", "群", "广告", "折", "优惠", "福利", "公告",
		"时间", "地址", "频道", "失联", "防联",
	}
	for _, kw := range keywords {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

// ------------------- [名称获取与清洗引擎] -------------------

// FetchSubscriptionName 尝试从订阅链接响应头获取名称
func FetchSubscriptionName(subURL string) string {
	if err := validateAirportSubURL(subURL); err != nil {
		return ""
	}
	client := newAirportHTTPClient(8 * time.Second)
	defer client.CloseIdleConnections()
	req, err := http.NewRequest("GET", subURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Clash/1.18.0")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	if title := resp.Header.Get("Profile-Title"); title != "" {
		if decoded, err := url.QueryUnescape(title); err == nil {
			return decoded
		}
		return title
	}

	cd := resp.Header.Get("Content-Disposition")
	if cd != "" {
		if strings.Contains(cd, "filename*=") {
			parts := strings.Split(cd, "filename*=")
			if len(parts) > 1 {
				val := strings.TrimSpace(parts[1])
				if strings.HasPrefix(strings.ToLower(val), "utf-8''") {
					val = val[7:]
				}
				if decoded, err := url.PathUnescape(val); err == nil {
					return strings.TrimSuffix(decoded, ".yaml")
				}
			}
		} else if strings.Contains(cd, "filename=") {
			parts := strings.Split(cd, "filename=")
			if len(parts) > 1 {
				name := strings.Trim(strings.TrimSpace(parts[1]), `"; `)
				return strings.TrimSuffix(name, ".yaml")
			}
		}
	}

	return ""
}

// cleanNodeName 清理节点名称，去除首尾和开头的无意义符号
func cleanNodeName(name string) string {
	name = strings.TrimSpace(name)
	// 去除开头的无意义符号（横杠、下划线、竖线、星号等）以及它们附带的空格(含全角)
	name = strings.TrimLeft(name, "-_|=+* \t　")
	name = strings.TrimSpace(name)
	if name == "" {
		return "未命名节点"
	}
	return name
}

// ------------------- [解析与转换逻辑] -------------------

func isClashYAML(content string) bool {
	return strings.Contains(content, "proxies:")
}

// parseBase64Sub 解析传统 Base64 或纯文本 URI 列表订阅
func parseBase64Sub(content string) []NodeItem {
	parseLines := func(raw string) []NodeItem {
		raw = strings.TrimPrefix(raw, "\xef\xbb\xbf")
		lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
		var result []NodeItem
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			node := ParseLinkToClashNode(line, "")
			if node != nil {
				cleanName := cleanNodeName(node.Name)
				result = append(result, NodeItem{
					Name:     cleanName,
					Protocol: node.Type,
					Link:     line,
					Server:   node.Server, // 提取服务器地址供鉴定
					Port:     node.Port,   // 提取端口供鉴定
				})
			}
		}
		return result
	}

	if decoded := safeBase64Decode(content); decoded != "" {
		if items := parseLines(decoded); len(items) > 0 {
			return items
		}
	}
	// 回退解析纯文本 URI 行（部分机场或订阅转换返回未 Base64 编码的 URI 列表）
	return parseLines(content)
}

// parseClashYAML 解析 Clash YAML 并转换回分享链接
func parseClashYAML(content []byte) ([]NodeItem, error) {
	var raw struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(content, &raw); err != nil {
		if logger.Log != nil {
			logger.Log.Error("解析 Clash 订阅 YAML 失败", "error", err)
		}
		return nil, err
	}

	var result []NodeItem
	for _, p := range raw.Proxies {
		name := getString(p["name"])
		server := getString(p["server"])
		if name == "" || server == "" {
			continue
		}

		cleanName := cleanNodeName(name)
		link := convertClashProxyToLink(p, cleanName)

		if link != "" {
			result = append(result, NodeItem{
				Name:     cleanName,
				Protocol: getString(p["type"]),
				Link:     link,
				Server:   server,            // 已在上方提取，直接传入
				Port:     getInt(p["port"]), // 直接提取端口
			})
		}
	}
	return result, nil
}

// convertClashProxyToLink 核心转换器：Clash Map -> 标准 URI
func convertClashProxyToLink(p map[string]interface{}, cleanName string) string {
	protoType := getString(p["type"])
	server := getString(p["server"])
	port := getInt(p["port"])
	if port < 1 || port > 65535 {
		return ""
	}

	switch protoType {
	case "ss":
		cipher := getString(p["cipher"])
		password := getString(p["password"])
		return sharelink.Shadowsocks(cipher, password, server, port, cleanName)

	case "trojan":
		password := getString(p["password"])
		sni := getString(p["sni"])
		if sni == "" {
			sni = getString(p["servername"])
		}
		network := getString(p["network"])
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if network == "ws" {
			if wsOpts, ok := p["ws-opts"].(map[string]interface{}); ok {
				if getBool(wsOpts["v2ray-http-upgrade"]) {
					q.Set("type", "httpupgrade")
				} else {
					q.Set("type", "ws")
				}
				if path := getString(wsOpts["path"]); path != "" {
					q.Set("path", path)
				}
				if headers, ok := wsOpts["headers"].(map[string]interface{}); ok {
					if host := getString(headers["Host"]); host != "" {
						q.Set("host", host)
					}
				}
			} else {
				q.Set("type", "ws")
			}
		} else if network == "grpc" {
			q.Set("type", "grpc")
			if grpcOpts, ok := p["grpc-opts"].(map[string]interface{}); ok {
				if svc := getString(grpcOpts["grpc-service-name"]); svc != "" {
					q.Set("serviceName", svc)
				}
			}
		} else if network != "" {
			q.Set("type", network)
		}
		if alpn := getStringSlice(p["alpn"]); len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		if fp := getString(p["client-fingerprint"]); fp != "" {
			q.Set("fp", fp)
		}
		if getBool(p["skip-cert-verify"]) {
			q.Set("allowInsecure", "1")
		}
		u := url.URL{
			Scheme:   "trojan",
			User:     url.User(password),
			Host:     net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port)),
			RawQuery: q.Encode(),
			Fragment: cleanName,
		}
		return u.String()

	case "vmess":
		uuid := getString(p["uuid"])
		cipher := getString(p["cipher"])
		if cipher == "" {
			cipher = "auto"
		}
		network := getString(p["network"])
		if network == "" {
			network = "tcp"
		}

		vj := map[string]interface{}{
			"v":    "2",
			"ps":   cleanName,
			"add":  server,
			"port": port,
			"id":   uuid,
			"aid":  getInt(p["alterId"]),
			"scy":  cipher,
			"net":  network,
			"type": "none",
			"host": "",
			"path": "",
			"tls":  "",
			"sni":  "",
		}

		if getBool(p["tls"]) {
			vj["tls"] = "tls"
			vj["allowInsecure"] = getBool(p["skip-cert-verify"])
			if alpn := getStringSlice(p["alpn"]); len(alpn) > 0 {
				vj["alpn"] = strings.Join(alpn, ",")
			}
			if sni := getString(p["servername"]); sni != "" {
				vj["sni"] = sni
			}
		}

		if network == "ws" {
			if wsOpts, ok := p["ws-opts"].(map[string]interface{}); ok {
				if getBool(wsOpts["v2ray-http-upgrade"]) {
					vj["net"] = "httpupgrade"
				}
				if path := getString(wsOpts["path"]); path != "" {
					vj["path"] = path
				}
				if headers, ok := wsOpts["headers"].(map[string]interface{}); ok {
					if host := getString(headers["Host"]); host != "" {
						vj["host"] = host
					}
				}
			}
		} else if network == "http" {
			// VMess URIs carry one HTTP path and host.
			opts, _ := p["http-opts"].(map[string]interface{})
			headers, _ := opts["headers"].(map[string]interface{})
			vj["path"] = firstStringOption(opts["path"])
			vj["host"] = firstStringOption(headers["Host"])
		} else if network == "grpc" {
			if grpcOpts, ok := p["grpc-opts"].(map[string]interface{}); ok {
				if svc := getString(grpcOpts["grpc-service-name"]); svc != "" {
					vj["path"] = svc
				}
			}
		}

		jsonBytes, _ := json.Marshal(vj)
		return "vmess://" + base64.StdEncoding.EncodeToString(jsonBytes)

	case "vless":
		uuid := getString(p["uuid"])
		network := getString(p["network"])
		q := url.Values{}
		q.Set("encryption", "none")

		if network == "ws" {
			if wsOpts, ok := p["ws-opts"].(map[string]interface{}); ok {
				if getBool(wsOpts["v2ray-http-upgrade"]) {
					q.Set("type", "httpupgrade")
				} else {
					q.Set("type", "ws")
				}
				if path := getString(wsOpts["path"]); path != "" {
					q.Set("path", path)
				}
				if headers, ok := wsOpts["headers"].(map[string]interface{}); ok {
					if host := getString(headers["Host"]); host != "" {
						q.Set("host", host)
					}
				}
			} else {
				q.Set("type", "ws")
			}
		} else if network == "grpc" {
			q.Set("type", "grpc")
			if grpcOpts, ok := p["grpc-opts"].(map[string]interface{}); ok {
				if svc := getString(grpcOpts["grpc-service-name"]); svc != "" {
					q.Set("serviceName", svc)
				}
			}
		} else if network != "" {
			q.Set("type", network)
		}

		if sni := getString(p["servername"]); sni != "" {
			q.Set("sni", sni)
		}
		if flow := getString(p["flow"]); flow != "" {
			q.Set("flow", flow)
		}
		if pe := getString(p["packet-encoding"]); pe != "" {
			q.Set("packetEncoding", pe)
		}
		if alpn := getStringSlice(p["alpn"]); len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		if fp := getString(p["client-fingerprint"]); fp != "" {
			q.Set("fp", fp)
		}
		if getBool(p["skip-cert-verify"]) {
			q.Set("allowInsecure", "1")
		}

		if ropts, ok := p["reality-opts"].(map[string]interface{}); ok && len(ropts) > 0 {
			q.Set("security", "reality")
			if pbk := getString(ropts["public-key"]); pbk != "" {
				q.Set("pbk", pbk)
			}
			if sid := getString(ropts["short-id"]); sid != "" {
				q.Set("sid", sid)
			}
		} else if getBool(p["tls"]) {
			q.Set("security", "tls")
		}

		host := strings.Trim(server, "[]")
		return fmt.Sprintf("vless://%s@%s?%s#%s", url.PathEscape(uuid), net.JoinHostPort(host, strconv.Itoa(port)), q.Encode(), url.PathEscape(cleanName))

	case "hysteria2", "hy2":
		password := getString(p["password"])
		if password == "" {
			return ""
		}
		q := url.Values{}
		if sni := getString(p["sni"]); sni != "" {
			q.Set("sni", sni)
		} else if sni := getString(p["servername"]); sni != "" {
			q.Set("sni", sni)
		}
		if getBool(p["skip-cert-verify"]) {
			q.Set("insecure", "1")
		}
		if obfs := getString(p["obfs"]); obfs != "" {
			q.Set("obfs", obfs)
		}
		if obfsPwd := getString(p["obfs-password"]); obfsPwd != "" {
			q.Set("obfs-password", obfsPwd)
		}
		if alpn := getStringSlice(p["alpn"]); len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		host := strings.Trim(server, "[]")
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if qs := q.Encode(); qs != "" {
			return fmt.Sprintf("hysteria2://%s@%s?%s#%s", url.PathEscape(password), addr, qs, url.PathEscape(cleanName))
		}
		return fmt.Sprintf("hysteria2://%s@%s#%s", url.PathEscape(password), addr, url.PathEscape(cleanName))

	case "tuic":
		uuid := getString(p["uuid"])
		password := getString(p["password"])
		if uuid == "" {
			return ""
		}
		q := url.Values{}
		if sni := getString(p["sni"]); sni != "" {
			q.Set("sni", sni)
		} else if sni := getString(p["servername"]); sni != "" {
			q.Set("sni", sni)
		}
		if getBool(p["skip-cert-verify"]) {
			q.Set("allow_insecure", "1")
		}
		if cc := getString(p["congestion-controller"]); cc != "" {
			q.Set("congestion_control", cc)
		}
		if mode := getString(p["udp-relay-mode"]); mode != "" {
			q.Set("udp_relay_mode", mode)
		}
		if alpn := getStringSlice(p["alpn"]); len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		host := strings.Trim(server, "[]")
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		userInfo := url.PathEscape(uuid)
		if password != "" {
			userInfo += ":" + url.PathEscape(password)
		}
		if qs := q.Encode(); qs != "" {
			return fmt.Sprintf("tuic://%s@%s?%s#%s", userInfo, addr, qs, url.PathEscape(cleanName))
		}
		return fmt.Sprintf("tuic://%s@%s#%s", userInfo, addr, url.PathEscape(cleanName))

	case "anytls":
		password := getString(p["password"])
		if password == "" {
			return ""
		}
		q := url.Values{}
		if sni := getString(p["sni"]); sni != "" {
			q.Set("sni", sni)
		} else if sni := getString(p["servername"]); sni != "" {
			q.Set("sni", sni)
		}
		if getBool(p["skip-cert-verify"]) {
			q.Set("insecure", "1")
		}
		if alpn := getStringSlice(p["alpn"]); len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		if fp := getString(p["client-fingerprint"]); fp != "" {
			q.Set("fp", fp)
		}
		host := strings.Trim(server, "[]")
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if qs := q.Encode(); qs != "" {
			return fmt.Sprintf("anytls://%s@%s?%s#%s", url.PathEscape(password), addr, qs, url.PathEscape(cleanName))
		}
		return fmt.Sprintf("anytls://%s@%s#%s", url.PathEscape(password), addr, url.PathEscape(cleanName))

	case "ssr":
		cipher := getString(p["cipher"])
		password := getString(p["password"])
		protocol := getString(p["protocol"])
		obfs := getString(p["obfs"])
		if cipher == "" || password == "" || protocol == "" || obfs == "" {
			return ""
		}
		b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		params := make([]string, 0, 3)
		if pp := getString(p["protocol-param"]); pp != "" {
			params = append(params, "protoparam="+b64(pp))
		}
		if op := getString(p["obfs-param"]); op != "" {
			params = append(params, "obfsparam="+b64(op))
		}
		if cleanName != "" {
			params = append(params, "remarks="+b64(cleanName))
		}
		raw := fmt.Sprintf("%s:%d:%s:%s:%s:%s", strings.Trim(server, "[]"), port, protocol, cipher, obfs, b64(password))
		if len(params) > 0 {
			raw += "/?" + strings.Join(params, "&")
		}
		return "ssr://" + b64(raw)

	case "socks5":
		host := strings.Trim(server, "[]")
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		u := getString(p["username"])
		pw := getString(p["password"])
		if u != "" || pw != "" {
			return fmt.Sprintf("socks5://%s:%s@%s#%s", url.PathEscape(u), url.PathEscape(pw), addr, url.PathEscape(cleanName))
		}
		return fmt.Sprintf("socks5://%s#%s", addr, url.PathEscape(cleanName))

	case "http":
		scheme := "http"
		if getBool(p["tls"]) {
			scheme = "https"
		}
		host := strings.Trim(server, "[]")
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		u := getString(p["username"])
		pw := getString(p["password"])
		if u != "" || pw != "" {
			return fmt.Sprintf("%s://%s:%s@%s#%s", scheme, url.PathEscape(u), url.PathEscape(pw), addr, url.PathEscape(cleanName))
		}
		return fmt.Sprintf("%s://%s#%s", scheme, addr, url.PathEscape(cleanName))

	default:
		// 暂不支持或不需要的协议
		return ""
	}
}

// ------------------- [安全类型断言助手] -------------------

func getInt(v interface{}) int {
	switch val := v.(type) {
	case int:
		return val
	case float64:
		if float64(int(val)) != val {
			return 0
		}
		return int(val)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return 0
		}
		return n
	case int64:
		return int(val)
	default:
		return 0
	}
}

func getString(v interface{}) string {
	if val, ok := v.(string); ok {
		return val
	}
	return ""
}

func getBool(v interface{}) bool {
	if val, ok := v.(bool); ok {
		return val
	}
	return false
}

func firstStringOption(v any) string {
	if values := getStringSlice(v); len(values) > 0 {
		return values[0]
	}
	return getString(v)
}

func getStringSlice(v interface{}) []string {
	switch val := v.(type) {
	case []string:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []interface{}:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s := strings.TrimSpace(getString(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
