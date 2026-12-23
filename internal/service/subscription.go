package service

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"wirearc/internal/database"
	"wirearc/internal/logger"

	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

// ClashProvider 是用于生成 0.yaml / 1.yaml 的根结构
type ClashProvider struct {
	Proxies []*ClashNode `yaml:"proxies"`
}

const (
	SubV2RayIncludeLandingKey = "sub_v2ray_include_landing"
	SubNodeVisibilityKey      = "sub_node_visibility"
)

var ErrSubscriptionVisibilityConfig = errors.New("订阅显隐配置读取失败")

// SubscriptionVisibilityConfig 控制订阅中节点的显隐规则（与节点运行态/WG 解耦）
type SubscriptionVisibilityConfig struct {
	V2RayIncludeLanding bool            `json:"v2ray_include_landing"`
	NodeOverrides       map[string]bool `json:"node_overrides"`
}

// LoadSubscriptionVisibilityConfig 从 SysConfig 读取订阅显隐配置。
// 首次使用、配置项尚不存在时返回产品默认值；数据库读取失败或已有 JSON 损坏时
// 返回明确错误，防止 fail-open 泄露管理员已隐藏的节点。
func LoadSubscriptionVisibilityConfig() (SubscriptionVisibilityConfig, error) {
	return LoadSubscriptionVisibilityConfigWithDB(database.DB)
}

// LoadSubscriptionVisibilityConfigWithDB 使用指定数据库连接/事务读取订阅显隐配置。
func LoadSubscriptionVisibilityConfigWithDB(db *gorm.DB) (SubscriptionVisibilityConfig, error) {
	cfg := SubscriptionVisibilityConfig{
		V2RayIncludeLanding: false,
		NodeOverrides:       make(map[string]bool),
	}
	if db == nil {
		return cfg, fmt.Errorf("%w: database unavailable", ErrSubscriptionVisibilityConfig)
	}
	var rows []database.SysConfig
	if err := db.Where("key IN ?", []string{SubV2RayIncludeLandingKey, SubNodeVisibilityKey}).Find(&rows).Error; err != nil {
		return cfg, fmt.Errorf("%w: %v", ErrSubscriptionVisibilityConfig, err)
	}
	for _, row := range rows {
		switch row.Key {
		case SubV2RayIncludeLandingKey:
			val := strings.TrimSpace(row.Value)
			switch strings.ToLower(val) {
			case "", "false":
				cfg.V2RayIncludeLanding = false
			case "true":
				cfg.V2RayIncludeLanding = true
			default:
				return cfg, fmt.Errorf("%w: invalid %s value", ErrSubscriptionVisibilityConfig, SubV2RayIncludeLandingKey)
			}
		case SubNodeVisibilityKey:
			raw := strings.TrimSpace(row.Value)
			if raw != "" {
				var parsed map[string]bool
				if err := json.Unmarshal([]byte(raw), &parsed); err != nil || parsed == nil {
					return cfg, fmt.Errorf("%w: invalid %s json", ErrSubscriptionVisibilityConfig, SubNodeVisibilityKey)
				}
				cfg.NodeOverrides = parsed
			}
		}
	}
	return cfg, nil
}

// ShouldIncludeNodeInV2RaySub 判断节点是否应出现在通用 V2Ray / 小火箭订阅中。
// 规则：
//   - 被显式覆盖（NodeOverrides[uuid]）时以用户勾选为准；
//   - 未覆盖时：直连节点默认导出，落地节点默认隐藏（除非启用 V2RayIncludeLanding）。
func (c SubscriptionVisibilityConfig) ShouldIncludeNodeInV2RaySub(node database.NodePool, includeLandingOverride *bool) bool {
	if override, ok := c.NodeOverrides[node.UUID]; ok {
		return override
	}
	if node.RoutingType == 2 {
		if includeLandingOverride != nil {
			return *includeLandingOverride
		}
		return c.V2RayIncludeLanding
	}
	return true
}

// ShouldIncludeNodeInClashSub 判断节点是否应出现在 Clash 对应分组（1=直连/2=落地）订阅中。
// 仅当用户在订阅分发中心显式取消勾选（override == false）时隐藏。
func (c SubscriptionVisibilityConfig) ShouldIncludeNodeInClashSub(nodeUUID string) bool {
	if override, ok := c.NodeOverrides[nodeUUID]; ok && !override {
		return false
	}
	return true
}

func formatWGSubscriptionName(node *database.NodePool, useFlag bool) string {
	baseName := "WG"
	if node != nil && strings.TrimSpace(node.Name) != "" {
		baseName = strings.TrimSpace(node.Name)
		upper := strings.ToUpper(baseName)
		if !strings.HasSuffix(upper, " WG") && !strings.HasSuffix(upper, "-WG") && !strings.HasSuffix(upper, "_WG") && !strings.HasSuffix(upper, "[WG]") {
			baseName = baseName + " WG"
		}
	}
	finalName := baseName
	if useFlag && node != nil && strings.TrimSpace(node.Region) != "" {
		flag := getEmojiFlag(node.Region)
		finalName = fmt.Sprintf("%s %s", flag, strings.ReplaceAll(baseName, flag, ""))
	}
	return strings.TrimSpace(finalName)
}

func lookupNodeByUUID(nodes []database.NodePool, uuid string) *database.NodePool {
	for i := range nodes {
		if nodes[i].UUID == uuid {
			return &nodes[i]
		}
	}
	if database.DB != nil && uuid != "" {
		var n database.NodePool
		if err := database.DB.First(&n, "uuid = ?", uuid).Error; err == nil {
			return &n
		}
	}
	return nil
}

// GenerateRawNodesYAML 动态生成指定路由类型的节点 YAML
// routingType: 1=直连, 2=落地
func GenerateRawNodesYAML(routingType int, useFlag bool) (string, error) {
	var nodes []database.NodePool
	// 按照 SortIndex 排序获取节点
	if err := database.DB.Where("routing_type = ? AND is_blocked = ?", routingType, false).
		Order("sort_index ASC").Find(&nodes).Error; err != nil {
		logger.Log.Error("从数据库获取 Raw 节点列表失败", "error", err, "routing_type", routingType)
		return "", err
	}

	visCfg, err := LoadSubscriptionVisibilityConfig()
	if err != nil {
		logger.Log.Error("读取订阅显隐配置失败，拒绝生成 Raw 节点列表", "error", err, "routing_type", routingType)
		return "", err
	}

	var strategyConfig database.SysConfig
	database.DB.Where("key = ?", "pref_ip_strategy").First(&strategyConfig)
	ipStrategy := strategyConfig.Value
	if ipStrategy == "" {
		ipStrategy = "ipv4_prefer"
	}

	var forcePrefixConfig database.SysConfig
	database.DB.Where("key = ?", "pref_force_protocol_prefix").First(&forcePrefixConfig)
	forcePrefix := forcePrefixConfig.Value == "true"

	var proxyList []*ClashNode

	for i := range nodes {
		node := &nodes[i]
		if !visCfg.ShouldIncludeNodeInClashSub(node.UUID) {
			continue
		}
		if shouldExcludeNodeByTrafficThreshold(node) {
			continue
		}
		realityAllowed := WGRealitySubscriptionAllowed(node.UUID)
		landingSSBlocked := WGLandingSSSubscriptionBlocked(node.UUID)
		enabledProtocolCount := 0
		for p, l := range node.Links {
			if p == "reality" && !realityAllowed {
				continue
			}
			if p == "ss" && landingSSBlocked {
				continue
			}
			if strings.TrimSpace(l) == "" {
				continue
			}
			if !contains(node.DisabledLinks, p) && shouldIncludeProtocolInSubscription(*node, p) {
				enabledProtocolCount++
			}
		}

		for proto, link := range node.Links {
			if proto == "reality" && !realityAllowed {
				continue
			}
			if proto == "ss" && landingSSBlocked {
				continue
			}
			if strings.TrimSpace(link) == "" {
				continue // Agent 尚未上报该协议链接，跳过
			}
			if contains(node.DisabledLinks, proto) {
				continue
			}
			if !shouldIncludeProtocolInSubscription(*node, proto) {
				continue
			}

			// Get protocol-level IP mode (default 3: dual-stack if not mapped)
			protoIPMode := 3
			if m, ok := node.LinkIPModes[proto]; ok && m != 0 {
				protoIPMode = m
			}
			ipOptions := determineIPs(*node, ipStrategy, protoIPMode, link)

			// 根据 IP 策略可能生成 1 个，也可能生成 2 个(双栈)，也可能跳过(0个)
			for _, ipOpt := range ipOptions {
				var baseName string
				if forcePrefix || enabledProtocolCount > 1 {
					baseName = fmt.Sprintf("%s-%s%s", strings.ToLower(proto), node.Name, ipOpt.Suffix)
				} else {
					baseName = fmt.Sprintf("%s%s", node.Name, ipOpt.Suffix)
				}
				proxyNode := ParseProxyLink(link, baseName, node.Region, useFlag)
				if proxyNode != nil {
					targetHost := resolveNodeAccelerateHost(*node, proto, ipOpt.IP)
					if targetHost != "" {
						proxyNode.Server = targetHost // 覆盖 Clash 解析后的 Server IP / 域名
						if shouldUseTunnelForSubscription(*node, proto) {
							proxyNode.Port = resolveTunnelEdgePortForProto(proto, proxyNode.Port)
							applyTunnelHostToClashNode(proxyNode, targetHost)
							// 全局优选 IP：开启后按节点/协议地址族约束选用匹配的优选 IP，SNI 保持 Tunnel 域名
							if IsApplyToTunnelNodesEnabled() {
								if optIP, err := resolveTunnelIPOptForOption(*node, ipStrategy, protoIPMode, ipOpt); err == nil && optIP != "" {
									proxyNode.Server = optIP
									// SNI 已在 applyTunnelHostToClashNode 中设置为 tunnel 域名，保持不变
								}
							}
						}
					}
					proxyList = append(proxyList, proxyNode)
				}
			}
		}
	}

	// 注入机场订阅节点 (Airport Nodes)
	var airportNodes []database.AirportNode
	// 根据 routingType (1=直连, 2=落地) 获取启用的机场节点，并按订阅源和原始顺序排序
	if err := database.DB.Where("routing_type = ?", routingType).
		Order("sub_id, original_index ASC").Find(&airportNodes).Error; err == nil {

		for _, anode := range airportNodes {
			// 解析机场原始链接 (vmess://, ss:// 等) 为 Clash 对象
			// 注意：这里不需要 suffix，直接使用原始链接解析
			proxyNode := ParseLinkToClashNode(anode.Link, "")

			if proxyNode != nil {
				// 强制使用数据库中保存的名称 (用户可能重命名过，且用于去重/管理)
				proxyNode.Name = anode.Name

				// 机场节点通常自带 IP 或域名，直接加入列表
				proxyList = append(proxyList, proxyNode)
			}
		}
	}

	// 注入自定义节点 (Custom Nodes)
	var customNodes []database.CustomNode
	// routingType: 1=直连, 2=落地; 屏蔽(0)的不加入订阅
	if err := database.DB.Where("routing_type = ?", routingType).
		Order("created_at ASC").Find(&customNodes).Error; err == nil {

		for _, cnode := range customNodes {
			proxyNode := ParseLinkToClashNode(cnode.Link, "")
			if proxyNode != nil {
				// 使用链接中解析出的原始名称；无名称时回退自定义节点名称，避免输出空 name
				if cnode.Name != "" && cnode.Name != "自定义节点" {
					proxyNode.Name = cnode.Name
				} else if strings.TrimSpace(proxyNode.Name) == "" {
					if strings.TrimSpace(cnode.Name) != "" {
						proxyNode.Name = cnode.Name
					} else {
						proxyNode.Name = "自定义节点"
					}
				}
				proxyList = append(proxyList, proxyNode)
			}
		}
	}

	// Pair-owned links are ephemeral subscription output, never NodePool.Links or CustomNode rows.
	for _, entry := range wgActiveSubscriptionEntries(routingType) {
		if !visCfg.ShouldIncludeNodeInClashSub(entry.EntryUUID) {
			continue
		}
		entryNode := lookupNodeByUUID(nodes, entry.EntryUUID)
		if node := ParseLinkToClashNode(entry.Link, ""); node != nil {
			if entryNode != nil {
				node.Name = formatWGSubscriptionName(entryNode, useFlag)
			}
			proxyList = append(proxyList, node)
		}
	}

	// 过滤 Mihomo 不支持的代理组合（如 VMess + QUIC），并对全部代理名做去重与保留名保护，
	// 防止同名节点或空名称导致 Clash/Mihomo 拒绝加载整个 proxy-provider。
	if len(proxyList) > 0 {
		seenProxyNames := map[string]int{
			"DIRECT": 1, "REJECT": 1, "REJECT-DROP": 1, "PASS": 1, "GLOBAL": 1, "COMPATIBLE": 1,
			"🇨🇳 大陆": 1, "⛔️ 拒绝连接": 1, "🌐 DNS_Hijack": 1,
			"总模式": 1, "💠 中转选择": 1, "订阅更新": 1, "DNS连接": 1, "漏网之鱼": 1,
		}
		filtered := make([]*ClashNode, 0, len(proxyList))
		for _, p := range proxyList {
			if p == nil {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(p.Type), "vmess") && strings.EqualFold(strings.TrimSpace(p.Network), "quic") {
				continue
			}
			p.Name = dedupeName(sanitizeClientName(p.Name, false), seenProxyNames)
			filtered = append(filtered, p)
		}
		proxyList = filtered
	}

	// An unavailable WG pair must not turn an empty provider into a
	// direct route. A released pair no longer owns either endpoint.
	if len(proxyList) == 0 {
		var held []string
		err := database.DB.Model(&database.WGPair{}).
			Where("status <> ? OR (topology_version = ? AND restore_direct = ?)", "disabled", 2, false).
			Limit(1).Pluck("id", &held).Error
		role := "落地"
		if routingType == 1 {
			role = "中转"
		}
		placeholder := &ClashNode{Name: "⚠️ 无" + role + "-自动直连", Type: "direct", UDP: true, ClientFingerprint: "chrome"}
		if err != nil || len(held) != 0 {
			placeholder = &ClashNode{Name: "WG " + role + "暂不可用", Type: "reject"}
		}
		proxyList = append(proxyList, placeholder)
	}

	provider := ClashProvider{Proxies: proxyList}

	// 1. 使用 Encoder 设置缩进为 2 空格 (解决默认4空格的问题)
	var buf bytes.Buffer
	encoder := yaml.NewEncoder(&buf)
	encoder.SetIndent(2)
	if err := encoder.Encode(&provider); err != nil {
		logger.Log.Error("YAML 序列化节点数据失败", "error", err, "routing_type", routingType)
		return "", err
	}
	encoder.Close()

	yamlStr := buf.String()

	// 正则匹配 \U0001F1ED 这类非 BMP Emoji 转义符并将其还原为真实字符。
	// 严禁还原 ASCII / 控制字符 / BMP 标点（< 0x10000），防止后置替换引发 YAML 注入。
	re := regexp.MustCompile(`(\\*)\\U([0-9A-Fa-f]{8})`)
	yamlStr = re.ReplaceAllStringFunc(yamlStr, func(s string) string {
		idx := strings.Index(s, `\U`)
		if idx < 0 || idx%2 != 0 {
			// 前导反斜杠为奇数表示字面量反斜杠，保持原样
			return s
		}
		code, err := strconv.ParseInt(s[idx+2:], 16, 32)
		if err != nil || code < 0x10000 || code > 0x10FFFF {
			return s
		}
		return s[:idx] + string(rune(code))
	})

	return yamlStr, nil
}

// 辅助函数：检查切片是否包含某个元素
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// GenerateV2RaySubBase64 生成通用 Base64 订阅（默认隐藏落地节点，并遵循订阅节点勾选配置）
func GenerateV2RaySubBase64(useFlag bool) (string, error) {
	return GenerateV2RaySubBase64WithOptions(useFlag, nil)
}

// GenerateV2RaySubBase64WithOptions 生成通用 Base64 订阅，可选按请求覆盖是否包含落地节点。
func GenerateV2RaySubBase64WithOptions(useFlag bool, includeLandingOverride *bool) (string, error) {
	lines, err := collectSubscriptionLinks(useFlag, includeLandingOverride)
	if err != nil {
		return "", err
	}
	// 用换行符拼接并进行 Base64 编码
	rawStr := strings.Join(lines, "\n")
	b64Str := base64.StdEncoding.EncodeToString([]byte(rawStr))

	return b64Str, nil
}

// collectSubscriptionLinks 统一收集当前订阅可见的分享链接（供 V2Ray、Surge、sing-box、Loon、Quantumult X 复用）。
func collectSubscriptionLinks(useFlag bool, includeLandingOverride *bool) ([]string, error) {
	var nodes []database.NodePool
	// 取出直连(1)和落地(2)的节点，排除被屏蔽的
	if err := database.DB.Where("routing_type IN ? AND is_blocked = ?", []int{1, 2}, false).
		Order("sort_index ASC").Find(&nodes).Error; err != nil {
		logger.Log.Error("从数据库获取全量聚合节点失败", "error", err)
		return nil, err
	}

	visCfg, err := LoadSubscriptionVisibilityConfig()
	if err != nil {
		logger.Log.Error("读取订阅显隐配置失败，拒绝生成 V2Ray 订阅", "error", err)
		return nil, err
	}
	includeLandingEffective := visCfg.V2RayIncludeLanding
	if includeLandingOverride != nil {
		includeLandingEffective = *includeLandingOverride
	}

	var strategyConfig database.SysConfig
	database.DB.Where("key = ?", "pref_ip_strategy").First(&strategyConfig)
	ipStrategy := strategyConfig.Value
	if ipStrategy == "" {
		ipStrategy = "ipv4_prefer"
	}

	var forcePrefixConfig database.SysConfig
	database.DB.Where("key = ?", "pref_force_protocol_prefix").First(&forcePrefixConfig)
	forcePrefix := forcePrefixConfig.Value == "true"

	var lines []string

	for i := range nodes {
		node := &nodes[i]
		if !visCfg.ShouldIncludeNodeInV2RaySub(*node, includeLandingOverride) {
			continue
		}
		if shouldExcludeNodeByTrafficThreshold(node) {
			continue
		}
		realityAllowed := WGRealitySubscriptionAllowed(node.UUID)
		landingSSBlocked := WGLandingSSSubscriptionBlocked(node.UUID)
		enabledProtocolCount := 0
		for p, l := range node.Links {
			if p == "reality" && !realityAllowed {
				continue
			}
			if p == "ss" && landingSSBlocked {
				continue
			}
			if strings.TrimSpace(l) == "" {
				continue
			}
			if !contains(node.DisabledLinks, p) && shouldIncludeProtocolInSubscription(*node, p) {
				enabledProtocolCount++
			}
		}

		for proto, link := range node.Links {
			if proto == "reality" && !realityAllowed {
				continue
			}
			if proto == "ss" && landingSSBlocked {
				continue
			}
			if strings.TrimSpace(link) == "" {
				continue // Agent 尚未上报该协议链接，跳过
			}
			if contains(node.DisabledLinks, proto) {
				continue
			}
			if !shouldIncludeProtocolInSubscription(*node, proto) {
				continue
			}

			// Get protocol-level IP mode (default 3: dual-stack if not mapped)
			protoIPMode := 3
			if m, ok := node.LinkIPModes[proto]; ok && m != 0 {
				protoIPMode = m
			}
			ipOptions := determineIPs(*node, ipStrategy, protoIPMode, link)

			for _, ipOpt := range ipOptions {
				var baseName string
				if forcePrefix || enabledProtocolCount > 1 {
					baseName = fmt.Sprintf("%s-%s%s", strings.ToLower(proto), node.Name, ipOpt.Suffix)
				} else {
					baseName = fmt.Sprintf("%s%s", node.Name, ipOpt.Suffix)
				}
				finalName := baseName
				if useFlag && node.Region != "" {
					flag := getEmojiFlag(node.Region)
					finalName = fmt.Sprintf("%s %s", flag, strings.ReplaceAll(baseName, flag, ""))
				}
				finalName = strings.TrimSpace(finalName)

				cleanLink := strings.Split(link, "#")[0]

				// 核心：使用刚才写的替换引擎，重构链接
				targetHost := resolveNodeAccelerateHost(*node, proto, ipOpt.IP)
				targetLink := ReplaceLinkIP(cleanLink, targetHost)
				if shouldUseTunnelForSubscription(*node, proto) {
					targetLink = ReplaceLinkPort(targetLink, resolveTunnelEdgePortForProto(proto, 0))
					// 全局优选 IP：开启后按节点/协议地址族约束选用匹配的优选 IP，SNI 保持 Tunnel 域名
					if IsApplyToTunnelNodesEnabled() {
						if optIP, err := resolveTunnelIPOptForOption(*node, ipStrategy, protoIPMode, ipOpt); err == nil && optIP != "" {
							targetLink = ReplaceLinkIP(targetLink, optIP)
						}
					}
					targetLink = ReplaceLinkSNIAndHost(targetLink, targetHost)
				}

				// VMess 命名必须写回 JSON 的 ps 字段，避免部分 V2Ray 客户端对 #fragment 兼容性差
				if strings.HasPrefix(strings.ToLower(targetLink), "vmess://") {
					lines = append(lines, RenameNodeLink(targetLink, finalName))
					continue
				}

				safeName := strings.ReplaceAll(url.QueryEscape(finalName), "+", "%20")
				lines = append(lines, fmt.Sprintf("%s#%s", targetLink, safeName))
			}
		}
	}

	allowedRoutingTypes := []int{1}
	if includeLandingEffective {
		allowedRoutingTypes = []int{1, 2}
	}

	// 注入机场订阅节点 (Airport Nodes)
	var airportNodes []database.AirportNode
	if err := database.DB.Where("routing_type IN ?", allowedRoutingTypes).
		Order("sub_id, original_index ASC").Find(&airportNodes).Error; err == nil {

		for _, anode := range airportNodes {
			// 核心：使用重命名引擎，确保订阅出来的链接名称与数据库中一致
			// RenameNodeLink 函数位于 links.go 中
			finalLink := RenameNodeLink(anode.Link, anode.Name)

			// 追加到订阅列表
			lines = append(lines, finalLink)
		}
	}

	// 注入自定义节点 (Custom Nodes) - 默认随直连/落地筛选策略输出
	var customNodes []database.CustomNode
	if err := database.DB.Where("routing_type IN ?", allowedRoutingTypes).
		Order("created_at ASC").Find(&customNodes).Error; err == nil {

		for _, cnode := range customNodes {
			// 直接使用原始链接，保留链接中的名称
			lines = append(lines, strings.TrimSpace(cnode.Link))
		}
	}

	lines = append(lines, allForwardV2RayLinks(visCfg, includeLandingOverride)...)
	for _, entry := range wgActiveSubscriptionEntries(0) {
		entryNode := lookupNodeByUUID(nodes, entry.EntryUUID)
		if entryNode != nil && !visCfg.ShouldIncludeNodeInV2RaySub(*entryNode, includeLandingOverride) {
			continue
		}
		cleanLink := strings.Split(entry.Link, "#")[0]
		finalName := formatWGSubscriptionName(entryNode, useFlag)
		safeName := strings.ReplaceAll(url.QueryEscape(finalName), "+", "%20")
		lines = append(lines, fmt.Sprintf("%s#%s", cleanLink, safeName))
	}

	return lines, nil
}

// resolveNodeAccelerateHost 返回 Tunnel 加速时使用的域名。
// 域名格式与 buildTunnelHostForProtocol 保持一致，使用扁平化一级子域名：
//
//	abc123-vmess-wst.example.com  ✅ 被 *.example.com 通配证书覆盖
func resolveNodeAccelerateHost(node database.NodePool, proto string, fallbackIP string) string {
	if !node.TunnelEnabled {
		return fallbackIP
	}
	tunnelDomain := strings.TrimSpace(node.TunnelDomain)
	if tunnelDomain == "" {
		return fallbackIP
	}
	if !isTunnelCompatibleProtocolForSub(proto) {
		return fallbackIP
	}
	prefix := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(proto), "_", "-"))
	if prefix == "" {
		return tunnelDomain
	}
	// 将 "abc123.example.com" 拆分为 subdomain="abc123" + parentDomain="example.com"
	dotIndex := strings.Index(tunnelDomain, ".")
	if dotIndex < 0 {
		return prefix + "." + tunnelDomain
	}
	subdomain := tunnelDomain[:dotIndex]
	parentDomain := tunnelDomain[dotIndex+1:]
	// 生成: "abc123-vmess-wst.example.com"
	return subdomain + "-" + prefix + "." + parentDomain
}

// isTunnelCompatibleProtocolForSub 判断该协议是否能走 Tunnel 加速。
// vmess_http（sing-box "http" transport）不兼容 CF Tunnel：cloudflared 作为 HTTP
// 反向代理会解析 HTTP body，VMess 二进制流导致 "unexpected EOF" 错误。
func isTunnelCompatibleProtocolForSub(proto string) bool {
	switch strings.TrimSpace(proto) {
	case "vmess_ws", "vmess_wst", "vmess_hut", "vless_wst", "vless_hut", "trojan_wst", "trojan_hut":
		return true
	default:
		return false
	}
}

func shouldIncludeProtocolInSubscription(node database.NodePool, proto string) bool {
	if !node.TunnelEnabled {
		return true
	}
	if strings.TrimSpace(node.TunnelDomain) == "" {
		return true
	}
	return isTunnelCompatibleProtocolForSub(proto)
}

func shouldExcludeNodeByTrafficThreshold(node *database.NodePool) bool {
	if node == nil {
		return false
	}
	// Totals are flushed periodically, but threshold flags are committed immediately.
	// A subscription read cannot undo a stop or republish a stale cache entry.
	if node.TrafficThresholdReached || node.TrafficThresholdActionPending {
		return true
	}
	if !node.TrafficThresholdEnabled || node.TrafficThresholdPercent <= 0 || node.TrafficLimit <= 0 {
		return false
	}
	used := ComputeTrafficUsedByLimitType(node.TrafficUp, node.TrafficDown, node.TrafficLimitType)
	if used < quotaThresholdBytes(node.TrafficLimit, node.TrafficThresholdPercent) {
		return false
	}
	// Keep the conditional stop and its remote action on the same side of
	// a cycle reset, even when the subscription loaded the node much earlier.
	trafficTransitionMu.RLock()
	defer trafficTransitionMu.RUnlock()
	trafficCycleMu.RLock()
	defer trafficCycleMu.RUnlock()
	return CheckAndHandleNodeTrafficThreshold(node, used, "subscription")
}

func shouldUseTunnelForSubscription(node database.NodePool, proto string) bool {
	if !node.TunnelEnabled {
		return false
	}
	if strings.TrimSpace(node.TunnelDomain) == "" {
		return false
	}
	return isTunnelCompatibleProtocolForSub(proto)
}

func resolveTunnelEdgePortForProto(proto string, fallback int) int {
	switch strings.TrimSpace(proto) {
	case "vmess_ws":
		return 80
	default:
		return 443
	}
}

func applyTunnelHostToClashNode(node *ClashNode, host string) {
	if node == nil || strings.TrimSpace(host) == "" {
		return
	}
	node.ServerName = host
	node.SNI = host

	if node.WSOpts != nil {
		headers, ok := node.WSOpts["headers"].(map[string]string)
		if !ok || headers == nil {
			headers = map[string]string{}
		}
		headers["Host"] = host
		node.WSOpts["headers"] = headers
	}

	if node.HTTPOpts != nil {
		h, ok := node.HTTPOpts["headers"].(map[string]interface{})
		if !ok || h == nil {
			h = map[string]interface{}{}
		}
		h["Host"] = []string{host}
		node.HTTPOpts["headers"] = h
	}
}

type IPOption struct {
	IP     string
	Suffix string // 用于双栈分离时给节点名加后缀
}

func DetermineIPsForTest(node database.NodePool, strategy string, protoIPMode int) []IPOption {
	return determineIPs(node, strategy, protoIPMode, "")
}

func allowedIPFamilies(node database.NodePool, strategy string, protoIPMode int) (allowV4, allowV6 bool) {
	switch node.IPMode {
	case 1:
		strategy = "ipv4_only"
	case 2:
		strategy = "ipv6_only"
	case 3:
		strategy = "dual_stack"
	}
	allowV4 = strategy != "ipv6_only" && (protoIPMode == 1 || protoIPMode == 3)
	allowV6 = strategy != "ipv4_only" && (protoIPMode == 2 || protoIPMode == 3)
	return allowV4, allowV6
}

func resolveTunnelIPOptForOption(node database.NodePool, strategy string, protoIPMode int, ipOpt IPOption) (string, error) {
	allowV4, allowV6 := allowedIPFamilies(node, strategy, protoIPMode)
	wantV4, wantV6 := allowV4, allowV6
	if ip := net.ParseIP(strings.Trim(strings.TrimSpace(ipOpt.IP), "[]")); ip != nil {
		if ip.To4() != nil {
			wantV4, wantV6 = allowV4, false
		} else {
			wantV4, wantV6 = false, allowV6
		}
	} else if ipOpt.Suffix == "-V6" {
		wantV4, wantV6 = false, allowV6
	}
	if !wantV4 && !wantV6 {
		return "", nil
	}
	if wantV4 && wantV6 {
		switch strategy {
		case "ipv6_prefer":
			if ip, err := GetTopIPOptIPForFamily(false, true); err == nil && ip != "" {
				return ip, nil
			}
		case "ipv4_prefer":
			if ip, err := GetTopIPOptIPForFamily(true, false); err == nil && ip != "" {
				return ip, nil
			}
		}
	}
	return GetTopIPOptIPForFamily(wantV4, wantV6)
}

// determineIPs 根据策略计算应该生成哪些 IP
func determineIPs(node database.NodePool, strategy string, protoIPMode int, link string) []IPOption {
	switch node.IPMode {
	case 1:
		strategy = "ipv4_only"
	case 2:
		strategy = "ipv6_only"
	case 3:
		strategy = "dual_stack"
	}
	allowV4, allowV6 := allowedIPFamilies(node, strategy, protoIPMode)
	if !allowV4 && !allowV6 {
		return nil
	}
	if node.IPV4 == "" && node.IPV6 == "" {
		if allowV4 && allowV6 {
			return []IPOption{{}} // Keep the original host, including domain names.
		}
		// With a strict family, only a matching literal in the original link is usable.
		source := ParseLinkToClashNode(link, "")
		if source == nil {
			return nil
		}
		ip := net.ParseIP(strings.Trim(source.Server, "[]"))
		if ip == nil {
			return nil
		}
		if ip.To4() != nil && allowV4 {
			return []IPOption{{}}
		}
		if ip.To4() == nil && allowV6 {
			return []IPOption{{Suffix: "-V6"}}
		}
		return nil
	}

	v4 := net.ParseIP(node.IPV4)
	v6 := net.ParseIP(node.IPV6)
	hasV4 := allowV4 && v4.To4() != nil
	hasV6 := allowV6 && v6 != nil && v6.To4() == nil
	var ips []IPOption
	if hasV4 && !(strategy == "ipv6_prefer" && hasV6) {
		ips = append(ips, IPOption{IP: node.IPV4})
	}
	if hasV6 && (!hasV4 || strategy == "dual_stack" || strategy == "ipv6_prefer") {
		ips = append(ips, IPOption{IP: node.IPV6, Suffix: "-V6"})
	}
	return ips
}

// ParseProxyLink 解析链接并强制覆盖合并后的完美名称
func ParseProxyLink(link string, baseName string, region string, useFlag bool) *ClashNode {
	finalName := baseName
	if useFlag && region != "" {
		flag := getEmojiFlag(region)
		if flag != "" {
			finalName = flag + " " + finalName
		}
	}

	// 调用 links.go 里的核心解析函数
	node := ParseLinkToClashNode(link, "")
	if node != nil {
		node.Name = finalName // 直接强行覆盖为组合好的名字
	}
	return node
}

// getEmojiFlag 根据 2 位国家/地区代码智能生成 Emoji 国旗
func getEmojiFlag(region string) string {
	if len(region) != 2 {
		return ""
	}
	region = strings.ToUpper(region)
	flag := ""
	for _, char := range region {
		// A 的 ASCII 码是 65，区域指示符 A 是 127462 (0x1F1E6)
		// 127462 - 65 = 127397 (这就是精确的偏移量)
		flag += string(rune(char) + 127397)
	}
	return flag
}

// ReplaceLinkIP 安全替换标准 URI 链接中的 IP / 域名 (不破坏端口和其他参数)
func ReplaceLinkIP(link string, newIP string) string {
	if newIP == "" {
		return link
	}

	lowerLink := strings.ToLower(link)

	// VMess 是 vmess://base64(json) 结构，不能按 URL Host 直接替换
	if strings.HasPrefix(lowerLink, "vmess://") {
		body := safeBase64Decode(link[8:])
		if body == "" {
			return link
		}

		var vj map[string]interface{}
		if err := json.Unmarshal([]byte(body), &vj); err != nil {
			return link
		}

		oldAdd := ""
		if add, ok := vj["add"].(string); ok {
			oldAdd = add
		}

		// vmess JSON 中地址字段不应携带 IPv6 方括号
		rawIP := strings.TrimPrefix(strings.TrimSuffix(newIP, "]"), "[")
		vj["add"] = rawIP

		if host, ok := vj["host"].(string); ok {
			if host == "" || host == oldAdd {
				vj["host"] = rawIP
			}
		}
		if sni, ok := vj["sni"].(string); ok {
			if sni == "" || sni == oldAdd {
				vj["sni"] = rawIP
			}
		}

		newBody, err := json.Marshal(vj)
		if err != nil {
			return link
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(newBody)
	}

	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return link // 解析失败或极其特殊的格式，原样返回防报错
	}

	port := u.Port()
	if port != "" {
		u.Host = net.JoinHostPort(newIP, port)
	} else {
		if strings.Contains(newIP, ":") && !strings.HasPrefix(newIP, "[") {
			u.Host = "[" + newIP + "]"
		} else {
			u.Host = newIP
		}
	}

	return u.String()
}

// ReplaceLinkPort 安全替换标准 URI 链接中的端口。
// 对 vmess://base64(json) 会改写 port 字段；对其他 URI 则改写 Host 的端口。
func ReplaceLinkPort(link string, newPort int) string {
	if newPort <= 0 {
		return link
	}

	lowerLink := strings.ToLower(link)

	if strings.HasPrefix(lowerLink, "vmess://") {
		body := safeBase64Decode(link[8:])
		if body == "" {
			return link
		}

		var vj map[string]interface{}
		if err := json.Unmarshal([]byte(body), &vj); err != nil {
			return link
		}

		vj["port"] = strconv.Itoa(newPort)

		newBody, err := json.Marshal(vj)
		if err != nil {
			return link
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(newBody)
	}

	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return link
	}

	hostname := u.Hostname()
	if hostname == "" {
		return link
	}
	u.Host = net.JoinHostPort(hostname, strconv.Itoa(newPort))
	return u.String()
}

// ReplaceLinkSNIAndHost 将链接中的 host/sni/peer 参数改为指定域名。
// 适用于 Tunnel 加速场景，确保请求正确命中 Tunnel hostname 路由。
func ReplaceLinkSNIAndHost(link string, host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return link
	}

	lowerLink := strings.ToLower(link)

	if strings.HasPrefix(lowerLink, "vmess://") {
		body := safeBase64Decode(link[8:])
		if body == "" {
			return link
		}

		var vj map[string]interface{}
		if err := json.Unmarshal([]byte(body), &vj); err != nil {
			return link
		}

		vj["host"] = host
		vj["sni"] = host

		newBody, err := json.Marshal(vj)
		if err != nil {
			return link
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(newBody)
	}

	u, err := url.Parse(link)
	if err != nil {
		return link
	}
	q := u.Query()
	q.Set("host", host)
	if q.Has("sni") || q.Get("security") == "tls" || u.Scheme == "trojan" {
		q.Set("sni", host)
	}
	if q.Has("peer") {
		q.Set("peer", host)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// 节点重命名引擎

// RenameNodeLink 修改节点分享链接的名字后缀 (#name)
// 智能重命名引擎：已支持解析各种 Base64 嵌套进行安全重命名
func RenameNodeLink(link string, newName string) string {
	lowerLink := strings.ToLower(link)

	// 处理 VMess (JSON 修改并重新 Base64 编码)
	if strings.HasPrefix(lowerLink, "vmess://") {
		body := safeBase64Decode(link[8:])
		if body == "" {
			return link
		}
		var vj map[string]interface{}
		if err := json.Unmarshal([]byte(body), &vj); err == nil {
			vj["ps"] = newName
			if newBody, err := json.Marshal(vj); err == nil {
				return "vmess://" + base64.StdEncoding.EncodeToString(newBody)
			}
		}
		return link
	}

	// 处理 SSR (复杂查询参数和 Base64 编码)
	if strings.HasPrefix(lowerLink, "ssr://") {
		decoded := safeBase64Decode(link[6:])
		if decoded == "" {
			return link
		}
		if strings.Contains(decoded, "remarks=") {
			parts := strings.Split(decoded, "remarks=")
			prefix := parts[0]
			suffix := parts[1]
			// 去掉旧的 remarks 值 (直到下一个 & 或结尾)
			if idx := strings.Index(suffix, "&"); idx != -1 {
				suffix = suffix[idx:]
			} else {
				suffix = ""
			}
			newDecoded := prefix + "remarks=" + base64.RawURLEncoding.EncodeToString([]byte(newName)) + suffix
			return "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(newDecoded))
		}
		// 如果没有 remarks 参数，追加上去
		sep := "/?"
		if strings.Contains(decoded, "/?") {
			sep = "&"
		}
		newDecoded := decoded + sep + "remarks=" + base64.RawURLEncoding.EncodeToString([]byte(newName))
		return "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(newDecoded))
	}

	// 处理 SS 纯 Base64 格式的特殊情况
	if strings.HasPrefix(lowerLink, "ss://") {
		u, err := url.Parse(link)
		if err != nil || u.Host == "" {
			encoded := strings.TrimPrefix(link, "ss://")
			hashIdx := strings.LastIndex(encoded, "#")
			if hashIdx != -1 {
				encoded = encoded[:hashIdx]
			}
			return "ss://" + encoded + "#" + url.PathEscape(newName)
		}
		u.Fragment = newName
		return u.String()
	}

	// 处理其他标准 URI 格式协议 (包含新增的 anytls)
	if strings.HasPrefix(lowerLink, "vless://") ||
		strings.HasPrefix(lowerLink, "trojan://") ||
		strings.HasPrefix(lowerLink, "hy2://") ||
		strings.HasPrefix(lowerLink, "hysteria2://") ||
		strings.HasPrefix(lowerLink, "hy://") ||
		strings.HasPrefix(lowerLink, "hysteria://") ||
		strings.HasPrefix(lowerLink, "tuic://") ||
		strings.HasPrefix(lowerLink, "socks5://") ||
		strings.HasPrefix(lowerLink, "anytls://") ||
		strings.HasPrefix(lowerLink, "http://") ||
		strings.HasPrefix(lowerLink, "https://") {
		u, err := url.Parse(link)
		if err == nil {
			u.Fragment = newName
			return u.String()
		}
	}

	return link
}

// GetSubscriptionUserinfo 聚合所有自建节点的流量数据，
// 返回标准 Subscription-Userinfo 格式字符串（单位：字节）
// 格式: upload=X; download=Y; total=Z
// 如果 total 为 0（没有配置任何限额），返回空字符串
func GetSubscriptionUserinfo() string {
	var result struct {
		SumUp    int64
		SumDown  int64
		SumLimit int64
	}
	database.DB.Model(&database.NodePool{}).
		Select("COALESCE(SUM(traffic_up),0) as sum_up, COALESCE(SUM(traffic_down),0) as sum_down, COALESCE(SUM(traffic_limit),0) as sum_limit").
		Scan(&result)

	if result.SumLimit == 0 {
		return ""
	}

	return fmt.Sprintf("upload=%d; download=%d; total=%d", result.SumUp, result.SumDown, result.SumLimit)
}
