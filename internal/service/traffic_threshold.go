package service

import (
	"strings"
	"sync"

	"wirearc/internal/database"
	"wirearc/internal/logger"
)

type trafficThresholdRuntimeConfig struct {
	UUID          string
	InstallID     string
	Name          string
	Limit         int64
	LimitType     string
	Enabled       bool
	Percent       int
	Reached       bool
	ActionPending bool
}

var (
	trafficThresholdMu    sync.RWMutex
	trafficThresholdCache = make(map[string]*trafficThresholdRuntimeConfig)
)

func InitTrafficThresholdCache() {
	var nodes []database.NodePool
	if err := database.DB.Select("uuid", "install_id", "name", "traffic_limit", "traffic_limit_type", "traffic_threshold_enabled", "traffic_threshold_percent", "traffic_threshold_reached", "traffic_threshold_action_pending").Find(&nodes).Error; err != nil {
		logger.Log.Warn("初始化阈值缓存失败", "error", err)
		return
	}

	next := make(map[string]*trafficThresholdRuntimeConfig, len(nodes))
	for _, n := range nodes {
		cfg := buildTrafficThresholdConfig(n)
		if cfg.InstallID == "" {
			continue
		}
		next[cfg.InstallID] = cfg
	}

	trafficThresholdMu.Lock()
	trafficThresholdCache = next
	trafficThresholdMu.Unlock()

	logger.Log.Debug("阈值停机配置已加载到内存", "count", len(next))
}

func UpdateNodeTrafficThresholdConfigFromNode(node database.NodePool) {
	cfg := buildTrafficThresholdConfig(node)
	if cfg.InstallID == "" {
		return
	}
	trafficThresholdMu.Lock()
	trafficThresholdCache[cfg.InstallID] = cfg
	trafficThresholdMu.Unlock()
}

func DeleteNodeTrafficThresholdConfig(installID string) {
	installID = strings.TrimSpace(installID)
	if installID == "" {
		return
	}
	trafficThresholdMu.Lock()
	delete(trafficThresholdCache, installID)
	trafficThresholdMu.Unlock()
}

func CheckAndHandleNodeTrafficThresholdRealtime(installID string, upBytes, downBytes int64) bool {
	installID = strings.TrimSpace(installID)
	if installID == "" {
		return false
	}

	cfg := getOrLoadTrafficThresholdConfig(installID)
	if cfg == nil {
		return false
	}

	node := &database.NodePool{
		UUID:                          cfg.UUID,
		InstallID:                     cfg.InstallID,
		Name:                          cfg.Name,
		TrafficLimit:                  cfg.Limit,
		TrafficLimitType:              cfg.LimitType,
		TrafficThresholdEnabled:       cfg.Enabled,
		TrafficThresholdPercent:       cfg.Percent,
		TrafficThresholdReached:       cfg.Reached,
		TrafficThresholdActionPending: cfg.ActionPending,
		TrafficUp:                     upBytes,
		TrafficDown:                   downBytes,
	}
	used := ComputeTrafficUsedByLimitType(upBytes, downBytes, cfg.LimitType)
	reached := CheckAndHandleNodeTrafficThreshold(node, used, "live-ws")
	return reached
}

func CheckAndHandleNodeTrafficThreshold(node *database.NodePool, usedBytes int64, source string) bool {
	if node == nil {
		return false
	}

	node.TrafficLimitType = NormalizeTrafficLimitType(node.TrafficLimitType)
	node.TrafficThresholdPercent = NormalizeTrafficThresholdPercent(node.TrafficThresholdPercent)
	UpdateNodeTrafficThresholdConfigFromNode(*node)

	enabled := node.TrafficThresholdEnabled && node.TrafficThresholdPercent > 0 && node.TrafficLimit > 0
	if !enabled {
		setNodeTrafficThresholdState(node, false, false)
		return false
	}

	if usedBytes < 0 {
		usedBytes = ComputeTrafficUsedByLimitType(node.TrafficUp, node.TrafficDown, node.TrafficLimitType)
	}

	thresholdBytes := int64(float64(node.TrafficLimit) * float64(node.TrafficThresholdPercent) / 100.0)
	if thresholdBytes < 1 {
		thresholdBytes = 1
	}

	reachedNow := usedBytes >= thresholdBytes
	if !reachedNow {
		setNodeTrafficThresholdState(node, false, false)
		return false
	}

	wasReached := node.TrafficThresholdReached
	needAction := !wasReached || node.TrafficThresholdActionPending

	// 1. 先持久化“节点已超限”事实与“远端阻断待处理”状态，确保订阅立即排除该节点及其关联 WG 配对。
	if !wasReached {
		setNodeTrafficThresholdState(node, true, true)
		go SendThresholdStopNotification(node.Name, node.TrafficThresholdPercent, usedBytes, thresholdBytes, node.TrafficLimit)
	}

	if !needAction {
		return true
	}

	// 2. 若节点参与了 WG 配对（无论入口 A 还是落地 B），绝不下发普通 reset-links，
	//    交由 WG 协调器走标准入口阻断与清理流程（入口离线时保留待处理状态并通过重试与本地租约收敛）。
	if WGNodeInUse(node.UUID) {
		TriggerWGPairQuotaBlock(node.UUID)
		TriggerPortForwardQuotaStop(node.UUID)
		logger.Log.Info("WG 配对节点达到流量阈值，已持久化超限状态并触发 WG 协调器阻断清理",
			"uuid", node.UUID, "install_id", node.InstallID, "source", source,
			"percent", node.TrafficThresholdPercent, "used", usedBytes, "threshold", thresholdBytes, "limit", node.TrafficLimit)
		return true
	}

	// 2b. 若节点参与了透明端口转发（公网或 WG），同样不得发 reset-links 破坏共享落地凭据，
	//     立即停止该节点相关转发线路并从订阅撤下。
	if PortForwardNodeInUse(node.UUID) {
		TriggerPortForwardQuotaStop(node.UUID)
		setNodeTrafficThresholdState(node, true, false)
		logger.Log.Info("端口转发节点达到流量阈值，已持久化超限状态并暂停关联转发线路",
			"uuid", node.UUID, "install_id", node.InstallID, "source", source,
			"percent", node.TrafficThresholdPercent, "used", usedBytes, "threshold", thresholdBytes, "limit", node.TrafficLimit)
		return true
	}

	// 3. 普通非 WG 节点继续使用原有的 reset-links 限额停机方式。
	var fullNode database.NodePool
	if err := database.DB.Select("links", "tunnel_enabled", "tunnel_id", "tunnel_domain", "tunnel_token", "disabled_links").Where("uuid = ?", node.UUID).First(&fullNode).Error; err != nil {
		logger.Log.Warn("阈值停机查询节点协议失败", "uuid", node.UUID, "error", err)
		return true
	}
	protocols := make([]string, 0, len(fullNode.Links))
	for proto := range fullNode.Links {
		protocols = append(protocols, proto)
	}
	if len(protocols) == 0 {
		setNodeTrafficThresholdState(node, true, false)
		logger.Log.Warn("阈值停机: 节点无已知协议，跳过重置", "uuid", node.UUID)
		return true
	}

	payload := map[string]interface{}{
		"protocols":                 protocols,
		"reason":                    "traffic-threshold-stop",
		"source":                    source,
		"traffic_threshold_percent": node.TrafficThresholdPercent,
		"traffic_used_bytes":        usedBytes,
		"traffic_limit_bytes":       node.TrafficLimit,
	}
	if _, err := FireCommandToNode(node.InstallID, "reset-links", payload); err != nil {
		logger.Log.Warn("阈值停机触发重置链接失败（已持久化超限事实，待重试）", "uuid", node.UUID, "install_id", node.InstallID, "error", err)
	} else {
		setNodeTrafficThresholdState(node, true, false)
		logger.Log.Info("节点达到阈值，已触发重置链接", "uuid", node.UUID, "source", source, "percent", node.TrafficThresholdPercent, "used", usedBytes, "threshold", thresholdBytes, "limit", node.TrafficLimit)
	}

	return true
}

func buildTrafficThresholdConfig(node database.NodePool) *trafficThresholdRuntimeConfig {
	return &trafficThresholdRuntimeConfig{
		UUID:          strings.TrimSpace(node.UUID),
		InstallID:     strings.TrimSpace(node.InstallID),
		Name:          strings.TrimSpace(node.Name),
		Limit:         node.TrafficLimit,
		LimitType:     NormalizeTrafficLimitType(node.TrafficLimitType),
		Enabled:       node.TrafficThresholdEnabled,
		Percent:       NormalizeTrafficThresholdPercent(node.TrafficThresholdPercent),
		Reached:       node.TrafficThresholdReached,
		ActionPending: node.TrafficThresholdActionPending,
	}
}

func getOrLoadTrafficThresholdConfig(installID string) *trafficThresholdRuntimeConfig {
	trafficThresholdMu.RLock()
	if cfg, ok := trafficThresholdCache[installID]; ok && cfg != nil {
		copied := *cfg
		trafficThresholdMu.RUnlock()
		return &copied
	}
	trafficThresholdMu.RUnlock()

	var node database.NodePool
	if err := database.DB.Select("uuid", "install_id", "name", "traffic_limit", "traffic_limit_type", "traffic_threshold_enabled", "traffic_threshold_percent", "traffic_threshold_reached", "traffic_threshold_action_pending").Where("install_id = ?", installID).First(&node).Error; err != nil {
		return nil
	}

	cfg := buildTrafficThresholdConfig(node)
	if cfg.InstallID == "" {
		return nil
	}

	trafficThresholdMu.Lock()
	trafficThresholdCache[cfg.InstallID] = cfg
	trafficThresholdMu.Unlock()

	copied := *cfg
	return &copied
}

func setNodeTrafficThresholdState(node *database.NodePool, reached, actionPending bool) {
	if node == nil {
		return
	}
	if node.TrafficThresholdReached == reached && node.TrafficThresholdActionPending == actionPending {
		return
	}

	node.TrafficThresholdReached = reached
	node.TrafficThresholdActionPending = actionPending
	if strings.TrimSpace(node.UUID) != "" && database.DB != nil {
		database.DB.Model(&database.NodePool{}).Where("uuid = ?", node.UUID).Updates(map[string]interface{}{
			"traffic_threshold_reached":        reached,
			"traffic_threshold_action_pending": actionPending,
		})
	}

	installID := strings.TrimSpace(node.InstallID)
	if installID == "" {
		return
	}

	trafficThresholdMu.Lock()
	if cfg, ok := trafficThresholdCache[installID]; ok && cfg != nil {
		cfg.Reached = reached
		cfg.ActionPending = actionPending
	}
	trafficThresholdMu.Unlock()
}
