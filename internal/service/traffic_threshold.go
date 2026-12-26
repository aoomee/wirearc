package service

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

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
	trafficThresholdEpoch uint64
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
	trafficThresholdEpoch++
	delete(trafficThresholdCache, installID)
	trafficThresholdMu.Unlock()
}

func CheckAndHandleNodeTrafficThresholdRealtime(installID string, upBytes, downBytes int64) bool {
	return checkLiveThresholdAt(installID, upBytes, downBytes, time.Now())
}

func checkLiveThresholdAt(installID string, upBytes, downBytes int64, reportedAt time.Time) bool {
	return checkLiveSampleThreshold(TrafficBatchItem{InstallID: installID, TXBytes: upBytes, RXBytes: downBytes}, reportedAt)
}

func checkLiveSampleThreshold(sample TrafficBatchItem, reportedAt time.Time) bool {
	installID := strings.TrimSpace(sample.InstallID)
	if installID == "" {
		return false
	}
	upBytes, downBytes := sample.TXBytes, sample.RXBytes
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
		TrafficUpdateAt:               &reportedAt,
	}
	if sample.CounterSeen {
		node.TrafficCounterBootID = sample.CounterBootID
		node.TrafficCounterRX = sample.CounterRX
		node.TrafficCounterTX = sample.CounterTX
	}
	used := ComputeTrafficUsedByLimitType(upBytes, downBytes, cfg.LimitType)
	reached := CheckAndHandleNodeTrafficThreshold(node, used, "live-ws")
	return reached
}

// Use integer arithmetic even at the upper end of the byte counter range.
func quotaThresholdBytes(limit int64, percent int) int64 {
	p := int64(NormalizeTrafficThresholdPercent(percent))
	return max(1, (limit/100)*p+(limit%100)*p/100)
}

// Do not renew a relay between committing a tighter limit and recording
// the resulting stop, or if the stop could not be persisted.
func nodeQuotaBlocked(n database.NodePool) bool {
	if n.TrafficThresholdReached || n.TrafficThresholdActionPending {
		return true
	}
	if !n.TrafficThresholdEnabled || n.TrafficThresholdPercent <= 0 || n.TrafficLimit <= 0 {
		return false
	}
	used := ComputeTrafficUsedByLimitType(n.TrafficUp, n.TrafficDown, n.TrafficLimitType)
	return used >= quotaThresholdBytes(n.TrafficLimit, n.TrafficThresholdPercent)
}

func CheckAndHandleNodeTrafficThreshold(node *database.NodePool, usedBytes int64, source string) bool {
	if node == nil {
		return false
	}

	node.TrafficLimitType = NormalizeTrafficLimitType(node.TrafficLimitType)
	node.TrafficThresholdPercent = NormalizeTrafficThresholdPercent(node.TrafficThresholdPercent)
	if source != "live-ws" && source != "subscription" && source != "config" {
		UpdateNodeTrafficThresholdConfigFromNode(*node)
	}

	enabled := node.TrafficThresholdEnabled && node.TrafficThresholdPercent > 0 && node.TrafficLimit > 0
	if !enabled {
		setNodeTrafficThresholdState(node, false, false)
		return false
	}

	if usedBytes < 0 {
		usedBytes = ComputeTrafficUsedByLimitType(node.TrafficUp, node.TrafficDown, node.TrafficLimitType)
	}

	thresholdBytes := quotaThresholdBytes(node.TrafficLimit, node.TrafficThresholdPercent)
	reachedNow := usedBytes >= thresholdBytes
	if !reachedNow {
		// Live counters are monotonic within a billing cycle; a delayed or
		// out-of-order live-ws report must never clear an already committed stop.
		if source == "live-ws" && (node.TrafficThresholdReached || node.TrafficThresholdActionPending) {
			return node.TrafficThresholdReached
		}
		setNodeTrafficThresholdState(node, false, false)
		return false
	}

	wasReached := node.TrafficThresholdReached
	needAction := !wasReached || node.TrafficThresholdActionPending

	// 1. 先持久化“节点已超限”事实与“远端阻断待处理”状态，确保订阅立即排除该节点及其关联 WG 配对。
	if !wasReached {
		if !persistThresholdState(node, true, true, source) {
			// Do not mark an uncommitted action complete. Retry on the next report.
			return true
		}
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

	// Rotate only the over-quota node. A landing's own quota stops ALL
	// its routes, including clients using the same VLESS credentials directly.
	matched, reserved := stopQuotaForwards(node.UUID)
	if !reserved {
		return true
	}
	var fullNode database.NodePool
	if err := database.DB.Select("links").Where("uuid = ?", node.UUID).First(&fullNode).Error; err != nil {
		logger.Log.Warn("阈值停机查询节点协议失败", "uuid", node.UUID, "error", err)
		return true
	}
	protocols := make([]string, 0, len(fullNode.Links))
	for proto := range fullNode.Links {
		protocols = append(protocols, proto)
	}
	sort.Strings(protocols)
	if len(protocols) == 0 {
		setNodeTrafficThresholdState(node, true, false)
		if matched {
			logger.Log.Info("端口转发节点达到流量阈值，已持久化超限状态并暂停关联转发线路",
				"uuid", node.UUID, "install_id", node.InstallID, "source", source,
				"percent", node.TrafficThresholdPercent, "used", usedBytes, "threshold", thresholdBytes, "limit", node.TrafficLimit)
		} else {
			logger.Log.Warn("阈值停机: 节点无已知协议，跳过重置", "uuid", node.UUID)
		}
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
	if _, err := fireCommand(node.InstallID, "reset-links", payload, buildTrafficThresholdConfig(*node), nil); err != nil {
		if errors.Is(err, errStopReserved) {
			return true
		}
		logger.Log.Warn("阈值停机触发重置链接失败（已持久化超限事实，待重试）", "uuid", node.UUID, "install_id", node.InstallID, "error", err)
	} else {
		logger.Log.Info("节点达到阈值，已触发重置链接", "uuid", node.UUID, "source", source, "percent", node.TrafficThresholdPercent, "used", usedBytes, "threshold", thresholdBytes, "limit", node.TrafficLimit)
	}

	return true
}

var errStopReserved = errors.New("quota stop already reserved or no longer pending")

func (cfg *trafficThresholdRuntimeConfig) pendingStop() *gorm.DB {
	return database.DB.Model(&database.NodePool{}).Where(
		"uuid = ? AND install_id = ? AND traffic_limit = ? AND traffic_limit_type = ? AND traffic_threshold_percent = ? AND traffic_threshold_enabled = ? AND traffic_threshold_reached = ? AND traffic_threshold_action_pending = ?",
		cfg.UUID, cfg.InstallID, cfg.Limit, cfg.LimitType, cfg.Percent, true, true, true)
}

// Reserve before writing the websocket so a fast reply cannot outrun the claim.
// A lost reply, disconnect or restart leaves the pending stop retryable.
func (cfg *trafficThresholdRuntimeConfig) reserveCommand(id string) error {
	now := time.Now()
	res := cfg.pendingStop().Where("(threshold_retry_at <= ? OR threshold_retry_at IS NULL)", now.Unix()).
		Updates(map[string]any{"threshold_command_id": id, "threshold_retry_at": now.Add(2 * time.Minute).Unix()})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return errStopReserved
	}
	return nil
}

func (cfg *trafficThresholdRuntimeConfig) releaseCommand(commandID string) {
	if cfg == nil || strings.TrimSpace(commandID) == "" {
		return
	}
	res := cfg.pendingStop().Where("threshold_command_id = ?", commandID).Updates(map[string]any{
		"threshold_command_id": "",
		"threshold_retry_at":   0,
	})
	if res.Error != nil {
		logger.Log.Warn("释放阈值停机发送占位失败", "uuid", cfg.UUID, "error", res.Error)
	}
	DeleteNodeTrafficThresholdConfig(cfg.InstallID)
}

func (cfg *trafficThresholdRuntimeConfig) finishCommand(result AgentCommandResult) {
	changes := map[string]any{"threshold_command_id": "", "threshold_retry_at": time.Now().Add(30 * time.Second).Unix()}
	if result.Status == "ok" {
		changes["traffic_threshold_action_pending"] = false
		changes["threshold_retry_at"] = 0
	}
	res := cfg.pendingStop().Where("threshold_command_id = ?", result.CommandID).Updates(changes)
	if res.Error != nil {
		logger.Log.Warn("保存阈值停机回执失败", "uuid", cfg.UUID, "error", res.Error)
	}
	DeleteNodeTrafficThresholdConfig(cfg.InstallID)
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
	for {
		trafficThresholdMu.RLock()
		epoch := trafficThresholdEpoch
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
		if existing := trafficThresholdCache[installID]; existing != nil {
			cfg = existing
		} else if epoch != trafficThresholdEpoch {
			// A configuration edit invalidated an in-flight read.
			trafficThresholdMu.Unlock()
			continue
		} else {
			trafficThresholdCache[installID] = cfg
		}
		copied := *cfg
		trafficThresholdMu.Unlock()
		return &copied
	}
}

func setNodeTrafficThresholdState(node *database.NodePool, reached, actionPending bool) {
	persistThresholdState(node, reached, actionPending, "")
}

func persistThresholdState(node *database.NodePool, reached, actionPending bool, source string) bool {
	if node == nil {
		return false
	}
	if node.TrafficThresholdReached == reached && node.TrafficThresholdActionPending == actionPending {
		return true
	}
	if strings.TrimSpace(node.UUID) != "" && database.DB != nil {
		q := database.DB.Model(&database.NodePool{}).Where("uuid = ?", node.UUID)
		updates := map[string]interface{}{"threshold_command_id": "",
			"threshold_retry_at": 0, "traffic_threshold_reached": reached, "traffic_threshold_action_pending": actionPending}
		snapshot := source == "subscription" || source == "config"
		ack := reached && !actionPending
		if ack {
			// Only acknowledge a pending stop. A config edit or reset may have cleared it.
			delete(updates, "traffic_threshold_reached")
			q = q.Where("traffic_threshold_reached = ? AND traffic_threshold_action_pending = ?", true, true)
		}
		if ack || snapshot || source == "live-ws" {
			q = q.Where("install_id = ? AND traffic_limit = ? AND traffic_limit_type = ? AND traffic_threshold_enabled = ? AND traffic_threshold_percent = ?",
				node.InstallID, node.TrafficLimit, node.TrafficLimitType, true, node.TrafficThresholdPercent)
		}
		if snapshot {
			// A snapshot can outlive a reset, a limit edit or another stop.
			// Only the still-current, previously unclaimed snapshot may trigger work.
			q = q.Where("traffic_up = ? AND traffic_down = ? AND traffic_threshold_reached = ? AND traffic_threshold_action_pending = ?",
				node.TrafficUp, node.TrafficDown, false, false)
		}
		var rows int64
		var err error
		if source == "live-ws" && node.TrafficUpdateAt != nil {
			// Do not wait for the periodic flush: a restart must see the same
			// byte totals that caused this stop, even if the agent is offline.
			q = q.Where("traffic_threshold_reached = ? AND traffic_threshold_action_pending = ?", false, false)
			// The cumulative totals and their kernel baseline must survive a crash together.
			q = q.Where("COALESCE(traffic_up,0) <= ? AND COALESCE(traffic_down,0) <= ?", node.TrafficUp, node.TrafficDown)
			updates["traffic_counter_boot_id"] = node.TrafficCounterBootID
			updates["traffic_counter_rx"] = node.TrafficCounterRX
			updates["traffic_counter_tx"] = node.TrafficCounterTX
			updates["traffic_up"] = node.TrafficUp
			updates["traffic_down"] = node.TrafficDown
			updates["traffic_update_at"] = *node.TrafficUpdateAt
			rows, err = updateTrafficSample(q, *node.TrafficUpdateAt, updates)
		} else {
			result := q.Updates(updates)
			rows, err = result.RowsAffected, result.Error
		}
		if err != nil || rows != 1 {
			if err != nil && logger.Log != nil {
				logger.Log.Error("流量阈值状态未写入，等待重试", "uuid", node.UUID, "error", err)
			}
			DeleteNodeTrafficThresholdConfig(node.InstallID)
			// A storage failure must not suppress a protective stop. Do not act
			// on a zero-row conditional update (stale sample or changed limit).
			if err != nil && reached && actionPending && !snapshot {
				TriggerWGPairQuotaBlock(node.UUID)
				TriggerPortForwardQuotaStop(node.UUID)
			}
			return false
		}
	}
	node.TrafficThresholdReached = reached
	node.TrafficThresholdActionPending = actionPending
	// Do not patch flags into a newer config cached during the SQL write.
	DeleteNodeTrafficThresholdConfig(node.InstallID)
	return true
}

// ReconcileNodeTrafficThresholdAfterConfigChange applies tighter quotas even
// for offline nodes and clears obsolete stops when limits are relaxed.
func ReconcileNodeTrafficThresholdAfterConfigChange(nodeUUID string) {
	nodeUUID = strings.TrimSpace(nodeUUID)
	if nodeUUID == "" || database.DB == nil {
		return
	}
	trafficTransitionMu.RLock()
	defer trafficTransitionMu.RUnlock()
	trafficCycleMu.RLock()
	defer trafficCycleMu.RUnlock()
	var node database.NodePool
	if err := database.DB.Select(
		"uuid", "install_id", "name", "traffic_up", "traffic_down",
		"traffic_limit", "traffic_limit_type",
		"traffic_threshold_enabled", "traffic_threshold_percent",
		"traffic_threshold_reached", "traffic_threshold_action_pending",
	).Where("uuid = ?", nodeUUID).First(&node).Error; err != nil {
		return
	}
	DeleteNodeTrafficThresholdConfig(node.InstallID)
	// A disconnected agent can still have a final sample waiting to flush.
	if hub := globalHubPtr.Load(); hub != nil {
		hub.mu.RLock()
		st := hub.nodes[node.InstallID]
		var live NodeLiveState
		// Dirty is cleared before the batch commits. Totals are monotonic
		// within the cycle protected by trafficCycleMu, including during a flush.
		if st != nil && st.NodeUUID == node.UUID {
			live = *st
		}
		hub.mu.RUnlock()
		if !live.LastLiveAt.IsZero() && live.TotalTXBytes >= node.TrafficUp && live.TotalRXBytes >= node.TrafficDown &&
			(live.TotalTXBytes > node.TrafficUp || live.TotalRXBytes > node.TrafficDown) {
			if ok, err := saveNodeTrafficTotalWithCounter(node.InstallID, live.TotalRXBytes, live.TotalTXBytes, live.CounterBootID, live.LastCounterRX, live.LastCounterTX, live.CounterSeen, live.LastLiveAt); err != nil {
				return
			} else if ok {
				node.TrafficUp, node.TrafficDown = live.TotalTXBytes, live.TotalRXBytes
			} else if database.DB.Where("uuid = ?", node.UUID).First(&node).Error != nil {
				return
			}
		}
	}
	limitType := NormalizeTrafficLimitType(node.TrafficLimitType)
	percent := NormalizeTrafficThresholdPercent(node.TrafficThresholdPercent)
	enabled := node.TrafficThresholdEnabled && percent > 0 && node.TrafficLimit > 0
	used := ComputeTrafficUsedByLimitType(node.TrafficUp, node.TrafficDown, limitType)
	if enabled && used >= quotaThresholdBytes(node.TrafficLimit, percent) {
		if !node.TrafficThresholdReached && !node.TrafficThresholdActionPending {
			CheckAndHandleNodeTrafficThreshold(&node, used, "config")
		}
		return
	}
	if !node.TrafficThresholdReached && !node.TrafficThresholdActionPending {
		return
	}
	res := database.DB.Model(&database.NodePool{}).Where(
		"uuid = ? AND traffic_up = ? AND traffic_down = ? AND traffic_limit = ? AND traffic_limit_type = ? AND traffic_threshold_enabled = ? AND traffic_threshold_percent = ?",
		node.UUID, node.TrafficUp, node.TrafficDown, node.TrafficLimit, node.TrafficLimitType, node.TrafficThresholdEnabled, node.TrafficThresholdPercent,
	).Updates(map[string]interface{}{
		"traffic_threshold_reached":        false,
		"traffic_threshold_action_pending": false,
		"threshold_command_id":             "",
		"threshold_retry_at":               0,
	})
	if res.Error == nil && res.RowsAffected == 1 {
		DeleteNodeTrafficThresholdConfig(node.InstallID)
	}
}
