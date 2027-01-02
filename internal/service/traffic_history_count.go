// 路径: internal/service/traffic_history_count.go
// 流量历史记录条数管理模块
// 设计思路：
//   - NodePool.TrafficHistoryCount 为 nil（NULL）时，表示该节点是历史存量数据，需查库初始化
//   - 非 nil 时直接使用内存计数，写入+1、删除-N，避免每次都查库
//   - 为避免启动时一次性查询所有节点造成数据库压力，采用懒加载策略：
//     仅在前端请求该节点的计数时才触发初始化查询，且一个节点只查一次

package service

import (
	"sync"

	"wirearc/internal/database"
	"wirearc/internal/logger"

	"gorm.io/gorm"
)

// trafficHistoryCountMu 协调 NULL 计数的首次原子初始化（写锁）与流量写入事务（读锁），
// 防止首次初始化与并发写入交错导致漏计或重复计数。
var trafficHistoryCountMu sync.RWMutex

// EnsureTrafficHistoryCount 确保指定节点的 TrafficHistoryCount 已初始化。
// 如果字段为 NULL（历史存量节点），则在同一事务内原子查询历史表实际条数并仅在仍为 NULL 时写入。
func EnsureTrafficHistoryCount(nodeUUID string) int64 {
	if database.DB == nil {
		return 0
	}
	// 先快速检查是否已有值（大多数情况下直接返回）
	var node database.NodePool
	if err := database.DB.Select("traffic_history_count").Where("uuid = ?", nodeUUID).First(&node).Error; err != nil {
		return 0
	}
	if node.TrafficHistoryCount != nil {
		return *node.TrafficHistoryCount
	}

	// NULL 值：持写锁与并发采样写入互斥，并用单条原子 UPDATE ... WHERE traffic_history_count IS NULL 初始化
	trafficHistoryCountMu.Lock()
	defer trafficHistoryCountMu.Unlock()

	var initialized int64
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		res := tx.Exec(
			"UPDATE node_pool SET traffic_history_count = (SELECT COUNT(*) FROM node_traffic_stats WHERE node_uuid = ?) WHERE uuid = ? AND traffic_history_count IS NULL",
			nodeUUID, nodeUUID,
		)
		if res.Error != nil {
			return res.Error
		}
		var latest database.NodePool
		if err := tx.Select("traffic_history_count").Where("uuid = ?", nodeUUID).First(&latest).Error; err != nil {
			return err
		}
		if latest.TrafficHistoryCount != nil {
			initialized = *latest.TrafficHistoryCount
		}
		if res.RowsAffected > 0 && logger.Log != nil {
			logger.Log.Info("节点流量历史计数已初始化", "node_uuid", nodeUUID, "count", initialized)
		}
		return nil
	})
	if err != nil {
		if logger.Log != nil {
			logger.Log.Warn("初始化节点流量历史计数失败", "node_uuid", nodeUUID, "error", err)
		}
		return 0
	}
	return initialized
}

// IncrementTrafficHistoryCountTx 在给定事务中原子递增指定节点的历史流量记录计数（+1）。
// 若当前值为 NULL，则保持 NULL（留给 EnsureTrafficHistoryCount 首次读取时按真实行数初始化）。
func IncrementTrafficHistoryCountTx(tx *gorm.DB, nodeUUID string) error {
	if tx == nil || nodeUUID == "" {
		return nil
	}
	return tx.Exec(
		"UPDATE node_pool SET traffic_history_count = traffic_history_count + 1 WHERE uuid = ? AND traffic_history_count IS NOT NULL",
		nodeUUID,
	).Error
}

// IncrementTrafficHistoryCount 原子递增指定节点的历史流量记录计数（+1）。
// 如果当前值为 NULL，则保持 NULL（留给 EnsureTrafficHistoryCount 懒加载）。
func IncrementTrafficHistoryCount(nodeUUID string) {
	if database.DB == nil {
		return
	}
	_ = IncrementTrafficHistoryCountTx(database.DB, nodeUUID)
}

// BatchIncrementTrafficHistoryCountTx 在给定事务中按节点实际新增条数原子递增历史计数，同时保留 NULL。
func BatchIncrementTrafficHistoryCountTx(tx *gorm.DB, nodeUUIDs []string) error {
	if tx == nil || len(nodeUUIDs) == 0 {
		return nil
	}
	countsByNode := make(map[string]int64, len(nodeUUIDs))
	for _, uid := range nodeUUIDs {
		if uid != "" {
			countsByNode[uid]++
		}
	}
	for uid, delta := range countsByNode {
		if err := tx.Exec(
			"UPDATE node_pool SET traffic_history_count = traffic_history_count + ? WHERE uuid = ? AND traffic_history_count IS NOT NULL",
			delta, uid,
		).Error; err != nil {
			return err
		}
	}
	return nil
}

// BatchIncrementTrafficHistoryCount 批量递增一组节点的历史流量记录计数，同时保留 NULL。
func BatchIncrementTrafficHistoryCount(nodeUUIDs []string) {
	if database.DB == nil || len(nodeUUIDs) == 0 {
		return
	}
	_ = BatchIncrementTrafficHistoryCountTx(database.DB, nodeUUIDs)
}

// DecrementTrafficHistoryCountTx 在给定事务中原子递减指定节点的历史流量记录计数（保留 NULL，不低于 0）。
func DecrementTrafficHistoryCountTx(tx *gorm.DB, nodeUUID string, delta int64) error {
	if tx == nil || nodeUUID == "" || delta <= 0 {
		return nil
	}
	return tx.Exec(
		"UPDATE node_pool SET traffic_history_count = CASE WHEN traffic_history_count > ? THEN traffic_history_count - ? ELSE 0 END WHERE uuid = ? AND traffic_history_count IS NOT NULL",
		delta, delta, nodeUUID,
	).Error
}

// DecrementTrafficHistoryCount 原子递减指定节点的历史流量记录计数（保留 NULL，不低于 0）。
func DecrementTrafficHistoryCount(nodeUUID string, delta int64) {
	if database.DB == nil || delta <= 0 {
		return
	}
	_ = DecrementTrafficHistoryCountTx(database.DB, nodeUUID, delta)
}

// DeleteNodeWithTrafficHistory excludes sample writers until both deletes commit.
// A failed parent delete must also roll back the history deletion.
func DeleteNodeWithTrafficHistory(nodeUUID string) error {
	trafficHistoryCountMu.Lock()
	defer trafficHistoryCountMu.Unlock()

	return database.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("node_uuid = ?", nodeUUID).Delete(&database.NodeTrafficStat{}).Error; err != nil {
			return err
		}
		var remaining int64
		if err := tx.Model(&database.NodeTrafficStat{}).Where("node_uuid = ?", nodeUUID).Count(&remaining).Error; err != nil {
			return err
		}
		if remaining != 0 {
			return gorm.ErrInvalidData
		}
		if tx.Migrator().HasTable(&database.AgentIdentity{}) {
			if err := tx.Where("node_uuid = ?", nodeUUID).Delete(&database.AgentIdentity{}).Error; err != nil {
				return err
			}
		}
		if tx.Migrator().HasTable(&database.WGPair{}) {
			if err := tx.Where("(entry_uuid = ? OR peer_uuid = ?) AND status = ?", nodeUUID, nodeUUID, "disabled").Delete(&database.WGPair{}).Error; err != nil {
				return err
			}
		}
		return requireSingleWrite(tx.Where("uuid = ?", nodeUUID).Delete(&database.NodePool{}))
	})
}

// ClearNodeTrafficHistory 清除指定节点的所有历史流量数据并重置计数。
// 不影响 NodePool 中的累计流量（traffic_up / traffic_down）。
// 返回删除的记录条数和可能的错误。
func ClearNodeTrafficHistory(nodeUUID string) (int64, error) {
	trafficCycleMu.RLock()
	defer trafficCycleMu.RUnlock()
	trafficHistoryCountMu.Lock()
	defer trafficHistoryCountMu.Unlock()

	// The sampler and the total-counter writer run independently. Include
	// the most recent point and any pending live report from this cycle.
	var node database.NodePool
	if err := database.DB.Select("uuid", "install_id", "traffic_reset_at", "traffic_cycle",
		"traffic_history_base_up", "traffic_history_base_down", "traffic_history_base_cycle").Where("uuid = ?", nodeUUID).First(&node).Error; err != nil {
		return 0, err
	}
	var last database.NodeTrafficStat
	if err := database.DB.Where("node_uuid = ?", nodeUUID).Order(trafficSampleOrder(database.DB, true)).Limit(1).Find(&last).Error; err != nil {
		return 0, err
	}
	var up, down int64
	// A repeated clear before the next sample must not roll the baseline
	// back to older billing totals. A real cycle reset invalidates it.
	if last.ID == 0 && node.TrafficHistoryBaseCycle == node.TrafficCycle {
		base := historyBase(&node)
		up, down = base.up, base.down
	} else if last.TrafficCycle == node.TrafficCycle &&
		(node.TrafficCycle != 0 || node.TrafficResetAt == nil || last.ReportedAt.After(*node.TrafficResetAt)) {
		up, down = last.TXBytes, last.RXBytes
	}
	if hub := globalHubPtr.Load(); hub != nil {
		hub.mu.RLock()
		if live := hub.nodes[node.InstallID]; live != nil && live.NodeUUID == nodeUUID {
			up, down = max(up, live.TotalTXBytes), max(down, live.TotalRXBytes)
		}
		hub.mu.RUnlock()
	}
	deleted, err := database.ClearTrafficStatsWithBaseline(nodeUUID, 1000, up, down)
	if err != nil {
		return deleted, err
	}

	if logger.Log != nil {
		logger.Log.Info("节点历史流量数据已清除", "node_uuid", nodeUUID, "deleted", deleted)
	}
	return deleted, nil
}

// GetNodeTrafficHistoryCount 获取节点的历史流量记录条数。
// 如果计数未初始化（NULL），会触发懒加载查库。
func GetNodeTrafficHistoryCount(nodeUUID string) int64 {
	return EnsureTrafficHistoryCount(nodeUUID)
}

// BatchDecrementTrafficHistoryCountByCleanupTx 在清理删除所在事务内按节点同步递减计数。
func BatchDecrementTrafficHistoryCountByCleanupTx(tx *gorm.DB, deletedByNode map[string]int64) error {
	if tx == nil || len(deletedByNode) == 0 {
		return nil
	}
	for nodeUUID, delta := range deletedByNode {
		if delta > 0 {
			if err := DecrementTrafficHistoryCountTx(tx, nodeUUID, delta); err != nil {
				return err
			}
		}
	}
	return nil
}

// BatchDecrementTrafficHistoryCountByCleanup 根据清理操作的删除结果，
// 按节点分别递减计数。用于全局过期清理场景。
// 参数 deletedByNode: map[nodeUUID]deletedCount
func BatchDecrementTrafficHistoryCountByCleanup(deletedByNode map[string]int64) {
	if database.DB == nil {
		return
	}
	_ = BatchDecrementTrafficHistoryCountByCleanupTx(database.DB, deletedByNode)
}
