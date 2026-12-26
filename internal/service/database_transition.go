package service

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"wirearc/internal/database"
)

// Only the infrequent cutover takes the write lock. Never perform SQL with hub.mu held.
var trafficTransitionMu sync.RWMutex
var trafficStopping bool // protected by trafficTransitionMu

// FlushTrafficForShutdown drains in-flight reports and closes admission before
// taking the last snapshot. Dirty counters remain available for a retry.
func FlushTrafficForShutdown() error {
	trafficTransitionMu.Lock()
	defer trafficTransitionMu.Unlock()
	trafficStopping = true
	return flushTrafficBeforeRestart(globalHubPtr.Load())
}

func flushTrafficBeforeRestart(h *TrafficHub) error {
	if h == nil {
		return nil
	}
	trafficCycleMu.RLock()
	defer trafficCycleMu.RUnlock()
	h.mu.RLock()
	now := time.Now()
	var batch []TrafficBatchItem
	for id, st := range h.nodes {
		if st != nil && st.Dirty {
			batch = append(batch, TrafficBatchItem{
				InstallID:     id,
				RXBytes:       st.TotalRXBytes,
				TXBytes:       st.TotalTXBytes,
				CounterBootID: st.CounterBootID,
				CounterRX:     st.LastCounterRX,
				CounterTX:     st.LastCounterTX,
				CounterSeen:   st.CounterSeen,
			})
		}
	}
	h.mu.RUnlock()
	// Leave Dirty intact so a failed switch retains normal retry behavior.
	return SaveNodeTrafficTotalsBatch(batch, now)
}

// FlushTrafficSnapshot flushes dirty in-memory traffic totals to DB without
// stopping live ingestion (e.g. before a copy-only SQLite -> PostgreSQL migration).
func FlushTrafficSnapshot() error {
	trafficTransitionMu.RLock()
	defer trafficTransitionMu.RUnlock()
	return flushTrafficBeforeRestart(globalHubPtr.Load())
}

// SwitchPanelDatabase reserves child-process ownership before the SQLite write
// barrier. A concurrent tunnel start may itself be waiting for the database.
func SwitchPanelDatabase(cfg database.DBConfig, migrate bool, notify func(), restart func() error) error {
	if !cfProcessMu.TryLock() {
		return errors.New("隧道操作进行中，请稍后再切换数据库")
	}
	defer cfProcessMu.Unlock()
	if !cfIPOptMu.TryLock() {
		return errors.New("优选任务操作进行中，请稍后再切换数据库")
	}
	defer cfIPOptMu.Unlock()
	if cfIPOptState.Status == "running" || cfIPOptStopChan != nil {
		return errors.New("请等待优选任务完成后再切换数据库")
	}
	trafficTransitionMu.Lock()
	defer trafficTransitionMu.Unlock()
	if trafficStopping {
		return errors.New("面板正在退出，无法切换数据库")
	}
	if err := flushTrafficBeforeRestart(globalHubPtr.Load()); err != nil {
		return fmt.Errorf("保存实时流量失败: %w", err)
	}
	return database.SwitchDatabase(cfg, migrate, func() error {
		notify()
		running := cfRunning
		stopCFTunnelLocked()
		err := restart()
		if running {
			go StartCFTunnel()
		}
		return err
	})
}
