package singbox

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"time"
)

// ProtocolCandidate isolates edits from the live child and its crash watcher.
// WG authorization is never copied to an ordinary protocol update.
func (cm *ConfigManager) ProtocolCandidate() *ConfigManager {
	pc := *cm.Protocols
	pc.EnabledProtocols = maps.Clone(pc.EnabledProtocols)
	candidate := NewConfigManagerWithPaths(cm.configPath, cm.protocolsPath, cm.certDir)
	candidate.Protocols = &pc
	return candidate
}

// ApplyProtocols is serialized by the agent command lock. Keep the previous
// boot cache until the candidate has actually started and passed verification.
func (m *Manager) ApplyProtocols(ctx context.Context, candidate *ConfigManager, verify time.Duration, refresh func() error) error {
	cm := m.config
	route, err := cm.GetWGRoute()
	if err != nil {
		return err
	}
	if route != nil && route.Mode != "direct" {
		return errors.New("WG 路由尚未清理")
	}
	if candidate.configPath != cm.configPath || candidate.protocolsPath != cm.protocolsPath {
		return errors.New("配置路径不匹配")
	}
	for _, proto := range candidate.Protocols.EnabledProtocolList() {
		if port := getProtoPort(candidate.Protocols, proto); port < 1 || port > 65535 {
			return fmt.Errorf("协议 %s 的端口无效", proto)
		}
	}
	running := m.IsRunning()
	var exclude map[string]bool
	if running {
		exclude = CollectCurrentPorts(cm.Protocols)
	}
	if conflicts := CheckPortConflicts(candidate.Protocols, exclude); len(conflicts) > 0 {
		return errors.New(FormatPortConflictsMessage(conflicts))
	}
	data, err := candidate.GenerateConfig()
	if err != nil {
		return err
	}
	if err = m.checkWGConfig(ctx, data); err != nil {
		return fmt.Errorf("配置验证失败: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	old := cm.Protocols
	// Save exact files, including the absence of a first-install cache.
	prev, err := os.ReadFile(cm.configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cache, err := os.ReadFile(cm.protocolsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = m.Stop(); err != nil {
		return err
	}
	cm.Protocols = candidate.Protocols
	cacheAttempted := false
	if err = writePrivateAtomic(cm.configPath, data); err == nil {
		err = m.StartAndVerify(ctx, verify)
		if err == nil {
			cacheAttempted = true
			err = cm.SaveToCache()
		}
	}
	if err == nil && refresh != nil {
		err = refresh()
	}
	if err == nil {
		return nil
	}
	failure := err
	if err = m.Stop(); err != nil {
		return errors.Join(failure, err)
	}
	cm.Protocols = old
	restore := func(path string, raw []byte) error {
		if raw != nil {
			return writePrivateAtomic(path, raw)
		}
		if e := os.Remove(path); !errors.Is(e, os.ErrNotExist) {
			return e
		}
		return nil
	}
	if cacheAttempted {
		failure = errors.Join(failure, restore(cm.protocolsPath, cache))
	}
	if e := restore(cm.configPath, prev); e != nil {
		return errors.Join(failure, fmt.Errorf("还原旧配置失败: %w", e))
	}
	if running && ctx.Err() == nil {
		if e := m.StartAndVerify(ctx, verify); e != nil {
			return errors.Join(failure, fmt.Errorf("旧服务恢复失败: %w", e))
		}
	}
	return failure
}
