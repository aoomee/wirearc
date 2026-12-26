package agent

import (
	"errors"
	"fmt"
	"os"
)

// A tunnel refresh and a port change must succeed together. Snapshot the
// existing deployment in memory only. Never copy credentials to a backup file.
func replaceTunnelFiles(paths []string, apply, restart func() error) error {
	type snapshot struct {
		path string
		data []byte
		mode os.FileMode
	}
	var previous []snapshot
	for _, path := range paths {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			previous = append(previous, snapshot{path: path})
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("Tunnel 配置不是普通文件: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		previous = append(previous, snapshot{path, data, info.Mode().Perm()})
	}
	failure := apply()
	attempted := failure == nil
	if attempted {
		failure = restart()
	}
	if failure == nil {
		return nil
	}
	var restoreErr error
	for _, old := range previous {
		if old.data == nil {
			if err := os.Remove(old.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				restoreErr = errors.Join(restoreErr, err)
			}
		} else {
			restoreErr = errors.Join(restoreErr, os.WriteFile(old.path, old.data, old.mode))
		}
	}
	if restoreErr != nil {
		return errors.Join(failure, fmt.Errorf("还原 Tunnel 文件失败: %w", restoreErr))
	}
	if attempted && len(previous) > 0 && previous[0].data != nil {
		if err := restart(); err != nil {
			return errors.Join(failure, fmt.Errorf("恢复旧 Tunnel 服务失败: %w", err))
		}
	}
	return failure
}
