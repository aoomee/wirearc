package database

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gorm.io/gorm"
)

func closeHandle(db *gorm.DB) {
	if sqlDB, err := db.DB(); err == nil {
		_ = sqlDB.Close()
	}
}

// Only the process opening its selected database may create credentials.
// The switch transaction can commit before exec fails, leaving an initialized
// target whose one-time password would otherwise be lost during rollback.
func prepareSwitchDefaults(db *gorm.DB) error {
	state, err := readAuthState(db)
	if err != nil {
		return err
	}
	if !state.hasAdmin {
		if password := os.Getenv(InitialAdminPasswordEnv); password != "" {
			if err := ValidateAdminPassword(password); err != nil {
				return err
			}
		} else if err := checkBootstrapPath("data"); err != nil {
			return fmt.Errorf("无法准备初始密码文件: %w", err)
		}
	}
	return prepareNonAuthDefaults(db)
}

// Check directory access without reading or replacing the running panel's file.
func checkBootstrapPath(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(filepath.Join(dir, InitialAdminPasswordFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !info.Mode().IsRegular() {
		return errors.New("初始密码文件不是普通文件")
	}
	probe, err := os.CreateTemp(dir, ".bootstrap-check-*")
	if err != nil {
		return err
	}
	return errors.Join(probe.Close(), os.Remove(probe.Name()))
}

func prepareNonAuthDefaults(db *gorm.DB) error {
	if err := initNonAuthConfigs(db); err != nil {
		return fmt.Errorf("初始化数据库配置失败: %w", err)
	}
	if db.Dialector.Name() == "postgres" {
		if err := syncNodeTrafficStatSequenceForDB(db); err != nil {
			return fmt.Errorf("同步流量序列失败: %w", err)
		}
	}
	return nil
}

func validatePostgresConfig(cfg DBConfig) error {
	if cfg.Type != "postgres" || cfg.Host == "" || cfg.User == "" || cfg.DBName == "" || cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("PostgreSQL 连接参数无效")
	}
	for _, field := range []string{cfg.Host, cfg.User, cfg.Password, cfg.DBName, cfg.SSLMode} {
		if strings.ContainsRune(field, 0) {
			return errors.New("PostgreSQL 连接参数包含非法字符")
		}
	}
	switch strings.ToLower(strings.TrimSpace(cfg.SSLMode)) {
	case "", "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return errors.New("PostgreSQL SSL 模式无效")
	}
	return nil
}

func configUnchanged(original []byte, missing bool) error {
	latest, readErr := os.ReadFile(dbConfigPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("保存配置文件失败: %w", readErr)
	}
	if missing != errors.Is(readErr, os.ErrNotExist) || !bytes.Equal(latest, original) {
		return errors.New("切换期间数据库配置已被修改，未覆盖配置")
	}
	return nil
}

func checkMigrationSource(current DBConfig) error {
	if DB == nil || current.Type != "sqlite" || DB.Dialector.Name() != "sqlite" {
		return errors.New("只允许从当前使用的 SQLite 数据库迁移")
	}
	return nil
}

// MigrateToPostgres retains the copy-only API for existing clients.
func MigrateToPostgres(cfg DBConfig) error {
	if !dbMu.TryLock() {
		return errors.New("数据库操作进行中，请稍后重试")
	}
	defer dbMu.Unlock()
	current, err := LoadDBConfigStrict()
	if err != nil {
		return err
	}
	if err := checkMigrationSource(current); err != nil {
		return err
	}
	if err := validatePostgresConfig(cfg); err != nil {
		return err
	}
	dst, err := openPostgresFn(cfg)
	if err != nil {
		return fmt.Errorf("连接目标数据库失败: %w", err)
	}
	defer closeHandle(dst)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	dst = dst.WithContext(ctx)
	if err := autoMigrateAll(dst); err != nil {
		return fmt.Errorf("创建目标表失败: %w", err)
	}
	return migrateSQLiteToTarget(DB, dst, 500)
}

// SwitchDatabase prepares the next boot without exchanging DB under live workers.
// The activation callback replaces the process on success. A return means the
// old process is still running and must retain its original configuration.
func SwitchDatabase(cfg DBConfig, migrate bool, activate func() error) error {
	if !dbMu.TryLock() {
		return errors.New("数据库操作进行中，请稍后重试")
	}
	defer dbMu.Unlock()
	if DB == nil || activate == nil {
		return errors.New("数据库未就绪")
	}
	original, readErr := os.ReadFile(dbConfigPath)
	missing := errors.Is(readErr, os.ErrNotExist)
	current := DBConfig{Type: "sqlite"}
	var err error
	if !missing {
		if readErr != nil {
			return readErr
		}
		current, err = parseDBConfig(dbConfigPath, original)
		if err != nil {
			return err
		}
	}
	if current.Type != DB.Dialector.Name() {
		return errors.New("运行中的数据库与配置不一致，请检查配置")
	}
	if migrate {
		if err := checkMigrationSource(current); err != nil {
			return err
		}
		if cfg.Type != "postgres" {
			return errors.New("迁移目标必须为 PostgreSQL")
		}
	}
	var next *gorm.DB
	switch cfg.Type {
	case "sqlite":
		cfg = DBConfig{Type: "sqlite"}
		next, err = openSQLiteFn()
	case "postgres":
		if err := validatePostgresConfig(cfg); err != nil {
			return err
		}
		next, err = openPostgresFn(cfg)
	default:
		return errors.New("不支持的数据库类型")
	}
	if err != nil {
		return fmt.Errorf("打开新数据库失败: %w", err)
	}
	if next == DB {
		return errors.New("目标连接不得复用运行中连接")
	}
	defer closeHandle(next)
	// Bound the downtime if a target table is locked or a network connection stalls.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	next = next.WithContext(ctx)
	cfg.WebPort = current.WebPort
	if err := configUnchanged(original, missing); err != nil {
		return err
	}
	if err := autoMigrateAll(next); err != nil {
		return fmt.Errorf("新数据库表结构迁移失败: %w", err)
	}
	if migrate {
		// Reserve SQLite's writer slot before taking the snapshot. Keep it through
		// activation so no acknowledged writes can land in a gap between requests.
		source := DB.Begin()
		if source.Error != nil {
			return source.Error
		}
		defer source.Rollback()
		if err := source.Exec("UPDATE sys_config SET value = value WHERE 1=0").Error; err != nil {
			return err
		}
		if err := copySnapshot(source, next, 500, true); err != nil {
			return err
		}
	} else if err := next.Transaction(prepareSwitchDefaults); err != nil {
		return err
	}
	if err := configUnchanged(original, missing); err != nil {
		return err
	}
	written, err := saveDBConfig(cfg)
	if err != nil {
		return fmt.Errorf("保存配置文件失败: %w", err)
	}
	err = activate()
	if err == nil {
		err = errors.New("面板进程未重新启动")
	}
	// Activation can block while stopping the tunnel. Never restore or delete
	// a configuration edited externally during that interval.
	if conflict := configUnchanged(written, false); conflict != nil {
		return fmt.Errorf("面板重启失败，无法安全回滚数据库配置，请检查配置文件: %w", errors.Join(err, conflict))
	}
	var rollbackErr error
	if missing {
		rollbackErr = os.Remove(dbConfigPath)
	} else {
		rollbackErr = saveDBConfigBytes(original)
	}
	if rollbackErr != nil {
		return fmt.Errorf("面板重启失败且无法恢复原配置: %w", errors.Join(err, rollbackErr))
	}
	return fmt.Errorf("面板重启失败，已恢复原数据库配置: %w", err)
}
