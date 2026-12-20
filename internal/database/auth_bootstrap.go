package database

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

const InitialAdminPasswordFile = "initial-admin-password"
const InitialAdminPasswordEnv = "WIREARC_INITIAL_ADMIN_PASSWORD"
const generatedPasswordBytes = 24

// ValidateAdminPassword also guards bcrypt's 72-byte limit without truncation.
func ValidateAdminPassword(password string) error {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < 12 || len(password) > 72 {
		return errors.New("密码至少需要 12 个字符，且不能超过 72 字节")
	}
	if strings.TrimSpace(password) != password || strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("密码不能以空白开头或结尾，也不能包含换行")
	}
	return nil
}

type authState struct {
	hasAdmin    bool
	pendingName string
	hasSecret   bool
}

// Both switch validation and bootstrap reject incomplete credentials. Never
// return the password hash or session key to callers.
func readAuthState(tx *gorm.DB) (authState, error) {
	var rows []SysConfig
	if err := tx.Where("key IN ?", []string{"admin_username", "admin_password", "jwt_secret"}).Find(&rows).Error; err != nil {
		return authState{}, err
	}
	settings := make(map[string]string, len(rows))
	for _, row := range rows {
		settings[row.Key] = row.Value
	}
	username, hasUsername := settings["admin_username"]
	passwordHash, hasPassword := settings["admin_password"]
	if hasUsername != hasPassword || (hasUsername && (strings.TrimSpace(username) == "" || passwordHash == "")) {
		return authState{}, errors.New("管理员配置不完整，请恢复数据库备份；不会自动重置账号")
	}
	if hasPassword {
		if _, err := bcrypt.Cost([]byte(passwordHash)); err != nil {
			return authState{}, errors.New("管理员密码记录损坏，请恢复数据库备份")
		}
	}
	secret, hasSecret := settings["jwt_secret"]
	if hasSecret && strings.TrimSpace(secret) == "" {
		return authState{}, errors.New("会话密钥为空，请恢复数据库备份")
	}
	return authState{hasAdmin: hasUsername, hasSecret: hasSecret, pendingName: pendingPasswordName([]byte(passwordHash))}, nil
}

// Account creation and JWT initialization are atomic. Existing credentials are
// never replaced, including when a deployment changes its bootstrap environment.
func initializeAuth(db *gorm.DB, dataDir, configuredPassword string) (created bool, err error) {
	var pending string
	err = db.Transaction(func(tx *gorm.DB) error {
		state, err := readAuthState(tx)
		if err != nil {
			return err
		}
		if !state.hasSecret {
			secretBytes := make([]byte, 32)
			if _, err := rand.Read(secretBytes); err != nil {
				return err
			}
			if err := tx.Create(&SysConfig{Key: "jwt_secret", Value: hex.EncodeToString(secretBytes), Description: "系统核心加密密钥 (请勿泄露)"}).Error; err != nil {
				return err
			}
		}
		if state.hasAdmin {
			// Resume publication only for this account after a crash between
			// commit and rename. Never regenerate a removed recovery file.
			pending = filepath.Join(dataDir, state.pendingName)
			return nil
		}
		password := configuredPassword
		generated := password == ""
		if generated {
			secretBytes := make([]byte, generatedPasswordBytes)
			if _, err := rand.Read(secretBytes); err != nil {
				return err
			}
			password = base64.RawURLEncoding.EncodeToString(secretBytes)
		}
		if err := ValidateAdminPassword(password); err != nil {
			return err
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		// Unique keys decide which concurrent initializer owns account creation
		// before it writes the recovery file. A losing transaction writes no file.
		if err := tx.Create(&SysConfig{Key: "admin_username", Value: "admin", Description: "管理员登录账号"}).Error; err != nil {
			return err
		}
		if err := tx.Create(&SysConfig{Key: "admin_password", Value: string(hash), Description: "管理员密码(Bcrypt加密)"}).Error; err != nil {
			return err
		}
		if generated {
			dest, statErr := os.Lstat(filepath.Join(dataDir, InitialAdminPasswordFile))
			if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				return statErr
			}
			if statErr == nil && dest.IsDir() {
				return errors.New("初始密码文件路径是目录")
			}
			pending = filepath.Join(dataDir, pendingPasswordName(hash))
			if err := writePasswordFile(pending, password); err != nil {
				return err
			}
		}
		created = true
		return nil
	})
	if err != nil {
		// A lost PostgreSQL commit reply is ambiguous. Keep its private
		// candidate available for recovery on the next successful startup.
		if created && pending != "" && db.Dialector.Name() == "sqlite" {
			err = errors.Join(err, os.Remove(pending))
		}
		return false, err
	}
	if pending != "" {
		if err := publishInitialPassword(db, pending, created); err != nil {
			return false, err
		}
	}
	return created, nil
}

// Bind the private staging name to the salted record, not the plaintext.
func pendingPasswordName(hash []byte) string {
	id := sha256.Sum256(hash)
	return ".initial-admin-password-pending-" + hex.EncodeToString(id[:])
}

func publishInitialPassword(db *gorm.DB, pending string, created bool) error {
	info, err := os.Lstat(pending)
	if errors.Is(err, os.ErrNotExist) && !created {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(base64.RawURLEncoding.EncodedLen(generatedPasswordBytes)+1) {
		return errors.New("初始密码暂存文件异常，请检查数据目录")
	}
	if !created {
		// Verify a previous process's candidate before replacing the file.
		var row SysConfig
		if err := db.First(&row, "key = ?", "admin_password").Error; err != nil {
			return err
		}
		data, err := os.ReadFile(pending)
		if err != nil {
			return err
		}
		if bcrypt.CompareHashAndPassword([]byte(row.Value), bytes.TrimSuffix(data, []byte("\n"))) != nil {
			return errors.New("暂存的初始密码与当前账号不匹配")
		}
	}
	return os.Rename(pending, filepath.Join(filepath.Dir(pending), InitialAdminPasswordFile))
}

func writePasswordFile(path, password string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".initial-admin-password-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(password + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Rename replaces a stale file or symlink, never follows it to another file.
	return os.Rename(f.Name(), path)
}

// Remove only the file belonging to the credential that was actually changed.
// A file left by a different database must not be removed after a database switch.
func RemoveInitialAdminPassword(dataDir, oldHash string) error {
	path := filepath.Join(dataDir, InitialAdminPasswordFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("初始密码文件不是普通文件，请手动检查")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	password := strings.TrimSuffix(string(data), "\n")
	if bcrypt.CompareHashAndPassword([]byte(oldHash), []byte(password)) != nil {
		return nil
	}
	return os.Remove(path)
}
