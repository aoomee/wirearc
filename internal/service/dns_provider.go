package service

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"wirearc/internal/database"
	"wirearc/internal/ddns"
)

type DNSProviderRequest struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	KeyID     string `json:"key_id,omitempty"`
	KeySecret string `json:"key_secret,omitempty"`
}

// DNSProviderView is the safe API DTO for global DNS providers; raw secrets are never returned.
type DNSProviderView struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Provider         string `json:"provider"`
	KeyIDHint        string `json:"key_id_hint,omitempty"`
	SecretConfigured bool   `json:"secret_configured"`
	UsesGlobalCF     bool   `json:"uses_global_cf,omitempty"`
	InUseCount       int64  `json:"in_use_count"`
}

func hasGlobalCFTokenWithDB(db *gorm.DB) bool {
	if db == nil || !db.Migrator().HasTable(&database.SysConfig{}) {
		return false
	}
	var cfg database.SysConfig
	if err := db.Where("key = ?", "cf_api_key").First(&cfg).Error; err != nil {
		return false
	}
	return strings.TrimSpace(cfg.Value) != ""
}

func HasGlobalCFToken() bool {
	return hasGlobalCFTokenWithDB(database.DB)
}

func validateDNSProviderReq(req *DNSProviderRequest, isCreate bool) error {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len([]rune(req.Name)) > 64 {
		return errors.New("名称需为 1-64 个字符")
	}
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	switch req.Provider {
	case ddns.ProviderCloudflare, ddns.ProviderAliDNS, ddns.ProviderDNSPod, ddns.ProviderHuaweiCloud:
	default:
		return errors.New("不支持的 DNS 服务商")
	}
	req.KeyID = strings.TrimSpace(req.KeyID)
	req.KeySecret = strings.TrimSpace(req.KeySecret)
	if isCreate {
		if req.Provider == ddns.ProviderCloudflare {
			if req.KeySecret == "" && !HasGlobalCFToken() {
				return errors.New("请填写 Cloudflare API Token（或先在 CF 配置中保存全局 Token）")
			}
		} else {
			if req.KeyID == "" || req.KeySecret == "" {
				return errors.New("请完整填写 API Key ID 与 Secret")
			}
		}
	}
	return nil
}

func ListDNSProviders() ([]DNSProviderView, error) {
	if database.DB == nil || !database.DB.Migrator().HasTable(&database.DNSProvider{}) {
		return []DNSProviderView{}, nil
	}
	var items []database.DNSProvider
	if err := database.DB.Order("created_at ASC").Find(&items).Error; err != nil {
		return nil, err
	}
	usage := map[string]int64{}
	if database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		type row struct {
			ProviderID string `gorm:"column:ddns_provider_id"`
			Cnt        int64  `gorm:"column:cnt"`
		}
		var rows []row
		_ = database.DB.Model(&database.ForwardGroup{}).
			Select("ddns_provider_id, COUNT(*) AS cnt").
			Where("ddns_provider_id <> ''").
			Group("ddns_provider_id").
			Scan(&rows).Error
		for _, r := range rows {
			usage[r.ProviderID] = r.Cnt
		}
	}
	globalCF := HasGlobalCFToken()
	out := make([]DNSProviderView, 0, len(items))
	for _, it := range items {
		usesGlobal := it.Provider == ddns.ProviderCloudflare && strings.TrimSpace(it.KeySecret) == "" && globalCF
		out = append(out, DNSProviderView{
			ID:               it.ID,
			Name:             it.Name,
			Provider:         it.Provider,
			KeyIDHint:        maskCredentialHint(it.KeyID),
			SecretConfigured: strings.TrimSpace(it.KeySecret) != "" || usesGlobal,
			UsesGlobalCF:     usesGlobal,
			InUseCount:       usage[it.ID],
		})
	}
	return out, nil
}

func CreateDNSProvider(req DNSProviderRequest) (DNSProviderView, error) {
	if err := validateDNSProviderReq(&req, true); err != nil {
		return DNSProviderView{}, err
	}
	item := database.DNSProvider{
		ID:        strings.ReplaceAll(uuid.New().String(), "-", ""),
		Name:      req.Name,
		Provider:  req.Provider,
		KeyID:     req.KeyID,
		KeySecret: req.KeySecret,
	}
	if err := requireSingleWrite(sensitiveDB(database.DB).Create(&item)); err != nil {
		return DNSProviderView{}, err
	}
	usesGlobal := item.Provider == ddns.ProviderCloudflare && item.KeySecret == "" && HasGlobalCFToken()
	return DNSProviderView{
		ID:               item.ID,
		Name:             item.Name,
		Provider:         item.Provider,
		KeyIDHint:        maskCredentialHint(item.KeyID),
		SecretConfigured: item.KeySecret != "" || usesGlobal,
		UsesGlobalCF:     usesGlobal,
	}, nil
}

func UpdateDNSProvider(req DNSProviderRequest) (DNSProviderView, error) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		return DNSProviderView{}, errors.New("缺少 DNS 提供商 ID")
	}
	if err := validateDNSProviderReq(&req, false); err != nil {
		return DNSProviderView{}, err
	}
	domainAssignmentMu.Lock()
	defer domainAssignmentMu.Unlock()
	var updated database.DNSProvider
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var cur database.DNSProvider
		if err := tx.First(&cur, "id = ?", id).Error; err != nil {
			return errors.New("DNS 提供商不存在")
		}
		providerChanged := cur.Provider != req.Provider
		cur.Name = req.Name
		cur.Provider = req.Provider
		if providerChanged {
			cur.KeyID = req.KeyID
			cur.KeySecret = req.KeySecret
		} else {
			if req.KeyID != "" {
				cur.KeyID = req.KeyID
			}
			if req.KeySecret != "" {
				cur.KeySecret = req.KeySecret
			}
		}
		if cur.Provider != ddns.ProviderCloudflare && (cur.KeyID == "" || cur.KeySecret == "") {
			return errors.New("切换服务商后请完整填写 API Key ID 与 Secret")
		}
		if cur.Provider == ddns.ProviderCloudflare && cur.KeySecret == "" && !hasGlobalCFTokenWithDB(tx) {
			return errors.New("请填写 Cloudflare API Token")
		}
		if err := requireSingleWrite(sensitiveDB(tx).Select("*").Updates(&cur)); err != nil {
			return err
		}
		// Keep denormalized provider type on referencing groups in sync and force re-sync if provider/credentials changed.
		credsChanged := providerChanged || req.KeyID != "" || req.KeySecret != ""
		if credsChanged {
			updates := map[string]interface{}{"ddns_synced_spec": ""}
			if providerChanged {
				updates["ddns_provider"] = cur.Provider
			}
			if err := tx.Model(&database.ForwardGroup{}).Where("ddns_provider_id = ?", cur.ID).Updates(updates).Error; err != nil {
				return err
			}
		}
		updated = cur
		return nil
	})
	if err != nil {
		return DNSProviderView{}, err
	}
	var inUse int64
	if database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		_ = database.DB.Model(&database.ForwardGroup{}).Where("ddns_provider_id = ?", updated.ID).Count(&inUse).Error
	}
	usesGlobal := updated.Provider == ddns.ProviderCloudflare && updated.KeySecret == "" && HasGlobalCFToken()
	return DNSProviderView{
		ID:               updated.ID,
		Name:             updated.Name,
		Provider:         updated.Provider,
		KeyIDHint:        maskCredentialHint(updated.KeyID),
		SecretConfigured: updated.KeySecret != "" || usesGlobal,
		UsesGlobalCF:     usesGlobal,
		InUseCount:       inUse,
	}, nil
}

func DeleteDNSProvider(id string) error {
	// Serialize the reference check with assigning this provider to a group.
	domainAssignmentMu.Lock()
	defer domainAssignmentMu.Unlock()
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("缺少 DNS 提供商 ID")
	}
	return database.DB.Transaction(func(tx *gorm.DB) error {
		var cur database.DNSProvider
		if err := tx.First(&cur, "id = ?", id).Error; err != nil {
			return errors.New("DNS 提供商不存在")
		}
		var ref database.ForwardGroup
		if err := tx.Where("ddns_provider_id = ?", id).First(&ref).Error; err == nil {
			return fmt.Errorf("调度组「%s」正在使用该 DNS 提供商，请先解绑后再删除", ref.Name)
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		return requireSingleWrite(tx.Delete(&cur))
	})
}
