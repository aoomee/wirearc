package database

import "time"

// DNSProvider stores reusable DNS provider credentials (Cloudflare, AliDNS,
// DNSPod, HuaweiCloud) managed once and shared across ForwardGroup DDNS entries.
type DNSProvider struct {
	ID        string    `gorm:"primaryKey;column:id;size:32" json:"id"`
	Name      string    `gorm:"column:name;size:64;not null" json:"name"`
	Provider  string    `gorm:"column:provider;size:32;not null" json:"provider"`
	KeyID     string    `gorm:"column:key_id;type:text;default:''" json:"-"`
	KeySecret string    `gorm:"column:key_secret;type:text;default:''" json:"-"`
	CreatedAt time.Time `gorm:"column:created_at" json:"created_at"`
	UpdatedAt time.Time `gorm:"column:updated_at" json:"updated_at"`
}

func (DNSProvider) TableName() string { return "dns_providers" }

// ForwardGroup groups multiple front-end relay routes sharing one VLESS landing
// and one unified listening port so the scheduler can dynamically switch the
// active entry IP via DDNS and order subscription fallbacks.
type ForwardGroup struct {
	// Empty for legacy groups, which each present as a separate canvas.
	CanvasID          string     `gorm:"size:32;index;default:''" json:"canvas_id,omitempty"`
	CanvasName        string     `gorm:"size:64;default:''" json:"canvas_name,omitempty"`
	ID                string     `gorm:"primaryKey;column:id;size:32" json:"id"`
	Name              string     `gorm:"column:name;size:128;not null" json:"name"`
	PeerUUID          string     `gorm:"column:peer_uuid;index;size:36;not null" json:"peer_uuid"`
	Protocol          string     `gorm:"column:protocol;size:32;not null" json:"protocol"`
	EntryPort         int        `gorm:"column:entry_port;not null" json:"entry_port"`
	Strategy          string     `gorm:"column:strategy;size:32;not null;default:'failover'" json:"strategy"`
	Switchback        bool       `gorm:"column:switchback;not null;default:true" json:"switchback"`
	QuotaRelayPercent int        `gorm:"column:quota_relay_percent;not null;default:80" json:"quota_relay_percent"`
	CooldownSec       int        `gorm:"column:cooldown_sec;not null;default:120" json:"cooldown_sec"`
	DDNSEnabled       bool       `gorm:"column:ddns_enabled;not null;default:false" json:"ddns_enabled"`
	DDNSProviderID    string     `gorm:"column:ddns_provider_id;index;size:32;default:''" json:"ddns_provider_id"`
	DDNSProvider      string     `gorm:"column:ddns_provider;size:32;default:'cloudflare'" json:"ddns_provider"`
	DDNSDomain        string     `gorm:"column:ddns_domain;size:255;default:''" json:"ddns_domain"`
	DDNSTTL           int        `gorm:"column:ddns_ttl;not null;default:60" json:"ddns_ttl"`
	DDNSKeyID         string     `gorm:"column:ddns_key_id;type:text;default:''" json:"-"`
	DDNSKeySecret     string     `gorm:"column:ddns_key_secret;type:text;default:''" json:"-"`
	DDNSSyncedSpec    string     `gorm:"column:ddns_synced_spec;size:512;default:''" json:"-"`
	ActiveRouteID     string     `gorm:"column:active_route_id;size:32;default:''" json:"active_route_id"`
	ActiveIP          string     `gorm:"column:active_ip;size:64;default:''" json:"active_ip"`
	ActiveEntryName   string     `gorm:"column:active_entry_name;size:128;default:''" json:"active_entry_name"`
	LastSwitchAt      *time.Time `gorm:"column:last_switch_at" json:"last_switch_at,omitempty"`
	LastSwitchReason  string     `gorm:"column:last_switch_reason;size:255;default:''" json:"last_switch_reason"`
	LastDDNSError     string     `gorm:"column:last_ddns_error;size:255;default:''" json:"last_ddns_error"`
	AllDown           bool       `gorm:"column:all_down;not null;default:false" json:"all_down"`
	CreatedAt         time.Time  `gorm:"column:created_at" json:"created_at"`
	UpdatedAt         time.Time  `gorm:"column:updated_at" json:"updated_at"`
}

func (ForwardGroup) TableName() string { return "forward_groups" }

// PortForward owns an entry socket. Landing nodes may be shared by any number
// of entries. Configuration is immutable until the two agents finish cleanup.
type PortForward struct {
	ID             string `gorm:"primaryKey;size:32" json:"id"`
	GroupID        string `gorm:"index;size:32;default:''" json:"group_id"`
	EntryUUID      string `gorm:"uniqueIndex:forward_socket;not null" json:"entry_uuid"`
	EntryPort      int    `gorm:"uniqueIndex:forward_socket;not null" json:"entry_port"`
	PeerUUID       string `gorm:"index;not null" json:"peer_uuid"`
	Mode           string `json:"mode"`
	Protocol       string `json:"protocol"`
	Priority       int    `gorm:"not null;default:10" json:"priority"`
	Weight         int    `gorm:"not null;default:1" json:"weight"`
	Enabled        bool   `gorm:"not null;default:true" json:"enabled"`
	Revision       uint64 `gorm:"not null;default:1" json:"revision"`
	Slot           *int   `gorm:"uniqueIndex" json:"-"`
	EntryInstallID string `json:"-"`
	PeerInstallID  string `json:"-"`
	EntryIdentity  string `json:"-"`
	PeerIdentity   string `json:"-"`
	Removing       bool   `json:"removing"`
	EntryRemoved   bool   `json:"-"`
	PeerRemoved    bool   `json:"-"`
}
