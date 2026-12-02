// Package ddns provides a lightweight, dependency-free multi-provider Dynamic DNS
// interface supporting Cloudflare, AliDNS, DNSPod, and Huawei Cloud DNS.
package ddns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	ProviderCloudflare  = "cloudflare"
	ProviderAliDNS      = "alidns"
	ProviderDNSPod      = "dnspod"
	ProviderHuaweiCloud = "huaweicloud"
)

// RecordConfig describes the DNS record to update.
type RecordConfig struct {
	Domain  string // Full FQDN, e.g. relay.example.com
	Type    string // "A" or "AAAA" (auto-detected from IP when empty)
	TTL     int    // Seconds (clamped to provider minimum, default 60)
	Proxied bool   // Cloudflare only; always false for raw TCP/VLESS relays
}

// Credentials holds provider-specific API credentials. Never log or serialize to clients.
type Credentials struct {
	Provider  string
	KeyID     string // AliDNS AccessKeyId / DNSPod SecretId / HuaweiCloud AK / CF optional ZoneID
	KeySecret string // CF API Token / AliDNS AccessKeySecret / DNSPod SecretKey / HuaweiCloud SK
	Endpoint  string // Optional base URL override (primarily for tests)
	Client    *http.Client
}

// Provider abstracts DNS record upsert operations across DNS vendors.
type Provider interface {
	Name() string
	UpsertRecord(ctx context.Context, rec RecordConfig, ip string) error
}

// NewProvider builds a DDNS Provider for the requested vendor.
func NewProvider(creds Credentials) (Provider, error) {
	name := strings.ToLower(strings.TrimSpace(creds.Provider))
	client := creds.Client
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	creds.Client = client
	switch name {
	case ProviderCloudflare:
		if strings.TrimSpace(creds.KeySecret) == "" {
			return nil, errors.New("Cloudflare DDNS 需要配置 API Token")
		}
		return &cloudflareProvider{creds: creds}, nil
	case ProviderAliDNS:
		if strings.TrimSpace(creds.KeyID) == "" || strings.TrimSpace(creds.KeySecret) == "" {
			return nil, errors.New("阿里云 DNS 需要配置 AccessKey ID 和 AccessKey Secret")
		}
		return &alidnsProvider{creds: creds}, nil
	case ProviderDNSPod:
		if strings.TrimSpace(creds.KeyID) == "" || strings.TrimSpace(creds.KeySecret) == "" {
			return nil, errors.New("腾讯云 DNSPod 需要配置 SecretId 和 SecretKey")
		}
		return &dnspodProvider{creds: creds}, nil
	case ProviderHuaweiCloud:
		if strings.TrimSpace(creds.KeyID) == "" || strings.TrimSpace(creds.KeySecret) == "" {
			return nil, errors.New("华为云 DNS 需要配置 Access Key (AK) 和 Secret Key (SK)")
		}
		return &huaweiProvider{creds: creds}, nil
	default:
		return nil, fmt.Errorf("不支持的 DDNS 服务商: %q", creds.Provider)
	}
}

func normalizeRecord(rec RecordConfig, ip string) (RecordConfig, string, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Domain), "."))
	if domain == "" || !strings.Contains(domain, ".") || strings.ContainsAny(domain, " /\\:@") {
		return rec, "", errors.New("无效的 DDNS 域名")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() {
		return rec, "", errors.New("无效的目标 IP 地址")
	}
	recType := strings.ToUpper(strings.TrimSpace(rec.Type))
	if recType == "" {
		if addr.Is4() {
			recType = "A"
		} else {
			recType = "AAAA"
		}
	}
	if recType != "A" && recType != "AAAA" {
		return rec, "", fmt.Errorf("不支持的记录类型: %s", recType)
	}
	if (recType == "A" && !addr.Is4()) || (recType == "AAAA" && !addr.Is6()) {
		return rec, "", fmt.Errorf("记录类型 %s 与 IP %s 不匹配", recType, addr.String())
	}
	ttl := rec.TTL
	if ttl < 60 {
		ttl = 60
	}
	if ttl > 86400 {
		ttl = 86400
	}
	rec.Domain = domain
	rec.Type = recType
	rec.TTL = ttl
	return rec, addr.String(), nil
}

// splitDomain splits a FQDN into (rootDomain, subDomain) using a simple two-label
// heuristic with common multi-label ccSLD awareness (e.g. .com.cn, .co.uk).
func splitDomain(fqdn string) (root, sub string) {
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	parts := strings.Split(fqdn, ".")
	if len(parts) <= 2 {
		return fqdn, "@"
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	rootLabels := 2
	switch last2 {
	case "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.uk", "org.uk", "co.jp", "com.hk", "com.tw", "com.sg", "com.au":
		if len(parts) >= 3 {
			rootLabels = 3
		}
	}
	if len(parts) == rootLabels {
		return fqdn, "@"
	}
	root = strings.Join(parts[len(parts)-rootLabels:], ".")
	sub = strings.Join(parts[:len(parts)-rootLabels], ".")
	return root, sub
}
