// 路径: internal/agent/api/report.go
// 公网 IP 检测工具函数
package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const maxPublicIPResponseBytes = 256

func fetchValidatedPublicIP(ctx context.Context, client *http.Client, urls []string, wantV6 bool) string {
	for _, u := range urls {
		if ctx.Err() != nil {
			return ""
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPublicIPResponseBytes))
			resp.Body.Close()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxPublicIPResponseBytes+1))
		resp.Body.Close()
		if err != nil || len(body) > maxPublicIPResponseBytes {
			continue
		}
		raw := strings.TrimSpace(strings.Trim(string(body), "[]"))
		if raw == "" {
			continue
		}
		parsed := net.ParseIP(raw)
		if parsed == nil {
			continue
		}
		if wantV6 {
			if parsed.To4() == nil {
				return parsed.String()
			}
		} else if v4 := parsed.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}

// ValidatePublicIPForTest exposes fetchValidatedPublicIP for cross-package tests.
func ValidatePublicIPForTest(client *http.Client, urls []string, wantV6 bool) string {
	return fetchValidatedPublicIP(context.Background(), client, urls, wantV6)
}

// GetPublicIP 获取节点公网 IPv4 地址
func GetPublicIP() string { return publicIPv4(context.Background()) }
func publicIPv4(ctx context.Context) string {
	urls := []string{
		"https://api.ipify.org",
		"https://ipinfo.io/ip",
		"https://ifconfig.me/ip",
	}

	client := &http.Client{Timeout: 5 * time.Second}
	return fetchValidatedPublicIP(ctx, client, urls, false)
}

// GetPublicIPv6 获取节点公网 IPv6 地址
// 使用仅支持 IPv6 的 API 端点，若节点无 IPv6 连通性则返回空字符串
func GetPublicIPv6() string { return publicIPv6(context.Background()) }
func publicIPv6(ctx context.Context) string {
	urls := []string{
		"https://api6.ipify.org",
		"https://v6.ident.me",
		"https://ifconfig.co/ip",
	}

	client := &http.Client{Timeout: 5 * time.Second}
	return fetchValidatedPublicIP(ctx, client, urls, true)
}

// PublicIPs bounds both families together so a missing route cannot stall a command.
func PublicIPs(ctx context.Context) (string, string) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	v6 := make(chan string, 1)
	go func() { v6 <- publicIPv6(ctx) }()
	return publicIPv4(ctx), <-v6
}
