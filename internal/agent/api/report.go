// 路径: internal/agent/api/report.go
// 公网 IP 检测工具函数
package api

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const maxPublicIPResponseBytes = 256

func fetchValidatedPublicIP(client *http.Client, urls []string, wantV6 bool) string {
	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPublicIPResponseBytes))
			resp.Body.Close()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxPublicIPResponseBytes))
		resp.Body.Close()
		if err != nil {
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
	return fetchValidatedPublicIP(client, urls, wantV6)
}

// GetPublicIP 获取节点公网 IPv4 地址
func GetPublicIP() string {
	urls := []string{
		"https://api.ipify.org",
		"https://ipinfo.io/ip",
		"https://ifconfig.me/ip",
	}

	client := &http.Client{Timeout: 5 * time.Second}
	return fetchValidatedPublicIP(client, urls, false)
}

// GetPublicIPv6 获取节点公网 IPv6 地址
// 使用仅支持 IPv6 的 API 端点，若节点无 IPv6 连通性则返回空字符串
func GetPublicIPv6() string {
	urls := []string{
		"https://api6.ipify.org",
		"https://v6.ident.me",
		"https://ifconfig.co/ip",
	}

	client := &http.Client{Timeout: 5 * time.Second}
	return fetchValidatedPublicIP(client, urls, true)
}
