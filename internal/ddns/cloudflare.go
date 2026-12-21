package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type cloudflareProvider struct {
	creds Credentials
}

func (p *cloudflareProvider) Name() string { return ProviderCloudflare }

func (p *cloudflareProvider) baseURL() string {
	if u := strings.TrimRight(strings.TrimSpace(p.creds.Endpoint), "/"); u != "" {
		return u
	}
	return "https://api.cloudflare.com/client/v4"
}

func (p *cloudflareProvider) doJSON(ctx context.Context, method, endpoint string, body interface{}, out interface{}) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(p.creds.KeySecret))
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.creds.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return fmt.Errorf("Cloudflare 响应解析失败 (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 || !env.Success {
		if len(env.Errors) > 0 && env.Errors[0].Message != "" {
			return fmt.Errorf("Cloudflare API 错误: %s", env.Errors[0].Message)
		}
		return fmt.Errorf("Cloudflare API 请求失败 (HTTP %d)", resp.StatusCode)
	}
	if out != nil && len(env.Result) > 0 {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func (p *cloudflareProvider) resolveZoneID(ctx context.Context, domain string) (string, error) {
	if z := strings.TrimSpace(p.creds.KeyID); z != "" {
		return z, nil
	}
	parts := strings.Split(domain, ".")
	for i := 0; i <= len(parts)-2; i++ {
		candidate := strings.Join(parts[i:], ".")
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		endpoint := fmt.Sprintf("%s/zones?name=%s&status=active&per_page=1", p.baseURL(), url.QueryEscape(candidate))
		if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &zones); err != nil {
			return "", err
		}
		if len(zones) > 0 && zones[0].ID != "" {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("未在 Cloudflare 中找到域名 %s 对应的托管区域 (Zone)", domain)
}

func (p *cloudflareProvider) UpsertRecord(ctx context.Context, rec RecordConfig, ip string) error {
	rec, ip, err := normalizeRecord(rec, ip)
	if err != nil {
		return err
	}
	zoneID, err := p.resolveZoneID(ctx, rec.Domain)
	if err != nil {
		return err
	}

	var existing []struct {
		ID      string `json:"id"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
		Proxied bool   `json:"proxied"`
	}
	escapedZoneID := url.PathEscape(zoneID)
	listURL := fmt.Sprintf("%s/zones/%s/dns_records?type=%s&name=%s", p.baseURL(), escapedZoneID, url.QueryEscape(rec.Type), url.QueryEscape(rec.Domain))
	if err := p.doJSON(ctx, http.MethodGet, listURL, nil, &existing); err != nil {
		return err
	}

	payload := map[string]interface{}{
		"type":    rec.Type,
		"name":    rec.Domain,
		"content": ip,
		"ttl":     rec.TTL,
		"proxied": false, // Never proxy raw TCP/VLESS relay records through CF HTTP orange cloud.
	}

	if len(existing) == 0 {
		createURL := fmt.Sprintf("%s/zones/%s/dns_records", p.baseURL(), escapedZoneID)
		return p.doJSON(ctx, http.MethodPost, createURL, payload, nil)
	}

	primary := existing[0]
	if primary.Content != ip || primary.TTL != rec.TTL || primary.Proxied {
		updateURL := fmt.Sprintf("%s/zones/%s/dns_records/%s", p.baseURL(), escapedZoneID, url.PathEscape(primary.ID))
		if err := p.doJSON(ctx, http.MethodPut, updateURL, payload, nil); err != nil {
			return err
		}
	}
	// Remove extra duplicate records of the same type so clients only resolve the active relay IP.
	for i := 1; i < len(existing); i++ {
		if existing[i].ID == "" {
			continue
		}
		delURL := fmt.Sprintf("%s/zones/%s/dns_records/%s", p.baseURL(), escapedZoneID, url.PathEscape(existing[i].ID))
		if err := p.doJSON(ctx, http.MethodDelete, delURL, nil, nil); err != nil {
			return errors.Join(errors.New("清理多余旧 DNS 记录失败"), err)
		}
	}
	return nil
}
