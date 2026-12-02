package ddns

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type huaweiProvider struct {
	creds Credentials
}

func (p *huaweiProvider) Name() string { return ProviderHuaweiCloud }

func (p *huaweiProvider) baseURL() string {
	if u := strings.TrimRight(strings.TrimSpace(p.creds.Endpoint), "/"); u != "" {
		return u
	}
	return "https://dns.myhuaweicloud.com"
}

func (p *huaweiProvider) doSigned(ctx context.Context, method, pathWithQuery string, body interface{}, out interface{}) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	fullURL := p.baseURL() + pathWithQuery
	parsed, err := url.Parse(fullURL)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	sdkDate := time.Now().UTC().Format("20060102T150405Z")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Host", parsed.Host)
	req.Header.Set("X-Sdk-Date", sdkDate)

	canonicalURI := parsed.EscapedPath()
	if !strings.HasSuffix(canonicalURI, "/") {
		canonicalURI += "/"
	}
	q := parsed.Query()
	qKeys := make([]string, 0, len(q))
	for k := range q {
		qKeys = append(qKeys, k)
	}
	sort.Strings(qKeys)
	qParts := make([]string, 0, len(qKeys))
	for _, k := range qKeys {
		vals := q[k]
		sort.Strings(vals)
		for _, v := range vals {
			qParts = append(qParts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	canonicalQuery := strings.Join(qParts, "&")
	canonicalHeaders := fmt.Sprintf("content-type:application/json\nhost:%s\nx-sdk-date:%s\n", parsed.Host, sdkDate)
	signedHeaders := "content-type;host;x-sdk-date"
	canonicalRequest := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s", method, canonicalURI, canonicalQuery, canonicalHeaders, signedHeaders, sha256Hex(payload))
	stringToSign := fmt.Sprintf("SDK-HMAC-SHA256\n%s\n%s", sdkDate, sha256Hex([]byte(canonicalRequest)))
	sig := hex.EncodeToString(hmacSHA256Bytes([]byte(strings.TrimSpace(p.creds.KeySecret)), []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf("SDK-HMAC-SHA256 Access=%s, SignedHeaders=%s, Signature=%s",
		strings.TrimSpace(p.creds.KeyID), signedHeaders, sig))

	resp, err := p.creds.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &errResp)
		if errResp.Message != "" {
			return fmt.Errorf("华为云 DNS 错误 (%s): %s", errResp.Code, errResp.Message)
		}
		return fmt.Errorf("华为云 DNS 请求失败 (HTTP %d)", resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (p *huaweiProvider) resolveZoneID(ctx context.Context, domain string) (string, error) {
	parts := strings.Split(domain, ".")
	for i := 0; i <= len(parts)-2; i++ {
		candidate := strings.Join(parts[i:], ".") + "."
		var resp struct {
			Zones []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"zones"`
		}
		if err := p.doSigned(ctx, http.MethodGet, "/v2/zones?type=public&name="+url.QueryEscape(candidate), nil, &resp); err != nil {
			return "", err
		}
		for _, z := range resp.Zones {
			if strings.EqualFold(z.Name, candidate) && z.ID != "" {
				return z.ID, nil
			}
		}
	}
	return "", fmt.Errorf("未在华为云 DNS 中找到域名 %s 对应的公网域名区域", domain)
}

func (p *huaweiProvider) UpsertRecord(ctx context.Context, rec RecordConfig, ip string) error {
	rec, ip, err := normalizeRecord(rec, ip)
	if err != nil {
		return err
	}
	zoneID, err := p.resolveZoneID(ctx, rec.Domain)
	if err != nil {
		return err
	}
	fqdn := rec.Domain + "."
	var listResp struct {
		Recordsets []struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Type    string   `json:"type"`
			TTL     int      `json:"ttl"`
			Records []string `json:"records"`
		} `json:"recordsets"`
	}
	qPath := fmt.Sprintf("/v2/zones/%s/recordsets?name=%s&type=%s", zoneID, url.QueryEscape(fqdn), rec.Type)
	if err := p.doSigned(ctx, http.MethodGet, qPath, nil, &listResp); err != nil {
		return err
	}

	payload := map[string]interface{}{
		"name":    fqdn,
		"type":    rec.Type,
		"ttl":     rec.TTL,
		"records": []string{ip},
	}
	for _, rs := range listResp.Recordsets {
		if strings.EqualFold(rs.Name, fqdn) && strings.EqualFold(rs.Type, rec.Type) {
			if len(rs.Records) == 1 && rs.Records[0] == ip && rs.TTL == rec.TTL {
				return nil
			}
			return p.doSigned(ctx, http.MethodPut, fmt.Sprintf("/v2/zones/%s/recordsets/%s", zoneID, rs.ID), payload, nil)
		}
	}
	return p.doSigned(ctx, http.MethodPost, fmt.Sprintf("/v2/zones/%s/recordsets", zoneID), payload, nil)
}
