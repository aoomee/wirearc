package ddns

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type dnspodProvider struct {
	creds Credentials
}

func (p *dnspodProvider) Name() string { return ProviderDNSPod }

func (p *dnspodProvider) baseURL() string {
	if u := strings.TrimRight(strings.TrimSpace(p.creds.Endpoint), "/"); u != "" {
		return u
	}
	return "https://dnspod.tencentcloudapi.com"
}

func hmacSHA256Bytes(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (p *dnspodProvider) callTC3(ctx context.Context, action string, body interface{}, out interface{}) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	endpoint := p.baseURL()
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return err
	}
	host := parsed.Host
	const service = "dnspod"
	const contentType = "application/json; charset=utf-8"

	now := time.Now().UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	date := now.Format("2006-01-02")

	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-tc-action:%s\n", contentType, host, strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, sha256Hex(payload))
	credentialScope := fmt.Sprintf("%s/%s/tc3_request", date, service)
	stringToSign := fmt.Sprintf("TC3-HMAC-SHA256\n%s\n%s\n%s", ts, credentialScope, sha256Hex([]byte(canonicalRequest)))

	secretDate := hmacSHA256Bytes([]byte("TC3"+strings.TrimSpace(p.creds.KeySecret)), []byte(date))
	secretService := hmacSHA256Bytes(secretDate, []byte(service))
	secretSigning := hmacSHA256Bytes(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256Bytes(secretSigning, []byte(stringToSign)))

	auth := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		strings.TrimSpace(p.creds.KeyID), credentialScope, signedHeaders, signature)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Host", host)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", "2021-03-23")
	req.Header.Set("X-TC-Timestamp", ts)

	resp, err := p.creds.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var env struct {
		Response json.RawMessage `json:"Response"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("DNSPod 响应解析失败 (HTTP %d)", resp.StatusCode)
	}
	var errBox struct {
		Error *struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	}
	_ = json.Unmarshal(env.Response, &errBox)
	if resp.StatusCode >= 400 || errBox.Error != nil {
		if errBox.Error != nil {
			return fmt.Errorf("DNSPod API 错误 (%s): %s", errBox.Error.Code, errBox.Error.Message)
		}
		return fmt.Errorf("DNSPod API 请求失败 (HTTP %d)", resp.StatusCode)
	}
	if out != nil && len(env.Response) > 0 {
		return json.Unmarshal(env.Response, out)
	}
	return nil
}

func (p *dnspodProvider) UpsertRecord(ctx context.Context, rec RecordConfig, ip string) error {
	rec, ip, err := normalizeRecord(rec, ip)
	if err != nil {
		return err
	}
	root, sub := splitDomain(rec.Domain)

	type dnspodRecord struct {
		RecordID uint64 `json:"RecordId"`
		Value    string `json:"Value"`
		TTL      int    `json:"TTL"`
		Line     string `json:"Line"`
		Status   string `json:"Status"`
	}
	var listResp struct {
		RecordList []dnspodRecord `json:"RecordList"`
	}
	listErr := p.callTC3(ctx, "DescribeRecordList", map[string]interface{}{
		"Domain":     root,
		"Subdomain":  sub,
		"RecordType": rec.Type,
		"RecordLine": "默认",
	}, &listResp)
	if listErr != nil && !strings.Contains(listErr.Error(), "ResourceNotFound.NoDataOfRecord") {
		return listErr
	}

	// Strictly scope WireArc DDNS management to the "默认" line so carrier/geo split
	// lines (e.g. 电信, 联通, 移动, 境外) are never overwritten or deleted regardless of order.
	managed := make([]dnspodRecord, 0, len(listResp.RecordList))
	inactiveDefault := false
	for _, item := range listResp.RecordList {
		line := strings.TrimSpace(item.Line)
		if line == "默认" {
			if !strings.EqualFold(item.Status, "ENABLE") {
				inactiveDefault = true
				continue
			}
			managed = append(managed, item)
		}
	}

	if len(managed) == 0 {
		if inactiveDefault {
			return fmt.Errorf("DNSPod 默认线路记录未启用，请检查记录状态")
		}
		return p.callTC3(ctx, "CreateRecord", map[string]interface{}{
			"Domain":     root,
			"SubDomain":  sub,
			"RecordType": rec.Type,
			"RecordLine": "默认",
			"Value":      ip,
			"TTL":        rec.TTL,
		}, nil)
	}

	primary := managed[0]
	if primary.Value != ip || primary.TTL != rec.TTL {
		if err := p.callTC3(ctx, "ModifyRecord", map[string]interface{}{
			"Domain":     root,
			"RecordId":   primary.RecordID,
			"SubDomain":  sub,
			"RecordType": rec.Type,
			"RecordLine": "默认",
			"Value":      ip,
			"TTL":        rec.TTL,
		}, nil); err != nil {
			return err
		}
	}
	for i := 1; i < len(managed); i++ {
		if err := p.callTC3(ctx, "DeleteRecord", map[string]interface{}{
			"Domain":   root,
			"RecordId": managed[i].RecordID,
		}, nil); err != nil {
			return err
		}
	}
	return nil
}
