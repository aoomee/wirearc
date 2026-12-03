package ddns

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type alidnsProvider struct {
	creds Credentials
}

func (p *alidnsProvider) Name() string { return ProviderAliDNS }

func (p *alidnsProvider) baseURL() string {
	if u := strings.TrimRight(strings.TrimSpace(p.creds.Endpoint), "/"); u != "" {
		return u
	}
	return "https://alidns.aliyuncs.com"
}

func aliPercentEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func (p *alidnsProvider) callRPC(ctx context.Context, action string, extra map[string]string, out interface{}) error {
	nonceBytes := make([]byte, 8)
	_, _ = rand.Read(nonceBytes)
	params := map[string]string{
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      strings.TrimSpace(p.creds.KeyID),
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   hex.EncodeToString(nonceBytes),
		"Action":           action,
	}
	for k, v := range extra {
		params[k] = v
	}

	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	canonical := make([]string, 0, len(keys))
	for _, k := range keys {
		canonical = append(canonical, aliPercentEncode(k)+"="+aliPercentEncode(params[k]))
	}
	canonicalQuery := strings.Join(canonical, "&")
	stringToSign := "GET&%2F&" + aliPercentEncode(canonicalQuery)

	mac := hmac.New(sha1.New, []byte(strings.TrimSpace(p.creds.KeySecret)+"&"))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	reqURL := p.baseURL() + "/?" + canonicalQuery + "&Signature=" + aliPercentEncode(sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}
	resp, err := p.creds.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var errResp struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	_ = json.Unmarshal(raw, &errResp)
	if resp.StatusCode >= 400 || errResp.Code != "" {
		return fmt.Errorf("阿里云 DNS 错误 (%s): %s", errResp.Code, errResp.Message)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (p *alidnsProvider) UpsertRecord(ctx context.Context, rec RecordConfig, ip string) error {
	rec, ip, err := normalizeRecord(rec, ip)
	if err != nil {
		return err
	}
	root, sub := splitDomain(rec.Domain)
	ttl := rec.TTL

	var listResp struct {
		DomainRecords struct {
			Record []struct {
				RecordID string `json:"RecordId"`
				Line     string `json:"Line"`
				Value    string `json:"Value"`
				TTL      int    `json:"TTL"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	if err := p.callRPC(ctx, "DescribeSubDomainRecords", map[string]string{
		"SubDomain": rec.Domain,
		"Line":      "default",
		"Type":      rec.Type,
	}, &listResp); err != nil {
		return err
	}

	records := listResp.DomainRecords.Record[:0]
	for _, record := range listResp.DomainRecords.Record {
		if record.Line == "default" {
			records = append(records, record)
		}
	}
	if len(records) == 0 {
		return p.callRPC(ctx, "AddDomainRecord", map[string]string{
			"DomainName": root,
			"Line":       "default",
			"RR":         sub,
			"Type":       rec.Type,
			"Value":      ip,
			"TTL":        strconv.Itoa(ttl),
		}, nil)
	}

	primary := records[0]
	if primary.Value != ip || primary.TTL != ttl {
		if err := p.callRPC(ctx, "UpdateDomainRecord", map[string]string{
			"RecordId": primary.RecordID,
			"Line":     "default",
			"RR":       sub,
			"Type":     rec.Type,
			"Value":    ip,
			"TTL":      strconv.Itoa(ttl),
		}, nil); err != nil {
			return err
		}
	}
	for i := 1; i < len(records); i++ {
		if records[i].RecordID == "" {
			continue
		}
		if err := p.callRPC(ctx, "DeleteDomainRecord", map[string]string{
			"RecordId": records[i].RecordID,
		}, nil); err != nil {
			return err
		}
	}
	return nil
}
