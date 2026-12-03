package ddns

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestCloudflareProviderCreateUpdateAndDedup(t *testing.T) {
	type cfRec struct {
		ID      string `json:"id"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
		Proxied bool   `json:"proxied"`
	}
	records := []cfRec{}
	deleted := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-secret-token" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"unauthorized"}]}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]string{{"id": "zone-1", "name": "example.com"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-1/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": records})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-1/dns_records":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["proxied"] != false {
				t.Errorf("relay A record must never be proxied")
			}
			records = append(records, cfRec{ID: "rec-1", Content: body["content"].(string), TTL: int(body["ttl"].(float64)), Proxied: false})
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": records[0]})
		case r.Method == http.MethodPut && r.URL.Path == "/zones/zone-1/dns_records/rec-1":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			records[0].Content = body["content"].(string)
			records[0].TTL = int(body["ttl"].(float64))
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": records[0]})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone-1/dns_records/"):
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/zones/zone-1/dns_records/"))
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": "ok"}})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Credentials{Provider: ProviderCloudflare, KeySecret: "cf-secret-token", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	// 1. Create record
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.1"); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if len(records) != 1 || records[0].Content != "198.51.100.1" {
		t.Fatalf("unexpected records after create: %+v", records)
	}
	// 2. Update + dedup duplicate record
	records = append(records, cfRec{ID: "rec-stale", Content: "198.51.100.99", TTL: 60})
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.2"); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if records[0].Content != "198.51.100.2" || len(deleted) != 1 || deleted[0] != "rec-stale" {
		t.Fatalf("unexpected update/dedup state: records=%+v deleted=%v", records, deleted)
	}
	// 3. Reject loopback IP
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com"}, "127.0.0.1"); err == nil {
		t.Fatal("expected loopback IP rejected")
	}
}

func TestAliDNSProviderUpsert(t *testing.T) {
	var actions []string
	var lastValue string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("Signature") == "" || q.Get("AccessKeyId") != "ali-ak" {
			t.Errorf("missing AliDNS signature/AK")
		}
		act := q.Get("Action")
		actions = append(actions, act)
		switch act {
		case "DescribeSubDomainRecords":
			if lastValue == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"DomainRecords": map[string]any{"Record": []any{}}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"DomainRecords": map[string]any{"Record": []map[string]any{{"RecordId": "r1", "Line": "default", "Value": lastValue, "TTL": 60}}}})
			}
		case "AddDomainRecord", "UpdateDomainRecord":
			lastValue = q.Get("Value")
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": "r1"})
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Credentials{Provider: ProviderAliDNS, KeyID: "ali-ak", KeySecret: "ali-sk", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.2"); err != nil {
		t.Fatal(err)
	}
	if lastValue != "198.51.100.2" || strings.Join(actions, ",") != "DescribeSubDomainRecords,AddDomainRecord,DescribeSubDomainRecords,UpdateDomainRecord" {
		t.Fatalf("unexpected AliDNS flow: val=%s actions=%v", lastValue, actions)
	}
}

func TestDNSPodProviderUpsert(t *testing.T) {
	var actions []string
	var curIP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "TC3-HMAC-SHA256 ") {
			t.Errorf("missing TC3 auth header")
		}
		act := r.Header.Get("X-TC-Action")
		actions = append(actions, act)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch act {
		case "DescribeRecordList":
			if curIP == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"Error": map[string]string{"Code": "ResourceNotFound.NoDataOfRecord", "Message": "empty"}}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordList": []map[string]any{{"RecordId": 42, "Value": curIP, "TTL": 60, "Line": "默认", "Status": "ENABLE"}}}})
			}
		case "CreateRecord", "ModifyRecord":
			curIP = body["Value"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": 42}})
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Credentials{Provider: ProviderDNSPod, KeyID: "tc-id", KeySecret: "tc-key", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.2"); err != nil {
		t.Fatal(err)
	}
	if curIP != "198.51.100.2" || strings.Join(actions, ",") != "DescribeRecordList,CreateRecord,DescribeRecordList,ModifyRecord" {
		t.Fatalf("unexpected DNSPod flow: ip=%s actions=%v", curIP, actions)
	}
}

func TestDNSPodProviderPreservesNonDefaultLines(t *testing.T) {
	type rec struct {
		RecordID uint64 `json:"RecordId"`
		Value    string `json:"Value"`
		TTL      int    `json:"TTL"`
		Line     string `json:"Line"`
		Status   string `json:"Status"`
	}
	cases := []struct {
		name           string
		initial        []rec
		wantCreated    bool
		wantModifiedID uint64
		wantDeletedIDs []uint64
	}{
		{
			name: "default_then_telecom",
			initial: []rec{
				{RecordID: 10, Value: "198.51.100.1", TTL: 60, Line: "默认", Status: "ENABLE"},
				{RecordID: 20, Value: "203.0.113.9", TTL: 600, Line: "电信"},
			},
			wantModifiedID: 10,
		},
		{
			name: "telecom_then_default",
			initial: []rec{
				{RecordID: 20, Value: "203.0.113.9", TTL: 600, Line: "电信"},
				{RecordID: 10, Value: "198.51.100.1", TTL: 60, Line: "默认", Status: "ENABLE"},
			},
			wantModifiedID: 10,
		},
		{
			name: "telecom_only_creates_default",
			initial: []rec{
				{RecordID: 20, Value: "203.0.113.9", TTL: 600, Line: "电信"},
			},
			wantCreated: true,
		},
		{
			name: "telecom_and_duplicate_defaults",
			initial: []rec{
				{RecordID: 20, Value: "203.0.113.9", TTL: 600, Line: "电信"},
				{RecordID: 10, Value: "198.51.100.1", TTL: 60, Line: "默认", Status: "ENABLE"},
				{RecordID: 11, Value: "198.51.100.8", TTL: 60, Line: "默认", Status: "ENABLE"},
			},
			wantModifiedID: 10,
			wantDeletedIDs: []uint64{11},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var created bool
			var modifiedID uint64
			var deletedIDs []uint64
			var listLineFilter string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				act := r.Header.Get("X-TC-Action")
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				switch act {
				case "DescribeRecordList":
					listLineFilter, _ = body["RecordLine"].(string)
					// Intentionally return all lines (simulating upstream ignoring filter) to verify client-side safety too.
					_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordList": tc.initial}})
				case "CreateRecord":
					if body["RecordLine"] != "默认" {
						t.Errorf("CreateRecord must target 默认 line, got %v", body["RecordLine"])
					}
					created = true
					_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": 99}})
				case "ModifyRecord":
					if body["RecordLine"] != "默认" {
						t.Errorf("ModifyRecord must target 默认 line, got %v", body["RecordLine"])
					}
					modifiedID = uint64(body["RecordId"].(float64))
					_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": modifiedID}})
				case "DeleteRecord":
					id := uint64(body["RecordId"].(float64))
					deletedIDs = append(deletedIDs, id)
					_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{}})
				}
			}))
			defer srv.Close()

			p, err := NewProvider(Credentials{Provider: ProviderDNSPod, KeyID: "tc-id", KeySecret: "tc-key", Endpoint: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.2"); err != nil {
				t.Fatalf("UpsertRecord failed: %v", err)
			}
			if listLineFilter != "默认" {
				t.Fatalf("expected DescribeRecordList RecordLine=默认, got %q", listLineFilter)
			}
			if created != tc.wantCreated {
				t.Fatalf("created=%v want %v", created, tc.wantCreated)
			}
			if modifiedID != tc.wantModifiedID {
				t.Fatalf("modifiedID=%d want %d", modifiedID, tc.wantModifiedID)
			}
			if len(deletedIDs) != len(tc.wantDeletedIDs) {
				t.Fatalf("deletedIDs=%v want %v", deletedIDs, tc.wantDeletedIDs)
			}
			for i := range deletedIDs {
				if deletedIDs[i] != tc.wantDeletedIDs[i] {
					t.Fatalf("deletedIDs=%v want %v", deletedIDs, tc.wantDeletedIDs)
				}
			}
		})
	}
}

func TestHuaweiCloudProviderUpsert(t *testing.T) {
	var curIP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "SDK-HMAC-SHA256 ") {
			t.Errorf("missing Huawei SDK auth header")
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones":
			if r.URL.Query().Get("name") == "example.com." {
				_ = json.NewEncoder(w).Encode(map[string]any{"zones": []map[string]string{{"id": "hz-1", "name": "example.com."}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"zones": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones/hz-1/recordsets":
			if curIP == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": []any{}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": []map[string]any{{"id": "rs-1", "name": "hk.example.com.", "type": "A", "ttl": 60, "records": []string{curIP}}}})
			}
		case (r.Method == http.MethodPost && r.URL.Path == "/v2/zones/hz-1/recordsets") || (r.Method == http.MethodPut && r.URL.Path == "/v2/zones/hz-1/recordsets/rs-1"):
			var body struct {
				Records []string `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			curIP = body.Records[0]
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "rs-1"})
		default:
			t.Errorf("unexpected Huawei request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Credentials{Provider: ProviderHuaweiCloud, KeyID: "hw-ak", KeySecret: "hw-sk", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if err := p.UpsertRecord(context.Background(), RecordConfig{Domain: "hk.example.com", TTL: 60}, "198.51.100.2"); err != nil {
		t.Fatal(err)
	}
	if curIP != "198.51.100.2" {
		t.Fatalf("unexpected Huawei IP: %s", curIP)
	}
}

type recordTestTransport func(*http.Request) (*http.Response, error)

func (f recordTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestManagedRecordBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, vendor, listResponse string
		wantActions                []string
		wantError                  bool
	}{
		{"ali default and carrier", ProviderAliDNS, `{"DomainRecords":{"Record":[{"RecordId":"default","Line":"default","Value":"198.51.100.2","TTL":60},{"RecordId":"carrier","Line":"telecom"}]}}`, []string{"DescribeSubDomainRecords"}, false},
		{"ali carrier then default", ProviderAliDNS, `{"DomainRecords":{"Record":[{"RecordId":"carrier","Line":"telecom"},{"RecordId":"default","Line":"default","Value":"198.51.100.2","TTL":60}]}}`, []string{"DescribeSubDomainRecords"}, false},
		{"ali carrier only", ProviderAliDNS, `{"DomainRecords":{"Record":[{"RecordId":"carrier","Line":"telecom"}]}}`, []string{"DescribeSubDomainRecords", "AddDomainRecord"}, false},
		{"dnspod disabled default", ProviderDNSPod, `{"Response":{"RecordList":[{"RecordId":1,"Line":"默认","Status":"DISABLE","Value":"198.51.100.2","TTL":60}]}}`, []string{"DescribeRecordList"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var actions []string
			client := &http.Client{Transport: recordTestTransport(func(req *http.Request) (*http.Response, error) {
				action := req.Header.Get("X-TC-Action")
				if tc.vendor == ProviderAliDNS {
					action = req.URL.Query().Get("Action")
					if req.URL.Query().Get("Line") != "default" {
						t.Errorf("%s missing default line filter", action)
					}
				}
				actions = append(actions, action)
				body := "{}"
				if strings.HasPrefix(action, "Describe") {
					body = tc.listResponse
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}
			p, err := NewProvider(Credentials{Provider: tc.vendor, KeyID: "test", KeySecret: "test", Client: client})
			if err != nil {
				t.Fatal(err)
			}
			err = p.UpsertRecord(context.Background(), RecordConfig{Domain: "entry.example.com", TTL: 60}, "198.51.100.2")
			if (err != nil) != tc.wantError || !slices.Equal(actions, tc.wantActions) {
				t.Fatalf("actions=%v err=%v", actions, err)
			}
		})
	}
}
