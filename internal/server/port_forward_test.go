package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wirearc/internal/database"
	"wirearc/internal/service"
)

func TestPortForwardAPIAndDeleteProtection(t *testing.T) {
	wgTestDB(t)
	if err := database.DB.AutoMigrate(&database.AgentIdentity{}, &database.WGPair{}, &database.WGPairNode{}, &database.ForwardGroup{}, &database.PortForward{}, &database.AirportNode{}, &database.CustomNode{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	if err := database.DB.Create(&database.SysConfig{Key: "sub_token", Value: "pf-sub-token"}).Error; err != nil {
		t.Fatal(err)
	}

	vlessLink := "vless://11111111-2222-4333-8444-555555555555@198.51.100.2:8443?security=reality&type=tcp&sni=example.com&pbk=" +
		base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("p", 32))) + "&sid=1234#landing"

	entry := database.NodePool{
		UUID:        "pf-entry-1",
		InstallID:   "pfentry00001",
		Name:        "HK-Entry",
		RoutingType: 1,
		IPV4:        "198.51.100.1",
		Links:       map[string]string{"reality": "vless://22222222-2222-4333-8444-555555555555@198.51.100.1:443?security=reality#entry"},
		LinkPorts:   map[string]int{"reality": 443},
	}
	landing := database.NodePool{
		UUID:        "pf-land-1",
		InstallID:   "pfland000001",
		Name:        "JP-Landing",
		RoutingType: 2,
		IPV4:        "198.51.100.2",
		Links:       map[string]string{"reality": vlessLink},
		LinkPorts:   map[string]int{"reality": 8443},
	}
	for _, n := range []database.NodePool{entry, landing} {
		if err := database.DB.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.DB.Create(&database.AgentIdentity{
			NodeUUID:   n.UUID,
			InstallID:  n.InstallID,
			Bound:      true,
			SecretHash: strings.Repeat(n.InstallID[:1], 64),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}

	// 1. POST /api/forwards creates a route on non-conflicting port 18443.
	body, _ := json.Marshal(service.ForwardRequest{
		EntryUUID: entry.UUID,
		PeerUUID:  landing.UUID,
		EntryPort: 18443,
		Mode:      "wireguard",
		Protocol:  "reality",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/forwards", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-WireArc-WG", "1")
	rec := httptest.NewRecorder()
	apiForwards(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. GET /api/forwards lists the route and node options with binding_status.
	getRec := httptest.NewRecorder()
	apiForwards(getRec, httptest.NewRequest(http.MethodGet, "/api/forwards", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/forwards status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var listResp struct {
		Routes []service.ForwardView `json:"routes"`
		Nodes  []struct {
			UUID          string   `json:"uuid"`
			BindingStatus string   `json:"binding_status"`
			Protocols     []string `json:"protocols"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode GET /api/forwards: %v", err)
	}
	if len(listResp.Routes) != 1 || listResp.Routes[0].EntryPort != 18443 || listResp.Routes[0].WGPort < 60000 {
		t.Fatalf("unexpected routes: %+v", listResp.Routes)
	}
	if len(listResp.Nodes) != 2 || listResp.Nodes[0].BindingStatus != "bound" {
		t.Fatalf("unexpected nodes options: %+v", listResp.Nodes)
	}

	// 3. apiDeleteNode refuses to delete a node referenced by an active PortForward.
	delBody, _ := json.Marshal(map[string]string{"uuid": landing.UUID})
	delRec := httptest.NewRecorder()
	apiDeleteNode(delRec, httptest.NewRequest(http.MethodPost, "/api/delete-node", bytes.NewReader(delBody)))
	if !strings.Contains(delRec.Body.String(), "端口转发") {
		t.Fatalf("expected delete protection message for PortForward node, got: %s", delRec.Body.String())
	}

	// 4. /sub/forwards rejects invalid token (403) and returns fail-closed reject YAML when unconfirmed.
	badTokRec := httptest.NewRecorder()
	apiForwardProvider(badTokRec, httptest.NewRequest(http.MethodGet, "/sub/forwards?group=test&token=wrong", nil))
	if badTokRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad token, got %d", badTokRec.Code)
	}

	provRec := httptest.NewRecorder()
	apiForwardProvider(provRec, httptest.NewRequest(http.MethodGet, "/sub/forwards?group=any&token=pf-sub-token", nil))
	if provRec.Code != http.StatusOK || !strings.Contains(provRec.Body.String(), "reject") {
		t.Fatalf("expected fail-closed reject YAML, got status=%d body=%s", provRec.Code, provRec.Body.String())
	}

	// 5. Corrupt visibility JSON returns 503 on both /sub/forwards and /sub/clash.
	if err := database.DB.Create(&database.SysConfig{Key: service.SubNodeVisibilityKey, Value: "{broken"}).Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		path string
	}{
		{"sub/forwards", apiForwardProvider, "/sub/forwards?group=any&token=pf-sub-token"},
		{"sub/clash", apiSubClash, "/sub/clash?token=pf-sub-token"},
	} {
		r := httptest.NewRecorder()
		tc.h(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if r.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s expected 503 on corrupt visibility JSON, got %d body=%s", tc.name, r.Code, r.Body.String())
		}
	}
}

func TestForwardGroupCRUDAndSecretIsolation(t *testing.T) {
	wgTestDB(t)
	if err := database.DB.AutoMigrate(&database.AgentIdentity{}, &database.WGPair{}, &database.WGPairNode{}, &database.ForwardGroup{}, &database.PortForward{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	vlessLink := "vless://11111111-2222-4333-8444-555555555555@198.51.100.2:8443?security=reality&type=tcp&sni=example.com&pbk=" +
		base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("p", 32))) + "&sid=1234#landing"
	landing := database.NodePool{
		UUID: "grp-land-1", InstallID: "grpland00001", Name: "Landing", RoutingType: 2,
		IPV4: "198.51.100.2", Links: map[string]string{"reality": vlessLink}, LinkPorts: map[string]int{"reality": 8443},
	}
	if err := database.DB.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}

	const secretVal = "SUPER_SECRET_DDNS_TOKEN_987654"
	const keyIDVal = "ALI_AK_SECRET_123456789"
	createBody, _ := json.Marshal(service.ForwardGroupRequest{
		Name:          "主力中转组",
		PeerUUID:      landing.UUID,
		Protocol:      "reality",
		EntryPort:     18443,
		Strategy:      service.ForwardStrategyResetCycle,
		DDNSEnabled:   true,
		DDNSProvider:  "alidns",
		DDNSDomain:    "relay.example.com",
		DDNSTTL:       60,
		DDNSKeyID:     keyIDVal,
		DDNSKeySecret: secretVal,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/forward-groups", bytes.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-WireArc-WG", "1")
	rec := httptest.NewRecorder()
	apiForwardGroups(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/forward-groups status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretVal) || strings.Contains(rec.Body.String(), keyIDVal) {
		t.Fatalf("POST response leaked DDNS credentials: %s", rec.Body.String())
	}

	// GET /api/forward-groups & GET /api/forwards must NEVER expose raw DDNS secrets.
	for _, tc := range []struct {
		h    http.HandlerFunc
		path string
	}{
		{apiForwardGroups, "/api/forward-groups"},
		{apiForwards, "/api/forwards"},
	} {
		r := httptest.NewRecorder()
		tc.h(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("%s status=%d", tc.path, r.Code)
		}
		if strings.Contains(r.Body.String(), secretVal) || strings.Contains(r.Body.String(), keyIDVal) {
			t.Fatalf("%s leaked DDNS credentials: %s", tc.path, r.Body.String())
		}
	}

	// Deleting landing node must be blocked while ForwardGroup references it.
	delNodeBody, _ := json.Marshal(map[string]string{"uuid": landing.UUID})
	delNodeRec := httptest.NewRecorder()
	apiDeleteNode(delNodeRec, httptest.NewRequest(http.MethodPost, "/api/delete-node", bytes.NewReader(delNodeBody)))
	if !strings.Contains(delNodeRec.Body.String(), "中转调度组") {
		t.Fatalf("expected delete guard for ForwardGroup landing node, got: %s", delNodeRec.Body.String())
	}
}
