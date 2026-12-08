package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gorm.io/gorm"
	"wirearc/internal/database"
	"wirearc/internal/service"
)

func TestSubscriptionHidesLandingByDefaultAllowsSelectionAndRename(t *testing.T) {
	wgTestDB(t)
	if err := database.DB.AutoMigrate(&database.WGPair{}, &database.WGPairNode{}, &database.AirportNode{}, &database.CustomNode{}); err != nil {
		t.Fatalf("migrate tables: %v", err)
	}

	directNode := database.NodePool{
		UUID:        "direct-1",
		InstallID:   "dir111111111",
		Name:        "香港直连",
		Region:      "HK",
		RoutingType: 1,
		IPV4:        "198.51.100.10",
		Links: map[string]string{
			"reality": "vless://11111111-2222-4333-8444-555555555555@198.51.100.10:443?security=reality&type=tcp&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234#raw",
		},
	}
	landingNode := database.NodePool{
		UUID:        "landing-1",
		InstallID:   "lan222222222",
		Name:        "美国落地",
		Region:      "US",
		RoutingType: 2,
		IPV4:        "198.51.100.20",
		Links: map[string]string{
			"ss": "ss://YWVzLTI1Ni1nY206c2VjcmV0@198.51.100.20:8388#landing",
		},
	}
	if err := database.DB.Create(&directNode).Error; err != nil {
		t.Fatalf("create direct node: %v", err)
	}
	if err := database.DB.Create(&landingNode).Error; err != nil {
		t.Fatalf("create landing node: %v", err)
	}

	hasSSLine := func(text string) bool {
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "ss://") {
				return true
			}
		}
		return false
	}

	// 1. 默认 V2Ray 订阅：仅含直连节点，自动隐藏落地节点
	raw, err := service.GenerateV2RaySubBase64(false)
	if err != nil {
		t.Fatalf("GenerateV2RaySubBase64 failed: %v", err)
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	decoded := string(decodedBytes)
	if !strings.Contains(decoded, "vless://") {
		t.Fatalf("expected direct reality link in default V2Ray sub, got: %s", decoded)
	}
	if hasSSLine(decoded) {
		t.Fatalf("expected landing node to be hidden by default in V2Ray sub, got: %s", decoded)
	}

	// 2. 通过 /api/sub/visibility 显式勾选落地节点并隐藏直连节点
	visBody, _ := json.Marshal(map[string]interface{}{
		"node_overrides": map[string]bool{
			"direct-1":  false,
			"landing-1": true,
		},
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/sub/visibility", bytes.NewReader(visBody))
	apiUpdateSubVisibility(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("apiUpdateSubVisibility status=%d body=%s", rec.Code, rec.Body.String())
	}

	raw2, err := service.GenerateV2RaySubBase64(false)
	if err != nil {
		t.Fatalf("GenerateV2RaySubBase64(override) failed: %v", err)
	}
	decoded2Bytes, _ := base64.StdEncoding.DecodeString(raw2)
	decoded2 := string(decoded2Bytes)
	if strings.Contains(decoded2, "vless://") {
		t.Fatalf("expected unchecked direct node hidden, got: %s", decoded2)
	}
	if !hasSSLine(decoded2) {
		t.Fatalf("expected explicitly checked non-WG landing node included, got: %s", decoded2)
	}

	// 3. 当落地节点参与 WG 配对时，即使被勾选或开启 include_landing，其内部 SS 仍强制隐藏
	if err := database.DB.Create(&database.WGPair{
		ID:              "pair-landing-protect",
		EntryUUID:       "direct-1",
		PeerUUID:        "landing-1",
		TopologyVersion: 2,
		Status:          "active",
		Enabled:         true,
	}).Error; err != nil {
		t.Fatalf("create wg pair: %v", err)
	}
	includeTrue := true
	raw3, err := service.GenerateV2RaySubBase64WithOptions(false, &includeTrue)
	if err != nil {
		t.Fatalf("GenerateV2RaySubBase64WithOptions failed: %v", err)
	}
	decoded3Bytes, _ := base64.StdEncoding.DecodeString(raw3)
	if hasSSLine(string(decoded3Bytes)) {
		t.Fatalf("WG landing internal SS must never leak into V2Ray sub: %s", string(decoded3Bytes))
	}
	clashLanding, err := service.GenerateRawNodesYAML(2, false)
	if err != nil {
		t.Fatalf("GenerateRawNodesYAML(2) failed: %v", err)
	}
	if strings.Contains(clashLanding, "198.51.100.20") {
		t.Fatalf("WG landing internal SS must never leak into Clash landing raw sub: %s", clashLanding)
	}

	// 4. /api/node/rename 在节点处于 WG 配对中时仍可安全修改节点名称
	renameBody, _ := json.Marshal(map[string]string{
		"uuid": "direct-1",
		"name": "香港专线入口",
	})
	recRename := httptest.NewRecorder()
	reqRename := httptest.NewRequest(http.MethodPost, "/api/node/rename", bytes.NewReader(renameBody))
	apiRenameNode(recRename, reqRename)
	if recRename.Code != http.StatusOK {
		t.Fatalf("apiRenameNode status=%d body=%s", recRename.Code, recRename.Body.String())
	}
	var updated database.NodePool
	if err := database.DB.First(&updated, "uuid = ?", "direct-1").Error; err != nil {
		t.Fatalf("reload renamed node: %v", err)
	}
	if updated.Name != "香港专线入口" {
		t.Fatalf("expected renamed node '香港专线入口', got %q", updated.Name)
	}
}

func setupSubVisibilityTest(t *testing.T) (database.NodePool, database.NodePool) {
	t.Helper()
	wgTestDB(t)
	if err := database.DB.AutoMigrate(&database.WGPair{}, &database.WGPairNode{}, &database.AirportNode{}, &database.CustomNode{}); err != nil {
		t.Fatalf("automigrate failed: %v", err)
	}
	if err := database.DB.Create(&database.SysConfig{Key: "sub_token", Value: "test-sub-token"}).Error; err != nil {
		t.Fatal(err)
	}

	directNode := database.NodePool{
		UUID:        "uuid-sub-direct-hidden",
		InstallID:   "inst-subdir1",
		Name:        "SecretDirectNode",
		Region:      "HK",
		RoutingType: 1,
		IPV4:        "198.51.100.11",
		Links: map[string]string{
			"reality": "vless://11111111-2222-4333-8444-555555555555@198.51.100.11:8443?security=reality&type=tcp&sni=hidden.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234#SecretDirectNode",
		},
	}
	landingNode := database.NodePool{
		UUID:        "uuid-sub-landing-1",
		InstallID:   "inst-sublnd2",
		Name:        "LandingNode",
		Region:      "JP",
		RoutingType: 2,
		IPV4:        "198.51.100.22",
		Links: map[string]string{
			"ss": "ss://YWVzLTEyOC1nY206bGFuZGluZy1zZWNyZXQ=@198.51.100.22:8388#LandingNode",
		},
	}
	if err := database.DB.Create(&directNode).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.DB.Create(&landingNode).Error; err != nil {
		t.Fatal(err)
	}
	return directNode, landingNode
}

func TestSubscriptionVisibilityFirstInstallDefaultsAndHiddenRule(t *testing.T) {
	directNode, _ := setupSubVisibilityTest(t)

	// 1. First install (config keys absent): product defaults apply.
	cfg, err := service.LoadSubscriptionVisibilityConfig()
	if err != nil {
		t.Fatalf("first install should succeed with defaults, got %v", err)
	}
	if cfg.V2RayIncludeLanding || len(cfg.NodeOverrides) != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// 2. Hide direct node via /api/sub/visibility.
	body := `{"v2ray_include_landing":true,"node_overrides":{"uuid-sub-direct-hidden":false}}`
	req := httptest.NewRequest(http.MethodPost, "/api/sub/visibility", strings.NewReader(body))
	rec := httptest.NewRecorder()
	apiUpdateSubVisibility(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save visibility failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify partial update of v2ray_include_landing does NOT clobber node_overrides.
	partReq := httptest.NewRequest(http.MethodPost, "/api/sub/visibility", strings.NewReader(`{"v2ray_include_landing":false}`))
	partRec := httptest.NewRecorder()
	apiUpdateSubVisibility(partRec, partReq)
	if partRec.Code != http.StatusOK {
		t.Fatalf("partial update failed: status=%d body=%s", partRec.Code, partRec.Body.String())
	}
	cfg, err = service.LoadSubscriptionVisibilityConfig()
	if err != nil {
		t.Fatalf("reload visibility failed: %v", err)
	}
	if cfg.V2RayIncludeLanding {
		t.Fatal("expected v2ray_include_landing=false after partial update")
	}
	if hidden, ok := cfg.NodeOverrides[directNode.UUID]; !ok || hidden {
		t.Fatalf("partial update clobbered node_overrides: %+v", cfg.NodeOverrides)
	}

	// Verify hidden node is excluded from both Clash raw and V2Ray subscriptions.
	rawReq := httptest.NewRequest(http.MethodGet, "/sub/raw/1?token=test-sub-token", nil)
	rawRec := httptest.NewRecorder()
	apiSubRaw(rawRec, rawReq)
	if rawRec.Code != http.StatusOK || strings.Contains(rawRec.Body.String(), "198.51.100.11") {
		t.Fatalf("hidden node leaked in /sub/raw/1: status=%d body=%s", rawRec.Code, rawRec.Body.String())
	}

	v2Req := httptest.NewRequest(http.MethodGet, "/sub/v2ray?token=test-sub-token", nil)
	v2Rec := httptest.NewRecorder()
	apiSubV2ray(v2Rec, v2Req)
	decoded, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(v2Rec.Body.String()))
	if v2Rec.Code != http.StatusOK || strings.Contains(string(decoded), "198.51.100.11") {
		t.Fatalf("hidden node leaked in /sub/v2ray: status=%d decoded=%s", v2Rec.Code, string(decoded))
	}
}

func TestSubscriptionVisibilityCorruptJSONReturns503WithoutLeakingLinks(t *testing.T) {
	directNode, _ := setupSubVisibilityTest(t)

	// Start with node hidden, then corrupt sub_node_visibility JSON.
	if err := database.DB.Create(&database.SysConfig{
		Key:   service.SubNodeVisibilityKey,
		Value: `{"` + directNode.UUID + `":false, BROKEN_JSON`,
	}).Error; err != nil {
		t.Fatal(err)
	}

	assert503NoLinks := func(name string, handler http.HandlerFunc, path string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s expected 503 on corrupt JSON, got %d body=%s", name, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, "198.51.100.11") || strings.Contains(body, "198.51.100.22") || strings.Contains(body, "vless://") || strings.Contains(body, "ss://") {
			t.Fatalf("%s leaked node link on 503 response: %s", name, body)
		}
	}

	assert503NoLinks("Clash raw direct", apiSubRaw, "/sub/raw/1?token=test-sub-token")
	assert503NoLinks("Clash raw landing", apiSubRaw, "/sub/raw/2?token=test-sub-token")
	assert503NoLinks("V2Ray sub", apiSubV2ray, "/sub/v2ray?token=test-sub-token")
	assert503NoLinks("Surge sub", apiSubSurge, "/sub/surge?token=test-sub-token")
	assert503NoLinks("Surge list", apiSubSurgeList, "/sub/surge/list?token=test-sub-token")
	assert503NoLinks("sing-box sub", apiSubSingbox, "/sub/singbox?token=test-sub-token")
	assert503NoLinks("Loon sub", apiSubLoon, "/sub/loon?token=test-sub-token")
	assert503NoLinks("QX sub", apiSubQX, "/sub/qx?token=test-sub-token")
	assert503NoLinks("Admin sub nodes", apiGetSubNodes, "/api/sub/nodes")
}

func TestSubscriptionVisibilityDBReadErrorReturns503WithoutLeakingLinks(t *testing.T) {
	directNode, _ := setupSubVisibilityTest(t)

	// Hide node first.
	if err := database.DB.Create(&database.SysConfig{
		Key:   service.SubNodeVisibilityKey,
		Value: `{"` + directNode.UUID + `":false}`,
	}).Error; err != nil {
		t.Fatal(err)
	}

	// Inject a DB read error specifically when loading subscription visibility keys so
	// verifySubToken succeeds while LoadSubscriptionVisibilityConfig fails.
	cbName := "test:fail_visibility_read"
	if err := database.DB.Callback().Query().After("gorm:query").Register(cbName, func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "sys_config" {
			for _, v := range tx.Statement.Vars {
				if s, ok := v.(string); ok && (s == service.SubNodeVisibilityKey || s == service.SubV2RayIncludeLandingKey) {
					_ = tx.AddError(errors.New("simulated database read failure"))
					return
				}
			}
		}
	}); err != nil {
		t.Fatalf("register query callback: %v", err)
	}
	t.Cleanup(func() { _ = database.DB.Callback().Query().Remove(cbName) })

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		path    string
	}{
		{name: "Clash raw direct", handler: apiSubRaw, path: "/sub/raw/1?token=test-sub-token"},
		{name: "Clash raw landing", handler: apiSubRaw, path: "/sub/raw/2?token=test-sub-token"},
		{name: "V2Ray sub", handler: apiSubV2ray, path: "/sub/v2ray?token=test-sub-token"},
		{name: "Surge sub", handler: apiSubSurge, path: "/sub/surge?token=test-sub-token"},
		{name: "Surge list", handler: apiSubSurgeList, path: "/sub/surge/list?token=test-sub-token"},
		{name: "sing-box sub", handler: apiSubSingbox, path: "/sub/singbox?token=test-sub-token"},
		{name: "Loon sub", handler: apiSubLoon, path: "/sub/loon?token=test-sub-token"},
		{name: "QX sub", handler: apiSubQX, path: "/sub/qx?token=test-sub-token"},
		{name: "Admin sub nodes", handler: apiGetSubNodes, path: "/api/sub/nodes"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		tc.handler(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s expected 503 on DB read error, got %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, "198.51.100.11") || strings.Contains(body, "198.51.100.22") || strings.Contains(body, "vless://") || strings.Contains(body, "ss://") {
			t.Fatalf("%s leaked node link on DB read error: %s", tc.name, body)
		}
	}
}

func TestSubscriptionVisibilitySecondWriteFailureRollsBackTransaction(t *testing.T) {
	directNode, _ := setupSubVisibilityTest(t)

	// Save initial state: v2ray_include_landing=false, directNode hidden.
	initBody, _ := json.Marshal(map[string]interface{}{
		"v2ray_include_landing": false,
		"node_overrides":        map[string]bool{directNode.UUID: false},
	})
	initReq := httptest.NewRequest(http.MethodPost, "/api/sub/visibility", bytes.NewReader(initBody))
	initRec := httptest.NewRecorder()
	apiUpdateSubVisibility(initRec, initReq)
	if initRec.Code != http.StatusOK {
		t.Fatalf("initial save failed: %d %s", initRec.Code, initRec.Body.String())
	}

	// Inject failure on the 2nd write (sub_node_visibility) while the 1st write (sub_v2ray_include_landing) succeeds.
	if err := database.DB.Exec(`
		CREATE TRIGGER fail_second_visibility_write
		BEFORE UPDATE ON sys_config
		WHEN NEW.key = 'sub_node_visibility'
		BEGIN
			SELECT RAISE(ABORT, 'injected second write failure');
		END;
	`).Error; err != nil {
		t.Fatalf("create trigger failed: %v", err)
	}

	updateBody, _ := json.Marshal(map[string]interface{}{
		"v2ray_include_landing": true,
		"node_overrides":        map[string]bool{directNode.UUID: true},
	})
	updateReq := httptest.NewRequest(http.MethodPost, "/api/sub/visibility", bytes.NewReader(updateBody))
	updateRec := httptest.NewRecorder()
	apiUpdateSubVisibility(updateRec, updateReq)
	if updateRec.Code == http.StatusOK {
		t.Fatalf("expected save failure when 2nd write fails, got 200: %s", updateRec.Body.String())
	}

	// Drop trigger and confirm BOTH settings rolled back to their exact original values.
	_ = database.DB.Exec("DROP TRIGGER fail_second_visibility_write").Error
	after, err := service.LoadSubscriptionVisibilityConfig()
	if err != nil {
		t.Fatalf("reload after failed tx: %v", err)
	}
	if after.V2RayIncludeLanding != false {
		t.Fatalf("1st setting was NOT rolled back: V2RayIncludeLanding=%v, want false", after.V2RayIncludeLanding)
	}
	if hidden, ok := after.NodeOverrides[directNode.UUID]; !ok || hidden != false {
		t.Fatalf("2nd setting was altered: NodeOverrides=%+v, want {%s:false}", after.NodeOverrides, directNode.UUID)
	}
}

func TestEmptyClientProfilesDoNotSelectDirect(t *testing.T) {
	direct, _ := setupSubVisibilityTest(t)
	// The only visible node uses VLESS, which this Surfboard profile cannot export.
	request := func(handler http.HandlerFunc, path string, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, path+"&token=test-sub-token", nil))
		if rec.Code != want {
			t.Errorf("%s: got HTTP %d, want %d", path, rec.Code, want)
		}
		if want == http.StatusServiceUnavailable && rec.Header().Get("Content-Disposition") != "" {
			t.Error("empty profile served as an attachment")
		}
	}
	request(apiSubSurge, "/sub/surge?target=surfboard", http.StatusServiceUnavailable)
	request(apiSubSurgeList, "/sub/surge/list?target=surfboard", http.StatusOK)
	request(apiSubSurge, "/sub/surge?include_landing=false", http.StatusOK)
	if err := database.DB.Model(&direct).Update("is_blocked", true).Error; err != nil {
		t.Fatal(err)
	}
	request(apiSubSingbox, "/sub/singbox?include_landing=false", http.StatusServiceUnavailable)
	request(apiSubSurge, "/sub/surge?include_landing=false", http.StatusServiceUnavailable)
	request(apiSubSingbox, "/sub/singbox?include_landing=true", http.StatusOK)
}
