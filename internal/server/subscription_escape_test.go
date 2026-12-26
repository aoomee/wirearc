package server

import (
	"gopkg.in/yaml.v3"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"wirearc/internal/database"
	"wirearc/internal/service"
)

func TestClashNestedSubscriptionsPreserveToken(t *testing.T) {
	setupSubVisibilityTest(t)
	const token = "local+one&tag=#%/测试"
	check23(t, database.DB.Model(&database.SysConfig{}).Where("key = ?", "sub_token").Update("value", token).Error)
	check23(t, service.SaveCustomRules("example.org", "", []service.CustomProxyRule{{ID: "demo", Name: "Fixture", Content: "example.net"}}))
	w := httptest.NewRecorder()
	apiSubClash(w, httptest.NewRequest("GET", "https://panel.test/sub/clash?token="+url.QueryEscape(token), nil))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var cfg struct {
		Proxies map[string]struct{ URL string } `yaml:"proxy-providers"`
		Rules   map[string]struct{ URL string } `yaml:"rule-providers"`
	}
	check23(t, yaml.Unmarshal(w.Body.Bytes(), &cfg))
	count := 0
	for _, group := range []map[string]struct{ URL string }{cfg.Proxies, cfg.Rules} {
		for _, p := range group {
			if !strings.HasPrefix(p.URL, "https://panel.test/") {
				continue
			}
			count++
			if !verifySubToken(httptest.NewRequest("GET", p.URL, nil)) {
				t.Fatal("nested subscription token changed")
			}
		}
	}
	if count < 4 {
		t.Fatalf("expected two node and two custom rule providers, got %d", count)
	}
}
