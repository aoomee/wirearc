package service

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"wirearc/internal/database"
)

func TestAirportPartialResponseKeepsSnapshot(t *testing.T) {
	db := openAuditSQLite(t)
	prev := airportBlockPrivateIPs
	airportBlockPrivateIPs = false
	t.Cleanup(func() { airportBlockPrivateIPs = prev })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := "proxies:\n  - {name: A, type: ss, server: 198.51.100.63, port: 8443, cipher: aes-128-gcm, password: fixture}\n"
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/5120", len(body)-1))
		w.WriteHeader(http.StatusPartialContent)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	sub := database.AirportSub{ID: "demo", Name: "sample", URL: srv.URL}
	if err := db.Create(&sub).Error; err != nil {
		t.Fatal(err)
	}
	old := database.AirportNode{ID: "old", SubID: sub.ID, Name: "original", RoutingType: 1}
	if err := db.Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	if SyncAirportSubscription(sub.ID) == nil {
		t.Fatal("partial feed accepted")
	}
	if err := db.First(&database.AirportNode{}, "id = ?", old.ID).Error; err != nil {
		t.Fatal(err)
	}
}
func TestAirportVMessTransportRoundTrip(t *testing.T) {
	items, err := parseClashYAML([]byte(`proxies:
 - {name: A, type: vmess, server: relay.example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, network: http, http-opts: {path: [/ray], headers: {Host: [example.com]}}}
 - {name: B, type: vmess, server: relay.example.com, port: 8443, uuid: 11111111-1111-4111-8111-111111111111, tls: true, skip-cert-verify: true, network: ws, ws-opts: {path: /ray, v2ray-http-upgrade: true}}
`))
	if err != nil || len(items) != 2 {
		t.Fatalf("unexpected import %v", err)
	}
	a := ParseLinkToClashNode(items[0].Link, "")
	b := ParseLinkToClashNode(items[1].Link, "")
	if a == nil || b == nil {
		t.Fatal("lost VMess link")
	}
	if fmt.Sprint(a.HTTPOpts["path"]) != "[/ray]" || fmt.Sprint(a.HTTPOpts["headers"]) != "map[Host:[example.com]]" || !b.SkipCertVerify || b.WSOpts["v2ray-http-upgrade"] != true {
		t.Fatal("lost VMess options")
	}
}

func TestAirportRequestCredentialsStayPrivate(t *testing.T) {
	db := openAuditSQLite(t)
	const secret = "private-credential"
	if err := validateAirportSubURL("https://test.invalid/%XX?token=" + secret); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("invalid URL exposed credentials")
	}
	sub := database.AirportSub{ID: "private", Name: "test", URL: "https://source.invalid/feed?token=" + secret}
	must23(t, db.Create(&sub).Error)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	var redirected bool
	http.DefaultTransport = auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "source.invalid" {
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://cdn.invalid/" + secret}}, Body: http.NoBody, Request: r}, nil
		}
		redirected = true
		if r.Referer() != "" {
			t.Fatal("subscription URL sent as Referer")
		}
		return nil, fmt.Errorf("connection failed")
	})
	if err := SyncAirportSubscription(sub.ID); err == nil || strings.Contains(err.Error(), secret) || !redirected {
		t.Fatal("transport failure exposed credentials or redirect not followed")
	}
}
