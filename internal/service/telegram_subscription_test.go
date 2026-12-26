package service

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"wirearc/internal/database"
)

func TestTelegramSubscriptionNoPlaceholder(t *testing.T) {
	db := openAuditSQLite(t)
	const token = "local+#&%=/示例"
	must23(t, db.Create(&database.SysConfig{Key: "sub_token", Value: token}).Error)
	if u, e := telegramSubscriptionURL("clash"); e == nil || u != "" {
		t.Fatal("missing panel host allowed")
	}
	must23(t, db.Create(&database.SysConfig{Key: "panel_url", Value: "https://panel.test/base/"}).Error)
	raw, e := telegramSubscriptionURL("v2ray")
	must23(t, e)
	u, e := url.Parse(raw)
	must23(t, e)
	if u.Host != "panel.test" || u.Path != "/base/sub/v2ray" || u.Query().Get("token") != token {
		t.Fatal("unexpected subscription link")
	}
}
func TestTelegramNetworkErrorOmitsCredential(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://telegram.invalid/botSENSITIVE/getMe", nil)
	_, err := (telegramClient{http.DefaultClient}).Do(req)
	if err == nil || strings.Contains(err.Error(), "SENSITIVE") {
		t.Fatal("transport error contains request URL")
	}
}
