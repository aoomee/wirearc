package server

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"wirearc/internal/database"
)

// Exercise the actual HTML, cookies, same-origin checks and database transaction
// against a private TLS fixture. No workers, Agent commands or DNS writes.
func TestRelayCanvasBrowser(t *testing.T) {
	if os.Getenv("WIREARC_TEST_RELAY_BROWSER") != "1" {
		t.Skip("set WIREARC_TEST_RELAY_BROWSER=1 with Playwright installed")
	}
	entry, landing := setupForwardAPINodes(t)
	// The suggested port must skip an existing local listener.
	entry.LinkPorts["reality"] = 18443
	if err := database.DB.Save(&entry).Error; err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("fixture", 8)
	if err := database.DB.Create(&database.SysConfig{Key: "jwt_secret", Value: secret}).Error; err != nil {
		t.Fatal(err)
	}
	second := database.NodePool{
		UUID: "pf-land-2", InstallID: "pfland000002", Name: "SG-Landing", RoutingType: 2,
		IPV4: "198.51.100.3", Links: map[string]string{"reality": strings.Replace(landing.Links["reality"], landing.IPV4, "198.51.100.3", 1)}, LinkPorts: landing.LinkPorts,
	}
	if err := database.DB.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	// The second landing deliberately has no Agent. Its WireGuard validation
	// must roll back branch one, then an explicit public TCP choice may succeed.
	old := tmpl
	tmpl = template.Must(template.ParseGlob("../../templates/*.html"))
	tmpl = template.Must(tmpl.ParseGlob("../../templates/components/*.html"))
	t.Cleanup(func() { tmpl = old })
	mux := http.NewServeMux()
	mux.HandleFunc("/relays", withAuthAndSecure(relayStudio))
	mux.HandleFunc("/api/forwards", withAuthAndSecure(apiForwards))
	mux.HandleFunc("/api/relay-canvas", withAuthAndSecure(apiRelayCanvas))
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../tests/integration/relay-canvas.cjs", server.URL)
	cmd.Stdin = strings.NewReader(sessionToken(t, secret))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("browser: %v\n%s", err, out)
	}
	var rows []database.PortForward
	if err := database.DB.Order("entry_port").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Mode != "wireguard" || rows[1].Mode != "public" || rows[0].Removing || !rows[1].Removing {
		t.Fatal("expected two saved routes, only the removed branch pending cleanup")
	}
}
