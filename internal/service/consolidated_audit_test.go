package service

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"

	"wirearc/internal/database"
	"wirearc/internal/logger"
)

type auditRoundTrip func(*http.Request) (*http.Response, error)

func (f auditRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func localLog(t *testing.T) {
	old := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { logger.Log = old })
}

func TestConsolidatedGeoUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(path, []byte("previous file"), 0600); err != nil {
		t.Fatal(err)
	}
	orig := http.DefaultTransport
	defer func() { http.DefaultTransport = orig }()
	http.DefaultTransport = auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.String() {
		case GeoApiURL:
			body = `{"tag_name":"v2"}`
		case GeoDownloadURL:
			body = "not a database"
		default:
			return nil, errors.New("unexpected request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	svc := GeoService{path: path}
	err := svc.ForceUpdate()
	if err == nil {
		t.Fatal("invalid MMDB unexpectedly accepted")
	}
	got, e := os.ReadFile(path)
	if e != nil || string(got) != "previous file" {
		t.Errorf("MMDB update returned an error but replaced previous file with %q", got)
	}
}

func TestConsolidatedCertRollback(t *testing.T) {
	origCert, origKey, old := CertFile, KeyFile, currentCert
	defer func() { CertFile, KeyFile, currentCert = origCert, origKey, old }()
	dir := t.TempDir()
	CertFile = filepath.Join(dir, "server.crt")
	KeyFile = filepath.Join(dir, "server.key")
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	key := srv.TLS.Certificates[0]
	b, err := x509.MarshalPKCS8PrivateKey(key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: key.Certificate[0]})
	raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
	if err := SaveCertificatePair(cert, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(CertFile, KeyFile); err != nil {
		t.Fatal(err)
	}
	previous := currentCert
	if err := SaveCertificatePair([]byte("invalid replacement"), raw); err == nil {
		t.Fatal("malformed certificate accepted")
	}
	// Force a failure during the second rename even when running as root.
	realKey := KeyFile
	KeyFile = filepath.Join(dir, "blocked")
	if err := os.Mkdir(KeyFile, 0700); err != nil {
		t.Fatal(err)
	}
	if err := SaveCertificatePair(append(cert, '\n'), raw); err == nil {
		t.Fatal("expected key rename failure")
	}
	KeyFile = realKey
	if got, err := os.ReadFile(CertFile); err != nil || string(got) != string(cert) || currentCert != previous {
		t.Fatal("failed to restore previous certificate")
	}
	if err := os.Chmod(KeyFile, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if os.Geteuid() != 0 {
		if err := SaveCertificatePair(cert, raw); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected read-only write failure, got %v", err)
		}
	}
	if _, err := tls.LoadX509KeyPair(CertFile, KeyFile); err != nil {
		t.Errorf("partial write failure left previously valid on-disk TLS pair unreadable")
	}
}

func TestConsolidatedDNSUpdateTransaction(t *testing.T) {
	db := openAuditSQLite(t)
	p, err := CreateDNSProvider(DNSProviderRequest{Name: "provider", Provider: "cloudflare", KeySecret: "local-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	g := database.ForwardGroup{ID: "g", Name: "group", PeerUUID: "peer", Protocol: "reality", EntryPort: 14444, DDNSProviderID: p.ID, DDNSProvider: "cloudflare", DDNSSyncedSpec: "old"}
	if err := db.Create(&g).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER reject_sync BEFORE UPDATE ON forward_groups BEGIN SELECT RAISE(ABORT,'simulated group write failure'); END").Error; err != nil {
		t.Fatal(err)
	}
	_, err = UpdateDNSProvider(DNSProviderRequest{ID: p.ID, Name: "provider", Provider: "alidns", KeyID: "example", KeySecret: "local-fixture-2"})
	var stored database.DNSProvider
	if e := db.First(&stored, "id = ?", p.ID).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.First(&g, "id = ?", g.ID).Error; e != nil {
		t.Fatal(e)
	}
	if err == nil || stored.Provider != "cloudflare" || g.DDNSProvider != stored.Provider || g.DDNSSyncedSpec != "old" {
		t.Errorf("successful response despite provider=%s group=%s spec=%s", stored.Provider, g.DDNSProvider, g.DDNSSyncedSpec)
	}
}

func TestConsolidatedDNSReferenceFailure(t *testing.T) {
	db := openAuditSQLite(t)
	p, err := CreateDNSProvider(DNSProviderRequest{Name: "provider", Provider: "cloudflare", KeySecret: "local-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	g := database.ForwardGroup{ID: "g", Name: "group", PeerUUID: "peer", Protocol: "reality", EntryPort: 14444, DDNSProviderID: p.ID, DDNSProvider: "cloudflare", DDNSEnabled: true}
	if err := db.Create(&g).Error; err != nil {
		t.Fatal(err)
	}
	if err := DeleteDNSProvider(p.ID); err == nil {
		t.Fatal("expected referenced provider to be protected")
	}
	failed := false
	if err := db.Callback().Query().Before("gorm:query").Register("audit:ref", func(q *gorm.DB) {
		if q.Statement.Table == "forward_groups" && !failed {
			failed = true
			q.AddError(errors.New("simulated transient reference read error"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	err = DeleteDNSProvider(p.ID)
	var count int64
	if e := db.Model(&database.DNSProvider{}).Where("id = ?", p.ID).Count(&count).Error; e != nil || !failed {
		t.Fatal("setup", e)
	}
	if err == nil || count != 1 {
		t.Errorf("provider removed despite unresolved group reference")
	}
}

func TestConsolidatedStopBeforeWorkerStart(t *testing.T) {
	t.Chdir(t.TempDir())
	db := openAuditSQLite(t)
	localLog(t)
	InitCFIPOpt()
	path := cfIPOptBinaryPath()
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf started > worker.marker\n"), 0700); err != nil {
		t.Fatal(err)
	}
	origState, origStop, origCmd := cfIPOptState, cfIPOptStopChan, cfIPOptCmd
	defer func() { cfIPOptState, cfIPOptStopChan, cfIPOptCmd = origState, origStop, origCmd }()
	cfIPOptState = CFIPOptTaskState{TaskID: "audit", Status: "running"}
	cfIPOptStopChan = make(chan struct{})
	cfIPOptCmd = nil
	ran := false
	if err := db.Callback().Query().After("gorm:query").Register("audit:task-stop", func(q *gorm.DB) {
		if q.Statement.Table == "sys_config" && !ran {
			ran = true
			if e := StopCFIPOptTask(); e != nil {
				t.Fatal(e)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	runCFIPOptTask("audit", false)
	if !ran {
		t.Fatal("stop not triggered")
	}
	if cfIPOptCmd != nil || cfIPOptStopChan != nil || cfIPOptState.Status != "stopped" {
		t.Fatal("cancelled worker did not finish cleanly")
	}
	if _, err := os.Stat(filepath.Join(cfIPOptBinDir, "worker.marker")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("worker executed despite successful stop before process creation")
	}
}
