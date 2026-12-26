package service

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirearc/internal/logger"
)

func TestBatchSwitchCancellation(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
	}))
	defer srv.Close()
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- switchBatchProxy(ctx, srv.Client(), srv.Listener.Addr().(*net.TCPAddr).Port, "demo") }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("request missing")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("missing cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("stop blocked by pending request")
	}
}

func TestSpeedTestSkipsMalformedLinkWithoutLoggingSecrets(t *testing.T) {
	var buf bytes.Buffer
	previous := logger.Log
	logger.Log = slog.New(slog.NewTextHandler(&buf, nil))
	defer func() { logger.Log = previous }()
	s := MihomoService{dirPath: t.TempDir()}
	_, _, _, _, err := s.GenerateTestConfig([]TestNodeInfo{{Name: "fixture", Link: "trojan://SENSITIVE@missing-port.test"}})
	if err == nil || strings.Contains(buf.String(), "SENSITIVE") {
		t.Fatal("malformed share link accepted or logged")
	}
}
