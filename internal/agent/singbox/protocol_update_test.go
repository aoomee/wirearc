package singbox

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestProtocolUpdateRetainsLastWorkingConfiguration(t *testing.T) {
	d := t.TempDir()
	bin := d + "/sing-box"
	// Reject the candidate only at process startup, after schema validation.
	if err := os.WriteFile(bin, []byte(`#!/bin/sh
if [ "$1" = check ]; then exit 0; fi
if grep -q fail-start "$3"; then exit 1; fi
exec sleep 90
`), 0700); err != nil {
		t.Fatal(err)
	}
	cm := NewConfigManagerWithPaths(d+"/core.json", d+"/cache.json", d)
	cm.Protocols.SetEnabled(ProtoSocks5, true)
	cm.Protocols.Socks5.Port = 30901
	cm.Protocols.Socks5.Username = "fixture"
	cm.Protocols.Socks5.Password = "working"
	if err := cm.GenerateAndSave(); err != nil {
		t.Fatal(err)
	}
	if err := cm.SaveToCache(); err != nil {
		t.Fatal(err)
	}
	prev, _ := os.ReadFile(cm.configPath)
	cache, _ := os.ReadFile(cm.protocolsPath)
	m := NewManagerWithConfig(cm, NewInstaller(bin))
	m.SetRuntimePaths(d+"/log", d+"/pid")
	defer m.Stop()
	ctx := context.Background()
	if err := m.StartAndVerify(ctx, 150*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	pid := m.Status().PID
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	next := cm.ProtocolCandidate()
	next.Protocols.Socks5.Port = ln.Addr().(*net.TCPAddr).Port
	if err := m.ApplyProtocols(ctx, next, 200*time.Millisecond, nil); err == nil || m.Status().PID != pid {
		t.Fatal("port preflight interrupted the working child")
	}
	next = cm.ProtocolCandidate()
	next.Protocols.Socks5.Password = "fail-start"
	if err := m.ApplyProtocols(ctx, next, 300*time.Millisecond, nil); err == nil {
		t.Fatal("accepted failed process")
	}
	next = cm.ProtocolCandidate()
	next.Protocols.Socks5.Password = "candidate"
	if err := m.ApplyProtocols(ctx, next, 150*time.Millisecond, func() error { return os.ErrPermission }); !errors.Is(err, os.ErrPermission) {
		t.Fatal("tunnel refresh failure was ignored", err)
	}
	got, _ := os.ReadFile(cm.configPath)
	saved, _ := os.ReadFile(cm.protocolsPath)
	if !bytes.Equal(prev, got) || !bytes.Equal(cache, saved) || cm.Protocols.Socks5.Password != "working" || !m.IsRunning() || m.Status().PID == pid {
		t.Fatal("failed to restore running configuration")
	}
}
