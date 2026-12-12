package service

import (
	"os"
	"runtime"
	"testing"

	"wirearc/internal/database"
)

func TestDatabaseTransitionFlushesDirtyTrafficOrFails(t *testing.T) {
	c, _, _ := setupQuotaTestEnv(t)
	const id = "aaaaaaaaaaaa"
	hub := &TrafficHub{nodes: map[string]*NodeLiveState{id: {Dirty: true, TotalRXBytes: 105, TotalTXBytes: 201}}}
	if err := flushTrafficBeforeRestart(hub); err != nil {
		t.Fatal(err)
	}
	var n database.NodePool
	if err := c.db.First(&n, "install_id = ?", id).Error; err != nil || n.TrafficDown != 105 || n.TrafficUp != 201 {
		t.Fatal("pending counters not saved", err)
	}
	if err := c.db.Exec("CREATE TRIGGER fail_flush BEFORE UPDATE ON node_pool BEGIN SELECT RAISE(ABORT,'busy'); END").Error; err != nil {
		t.Fatal(err)
	}
	if err := flushTrafficBeforeRestart(hub); err == nil || !hub.nodes[id].Dirty {
		t.Fatal("lost retry state")
	}
}

func TestPanelRestartStopsOnlyCurrentTunnelProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX child process")
	}
	t.Chdir(t.TempDir())
	setupQuotaTestEnv(t)
	if err := os.MkdirAll(cfTunnelBinDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfTunnelConfigYml, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfTunnelBinaryPath(), []byte("#!/bin/sh\nexec sleep 20\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := StartCFTunnel(); err != nil {
			t.Fatal(err)
		}
		cfProcessMu.Lock()
		done := cfProcessDone
		cfProcessMu.Unlock()
		StopCFTunnel()
		select {
		case <-done:
		default:
			t.Fatal("tunnel did not exit before cutover")
		}
	}
}
