package service

import (
	"sync"
	"testing"

	"wirearc/internal/database"
)

func TestNotifyCacheConcurrency23(t *testing.T) {
	setupQuotaTestEnv(t)
	offlineNotifyLoopOnce.Do(func() {})
	id := "test-notify"
	defer DeleteNodeNotifyConfig(id)
	AddNodeToNotifyCache(&database.NodePool{UUID: "u", InstallID: id, OfflineNotifyEnabled: false})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 1000 {
			UpdateNodeNotifyConfigFromDB(id, false, 0, "x")
		}
	}()
	go func() {
		defer wg.Done()
		for range 1000 {
			OnNodeConnectionStatusChanged(id, true)
			OnNodeConnectionStatusChanged(id, false)
		}
	}()
	wg.Wait()
}
