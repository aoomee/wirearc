package singbox

import (
	"testing"
	"time"
)

func TestRestartBudgetTracksIndividualChildUptime(t *testing.T) {
	m := NewManager()
	m.maxRestarts = 2
	now := time.Now()
	crashAfter := func(uptime time.Duration) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.startedAt = now
		exit := now.Add(uptime)
		now = exit.Add(m.restartDelay)
		return m.allowCrashRestart(exit)
	}
	if !crashAfter(time.Second) || !crashAfter(6*time.Second) || crashAfter(6*time.Second) {
		t.Fatal("separate short runs or restart delays counted as stable uptime")
	}
	if !crashAfter(10*time.Second) || !crashAfter(time.Second) || crashAfter(time.Second) {
		t.Fatal("stable child must renew the restart budget exactly once")
	}
}
