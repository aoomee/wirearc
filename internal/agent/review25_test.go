package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestReview25LeaseBusy(t *testing.T) {
	rt, clk, _, _ := newWGV2TestRuntime(t)
	const pair = "0123456789abcdef"
	activateWGV2Revision(t, rt, pair, 5)
	cm := rt.singboxMgr.GetConfigManager()
	// The reply callback is intentionally paused to model a slow control connection.
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		rt.handleCommand(ServerCommand{Action: "check-agent-update"}, func(result CommandResult) {
			if result.Type == "accepted" {
				close(started)
				<-release
			}
		})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("reply not started")
	}
	fired := make(chan int, 1)
	go func() { fired <- clk.Advance(wgRouteLeaseDuration + time.Second) }()
	until := time.Now().Add(3 * time.Second)
	for cm.WGRouteAuthorized(pair, 5) && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	late := cm.WGRouteAuthorized(pair, 5)
	close(release)
	<-done
	if <-fired != 1 || cm.WGRouteAuthorized(pair, 5) {
		t.Fatal("setup: expected one completed expiry callback")
	}
	if late {
		t.Error("past lease deadline, route still authorized while command reply paused; blocked after release")
	}
}

type delayedRelay25 struct {
	*fakeWGRelay
	entered, release chan struct{}
}

func (s *delayedRelay25) Execute(ctx context.Context, action string, raw json.RawMessage) (json.RawMessage, error) {
	if action == "wg-verify" {
		close(s.entered)
		<-s.release
	}
	return s.fakeWGRelay.Execute(ctx, action, raw)
}

func TestReview25ProbePastExpiry(t *testing.T) {
	rt, clk, relay, _ := newWGV2TestRuntime(t)
	const pair = "0123456789abcdef"
	activateWGV2Revision(t, rt, pair, 5)
	slow := &delayedRelay25{relay, make(chan struct{}), make(chan struct{})}
	rt.wgManager = slow
	raw, _ := json.Marshal(wgV2Request{PairID: pair, Revision: 5})
	done := make(chan error, 1)
	go func() {
		_, err := rt.executeWGV2(context.Background(), ServerCommand{Action: "wg-v2-status", Payload: raw})
		done <- err
	}()
	select {
	case <-slow.entered:
	case <-time.After(5 * time.Second):
		close(slow.release)
		t.Fatal("verify not started")
	}
	fired := make(chan int, 1)
	go func() { fired <- clk.Advance(wgRouteLeaseDuration) }()
	select {
	case n := <-fired:
		if n != 1 {
			t.Errorf("expected one timer, got %d", n)
		}
	case <-time.After(12 * time.Second):
		t.Error("expiry blocked behind verification")
	}
	close(slow.release)
	if err := <-done; err == nil {
		t.Fatal("late probe renewed expired lease")
	}
	cm := rt.singboxMgr.GetConfigManager()
	route, err := cm.GetWGRoute()
	if err != nil || route == nil || route.Mode != "blocked" || cm.WGRouteAuthorized(pair, 5) || rt.wgRouteLease != nil {
		t.Fatal("expired route reactivated")
	}
}
