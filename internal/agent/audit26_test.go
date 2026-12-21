package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"wirearc/internal/agent/wgrelay"
)

type pauseVerification26 struct {
	*fakeWGRelay
	entered, release chan struct{}
}

func (r *pauseVerification26) Execute(ctx context.Context, action string, body json.RawMessage) (json.RawMessage, error) {
	if action == "wg-verify" {
		close(r.entered)
		<-r.release
	}
	return r.fakeWGRelay.Execute(ctx, action, body)
}

func TestAudit26ProbeLiveness(t *testing.T) {
	rt, clock, fake, _ := newWGV2TestRuntime(t)
	const pair = "0123456789abcdef"
	activateWGV2Revision(t, rt, pair, 5)
	original := rt.wgLeaseDeadline
	if clock.Advance(45*time.Second) != 0 {
		t.Fatal("unexpected early timer")
	}
	relay := &pauseVerification26{fake, make(chan struct{}), make(chan struct{})}
	rt.wgManager = relay
	payload, _ := json.Marshal(wgV2Request{PairID: pair, Revision: 5})
	done := make(chan error, 1)
	var reply wgrelay.Status
	go func() {
		data, err := rt.executeWGV2(context.Background(), ServerCommand{Action: "wg-v2-status", Payload: payload})
		if err == nil {
			err = json.Unmarshal(data, &reply)
		}
		done <- err
	}()
	select {
	case <-relay.entered:
	case <-time.After(5 * time.Second):
		close(relay.release)
		t.Fatal("verify not started")
	}
	stopErr := rt.singboxMgr.Stop()
	close(relay.release)
	err := <-done
	if stopErr != nil || rt.singboxMgr.Status().Running {
		t.Fatal("test process did not stop")
	}
	if reply.RouteActive || err == nil || rt.wgLeaseDeadline.After(original) {
		t.Errorf("entry process stopped mid-probe, got active=%v, err=%v, lease extended by %v", reply.RouteActive, err, rt.wgLeaseDeadline.Sub(original))
	}
}
