package server

import (
	"net/http"
	"testing"
)

func TestShutdownFencesPendingHotRestart(t *testing.T) {
	for _, duringRestart := range []bool{true, false} {
		var p panelLifecycle
		first := &http.Server{}
		if !p.publish(first) {
			t.Fatal("initial start rejected")
		}
		if duringRestart {
			if p.detach(false) != first || p.detach(false) != nil {
				t.Fatal("duplicate restart not coalesced")
			}
		}
		if current := p.detach(true); !duringRestart && current != first {
			t.Fatal("lost active listener")
		}
		if p.publish(&http.Server{}) {
			t.Fatal("shutdown reopened listener")
		}
	}
}
