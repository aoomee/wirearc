package service

import "testing"

func TestCommandLogAlwaysDeliversTerminalResult(t *testing.T) {
	ch := make(chan CommandLogEntry, 4)
	log := &CommandLog{subs: map[chan CommandLogEntry]struct{}{ch: {}}}
	h := &TrafficHub{cmdLogs: map[string]*CommandLog{"start": log}}
	for i := 0; i < 100; i++ {
		h.appendCommandLog(AgentCommandResult{Type: "progress", CommandID: "start"})
	}
	h.appendCommandLog(AgentCommandResult{Type: "result", CommandID: "start", Status: "ok"})
	h.appendCommandLog(AgentCommandResult{Type: "result", CommandID: "start", Status: "error"})
	if len(log.entries) != 101 || !log.done {
		t.Fatal("command result overwritten")
	}
	for len(ch) > 0 {
		if e := <-ch; e.Type == "result" && e.Status == "ok" {
			return
		}
	}
	t.Fatal("slow subscriber lost terminal result")
}
