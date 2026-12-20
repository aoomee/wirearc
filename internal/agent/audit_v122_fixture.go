//go:build auditv122

package agent

import "wirearc/internal/agent/wgrelay"

func AuditHandler(id, secret string, m *wgrelay.Manager) CommandHandler {
	rt := &Runtime{cfg: &Config{InstallID: id, AgentToken: secret, PanelURL: "https://panel.test", WSURL: "wss://panel.test/api/callback/traffic/ws"}, wgManager: m}
	return rt.handleCommand
}
