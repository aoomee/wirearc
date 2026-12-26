package service

import "wirearc/internal/database"

// Activation lives only as long as its command and originating connection.
// Keep credentials out of command tracking and never resume a pending start.
type tunnelActivation struct {
	uuid, tunnelID, domain string
}

// Callers reserve the node across checks and dispatch.
func StartNodeTunnel(node database.NodePool, payload any) (string, error) {
	activation := &tunnelActivation{node.UUID, node.TunnelID, node.TunnelDomain}
	return fireCommand(node.InstallID, "tunnel-start", payload, nil, activation)
}

func TunnelActivationPending(uuid string) bool {
	h := GetTrafficHub()
	h.cmdMu.Lock()
	defer h.cmdMu.Unlock()
	for _, owner := range h.cmdOwners {
		if owner.activation != nil && owner.activation.uuid == uuid {
			return true
		}
	}
	return false
}

func CancelTunnelActivation(uuid string) {
	h := GetTrafficHub()
	h.cmdMu.Lock()
	var canceled []string
	for id, owner := range h.cmdOwners {
		if owner.activation != nil && owner.activation.uuid == uuid {
			delete(h.cmdOwners, id)
			canceled = append(canceled, id)
		}
	}
	h.cmdMu.Unlock()
	for _, id := range canceled {
		h.appendCommandLog(AgentCommandResult{Type: "result", CommandID: id, Status: "error", Message: "Tunnel 启动已取消"})
	}
}

func (h *TrafficHub) finishTunnelActivation(a *tunnelActivation, installID string, result AgentCommandResult) {
	release := WGReserveNodeMutation(a.uuid)
	defer release()
	// A disable, unbind or disconnect may have won while we waited.
	h.cmdMu.Lock()
	if h.cmdOwners[result.CommandID].activation != a {
		h.cmdMu.Unlock()
		return
	}
	delete(h.cmdOwners, result.CommandID)
	h.cmdMu.Unlock()
	if result.Status == "ok" {
		res := database.DB.Model(&database.NodePool{}).
			Where("uuid = ? AND install_id = ? AND tunnel_id = ? AND tunnel_domain = ?", a.uuid, installID, a.tunnelID, a.domain).
			Update("tunnel_enabled", true)
		if res.Error != nil || res.RowsAffected != 1 {
			result.Status, result.Message = "error", "Tunnel 启动后无法确认节点绑定，请检查设置并重试"
		}
	}
	h.appendCommandLog(result)
}
