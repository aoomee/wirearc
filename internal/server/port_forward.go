package server

import (
	"encoding/json"
	"net/http"

	"wirearc/internal/database"
	"wirearc/internal/service"
)

func apiForwards(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/forwards":
		routes, err := service.ForwardList()
		if err != nil {
			wgPairError(w, 500, "读取线路失败")
			return
		}
		groups, err := service.ForwardGroupsWithRoutes(routes)
		if err != nil {
			wgPairError(w, 500, "读取中转调度组失败")
			return
		}
		dnsProviders, err := service.ListDNSProviders()
		if err != nil {
			wgPairError(w, 500, "读取 DNS 提供商失败")
			return
		}
		type option struct {
			ReservedPorts []int    `json:"reserved_ports,omitempty"`
			CanEnter      bool     `json:"can_enter"`
			CanPublic     bool     `json:"can_public"`
			UUID          string   `json:"uuid"`
			Name          string   `json:"name"`
			Role          int      `json:"role"`
			IPV4          string   `json:"ipv4,omitempty"`
			Protocols     []string `json:"protocols"`
			BindingStatus string   `json:"binding_status,omitempty"`
		}
		var nodes []database.NodePool
		if database.DB.Where("routing_type IN ?", []int{1, 2}).Order("sort_index,name").Find(&nodes).Error != nil {
			wgPairError(w, 500, "读取节点失败")
			return
		}
		reserved, err := service.ForwardReservedPorts(database.DB, nodes)
		if err != nil {
			wgPairError(w, 500, "读取入口端口失败")
			return
		}
		var options []option
		for _, n := range nodes {
			o := option{
				ReservedPorts: reserved[n.UUID],
				UUID:          n.UUID,
				Name:          n.Name,
				Role:          n.RoutingType,
				IPV4:          n.IPV4,
				Protocols:     service.ForwardableProtocols(n),
				BindingStatus: service.AgentBindingStatusWithDB(database.DB, n.UUID, n.InstallID),
			}
			o.CanEnter, o.CanPublic = service.ForwardCapabilities(n, o.BindingStatus)
			options = append(options, o)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"routes":               routes,
			"groups":               groups,
			"nodes":                options,
			"dns_providers":        dnsProviders,
			"global_cf_configured": service.HasGlobalCFToken(),
		})
	case r.URL.Path == "/api/forwards":
		var q service.ForwardRequest
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		if err := service.CreateForward(q); err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]bool{"saved": true})
	case r.URL.Path == "/api/forwards/reorder":
		var q service.ForwardOrder
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		if err := service.ReorderForwardGroup(r.Context(), q); err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"updated": true})
	case r.URL.Path == "/api/forwards/update":
		var q service.ForwardMemberUpdate
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		if err := service.UpdateForwardMember(q); err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"updated": true})
	case r.URL.Path == "/api/forwards/recover/scan":
		var q struct{}
		if !agentIdentityRequest(w, r, true, &q) {
			return
		}
		res, err := service.ScanForwardResiduals(r.Context())
		if err != nil {
			wgPairError(w, http.StatusConflict, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	case r.URL.Path == "/api/forwards/recover":
		var q service.ForwardRecoveryRequest
		if !agentIdentityRequest(w, r, true, &q) {
			return
		}
		items, err := service.RecoverForward(r.Context(), q)
		if err != nil {
			wgPairError(w, http.StatusConflict, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": items, "removed": q.ID != ""})
	case r.URL.Path == "/api/forwards/confirm-cleanup":
		var q struct {
			ID           string `json:"id"`
			Confirmation string `json:"confirmation"`
		}
		if !agentIdentityRequest(w, r, true, &q) {
			return
		}
		if err := service.ConfirmForwardCleanup(q.ID, q.Confirmation); err != nil {
			wgPairError(w, http.StatusConflict, "线路或 Agent 绑定状态已变化，请刷新后重新确认")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"removing": true})
	case r.URL.Path == "/api/forwards/remove":
		var q struct {
			ID string `json:"id"`
		}
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		if err := service.RequestForwardRemoval(q.ID); err != nil {
			wgPairError(w, 409, "清理请求失败")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"removing": true})
	default:
		http.NotFound(w, r)
	}
}

func apiForwardGroups(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/forward-groups":
		groups, err := service.ListForwardGroups()
		if err != nil {
			wgPairError(w, 500, "读取中转调度组失败")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"groups": groups})
	case r.URL.Path == "/api/forward-groups":
		var q service.ForwardGroupRequest
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		g, err := service.CreateForwardGroup(q)
		if err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"saved": true, "group": g})
	case r.URL.Path == "/api/forward-groups/update":
		var q service.ForwardGroupRequest
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		g, err := service.UpdateForwardGroup(q)
		if err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"updated": true, "group": g})
	case r.URL.Path == "/api/forward-groups/delete":
		var q struct {
			ID string `json:"id"`
		}
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		if err := service.DeleteForwardGroup(q.ID); err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"deleted": true})
	case r.URL.Path == "/api/forward-groups/switch":
		var q struct {
			GroupID string `json:"group_id"`
			RouteID string `json:"route_id"`
		}
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		if err := service.ForceSwitchForwardGroup(r.Context(), q.GroupID, q.RouteID); err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"switched": true})
	case r.URL.Path == "/api/forward-groups/test-ddns":
		var q struct {
			ID string `json:"id"`
		}
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		msg, err := service.TestForwardGroupDDNS(r.Context(), q.ID)
		if err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": msg})
	default:
		http.NotFound(w, r)
	}
}

func apiDNSProviders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/dns-providers":
		items, err := service.ListDNSProviders()
		if err != nil {
			wgPairError(w, 500, "读取 DNS 提供商失败")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providers":            items,
			"global_cf_configured": service.HasGlobalCFToken(),
		})
	case r.URL.Path == "/api/dns-providers":
		var q service.DNSProviderRequest
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		item, err := service.CreateDNSProvider(q)
		if err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"saved": true, "provider": item})
	case r.URL.Path == "/api/dns-providers/update":
		var q service.DNSProviderRequest
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		item, err := service.UpdateDNSProvider(q)
		if err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"updated": true, "provider": item})
	case r.URL.Path == "/api/dns-providers/delete":
		var q struct {
			ID string `json:"id"`
		}
		if !wgPairDecodeRequest(w, r, &q) {
			return
		}
		if err := service.DeleteDNSProvider(q.ID); err != nil {
			wgPairError(w, 409, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"deleted": true})
	default:
		http.NotFound(w, r)
	}
}

func apiForwardProvider(w http.ResponseWriter, r *http.Request) {
	if !verifySubToken(r) {
		http.Error(w, "Invalid Token", http.StatusForbidden)
		return
	}
	b, err := service.ForwardProvider(r.URL.Query().Get("group"))
	if err != nil {
		http.Error(w, "订阅暂不可用", 503)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func relayStudio(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "relays.html", nil); err != nil {
		http.Error(w, "无法加载线路画布", 500)
	}
}

func apiRelayCanvas(w http.ResponseWriter, r *http.Request) {
	var q service.CanvasRequest
	if !decodeIdentityRequest(w, r, true, &q, 128<<10) {
		return
	}
	id, err := service.ApplyCanvas(q)
	if err != nil {
		wgPairError(w, http.StatusConflict, err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"canvas_id": id})
}

func apiRelayCanvasRename(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if !decodeIdentityRequest(w, r, true, &q, 16<<10) {
		return
	}
	if err := service.RenameCanvas(q.ID, q.Name); err != nil {
		wgPairError(w, http.StatusConflict, err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"renamed": true})
}
