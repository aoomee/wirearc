package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"wirearc/internal/database"
)

// A canvas organizes independent scheduler groups. Only explicitly edited
// branches participate. Live switches still use ForceSwitchForwardGroup.
type CanvasRequest struct {
	ID      string         `json:"id"`
	Name    string         `json:"name"`
	Changes []CanvasChange `json:"changes"`
}
type CanvasChange struct {
	ID       string        `json:"id"`
	Version  string        `json:"version"`
	Delete   bool          `json:"delete"`
	PeerUUID string        `json:"peer_uuid"`
	Protocol string        `json:"protocol"`
	Port     int           `json:"port"`
	Entries  []CanvasEntry `json:"entries"`
}
type CanvasEntry struct {
	UUID string `json:"uuid"`
	Mode string `json:"mode"`
}

// Do not invalidate an edit on every telemetry sample or automatic switch.
// Include membership and configuration, never credentials or transient health.
func canvasVersion(g database.ForwardGroup, members []ForwardView) string {
	rows := make([]database.PortForward, 0, len(members))
	for _, m := range members {
		rows = append(rows, m.PortForward)
	}
	return canvasRowsVersion(g, rows)
}

func canvasRowsVersion(g database.ForwardGroup, rows []database.PortForward) string {
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	data, _ := json.Marshal([]any{
		g.ID, g.CanvasID, g.CanvasName, g.Name, g.PeerUUID, g.Protocol, g.EntryPort,
		g.Strategy, g.Switchback, g.CooldownSec, g.QuotaRelayPercent,
		g.DDNSEnabled, g.DDNSDomain, g.DDNSTTL, g.DDNSProvider, g.DDNSProviderID, rows,
	})
	return wgHash(string(data))
}

var errCanvasChanged = errors.New("配置已变化，请刷新并重新核对草稿")

type ForwardOrder struct {
	GroupID string   `json:"group_id"`
	Version string   `json:"version"`
	IDs     []string `json:"ids"`
}

// ReorderForwardGroup accepts only a complete permutation of the reviewed
// membership and commits it as one change, including any tied priorities.
func ReorderForwardGroup(ctx context.Context, q ForwardOrder) error {
	if q.GroupID == "" || q.Version == "" || len(q.IDs) < 2 || len(q.IDs) > 999 {
		return errCanvasChanged
	}
	unlock, err := lockForwardGroup(ctx, q.GroupID)
	if err != nil {
		return err
	}
	defer unlock()
	return database.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var g database.ForwardGroup
		if err := lockForwardGroupRow(tx, q.GroupID, &g); err != nil {
			return errCanvasChanged
		}
		var rows []database.PortForward
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("group_id = ?", g.ID).Order("id").Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) != len(q.IDs) || q.Version != canvasRowsVersion(g, rows) {
			return errCanvasChanged
		}
		pending := make(map[string]int, len(rows))
		for _, r := range rows {
			if r.Removing {
				return errCanvasChanged
			}
			pending[r.ID] = r.Priority
		}
		step := 10
		if len(rows) > 99 {
			step = 1
		}
		for i, id := range q.IDs {
			prev, ok := pending[id]
			if !ok {
				return errCanvasChanged
			}
			delete(pending, id)
			if priority := (i + 1) * step; priority != prev {
				if err := requireSingleWrite(tx.Model(&database.PortForward{}).Where("id = ? AND group_id = ? AND removing = ?", id, g.ID, false).Update("priority", priority)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func ApplyCanvas(q CanvasRequest) (string, error) {
	name := strings.TrimSpace(q.Name)
	if len(q.Changes) == 0 || len(q.Changes) > 128 || len(q.ID) > 32 || name == "" || len([]rune(name)) > 64 {
		return "", errors.New("线路名称或变更数量无效")
	}
	var nodes []string
	for _, c := range q.Changes {
		nodes = append(nodes, c.PeerUUID)
		for _, e := range c.Entries {
			nodes = append(nodes, e.UUID)
		}
	}
	unlock := WGAcquireNodeLocks(nodes...)
	defer unlock()
	id := q.ID
	var created, removed, deleted []string
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		groups := map[string]database.ForwardGroup{}
		if id == "" {
			id = strings.ReplaceAll(uuid.NewString(), "-", "")
		} else {
			var existing []database.ForwardGroup
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("canvas_id = ? OR (id = ? AND COALESCE(canvas_id,'') = '')", id, id).Order("id").Find(&existing).Error; err != nil || len(existing) == 0 {
				return errCanvasChanged
			}
			for _, g := range existing {
				groups[g.ID] = g
				if g.CanvasID == "" {
					name = g.Name
					if err := requireSingleWrite(tx.Model(&g).Updates(map[string]any{"canvas_id": id, "canvas_name": name})); err != nil {
						return err
					}
				} else {
					name = g.CanvasName
				}
			}
		}
		seen := map[string]bool{}
		for _, c := range q.Changes {
			g, ok := groups[c.ID]
			var rows []database.PortForward
			if c.ID != "" {
				if !ok || seen[c.ID] || g.PeerUUID != c.PeerUUID || g.EntryPort != c.Port || g.Protocol != c.Protocol {
					return errCanvasChanged
				}
				seen[c.ID] = true
				if _, busy := forwardGroupOps.Load(c.ID); busy {
					return errors.New("调度组正在同步，请稍后重试")
				}
				if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("group_id = ?", g.ID).Find(&rows).Error; err != nil {
					return err
				}
				if c.Version != canvasRowsVersion(g, rows) {
					return errCanvasChanged
				}
				if c.Delete {
					var ids []string
					if err := deleteForwardGroupTx(tx, g, &ids); err != nil {
						return err
					}
					deleted = append(deleted, g.ID)
					removed = append(removed, ids...)
					continue
				}
			} else {
				if c.Delete || c.Version != "" {
					return errCanvasChanged
				}
				req := ForwardGroupRequest{
					Name:     fmt.Sprintf("%s · %d", truncateRunes(name, 54), c.Port),
					PeerUUID: c.PeerUUID, EntryPort: c.Port, Protocol: c.Protocol,
					Strategy: ForwardStrategyFailover,
				}
				if err := insertForwardGroup(tx, req, id, name, &g); err != nil {
					return err
				}
			}
			if len(c.Entries) == 0 || len(c.Entries) > 256 {
				return errors.New("每个分支需要 1 至 256 个入口")
			}
			existing := map[string]database.PortForward{}
			priority := 0
			for _, r := range rows {
				if r.Removing {
					return errors.New("有入口正在清理，请稍后重试")
				}
				existing[r.EntryUUID] = r
				priority = max(priority, r.Priority)
			}
			wanted := map[string]bool{}
			for _, e := range c.Entries {
				if e.UUID == "" || wanted[e.UUID] {
					return errors.New("入口不能为空或重复")
				}
				wanted[e.UUID] = true
				if r, found := existing[e.UUID]; found {
					if r.Mode != e.Mode {
						return errors.New("已有连接的传输方式不可直接修改")
					}
					continue
				}
				priority += 10
				var routeID string
				req := ForwardRequest{
					GroupID: g.ID, EntryUUID: e.UUID, PeerUUID: g.PeerUUID,
					Mode: e.Mode, Priority: priority,
				}
				if err := insertForward(tx, req, &routeID); err != nil {
					return err
				}
				created = append(created, routeID)
			}
			for _, r := range rows {
				if !wanted[r.EntryUUID] {
					if err := requireSingleWrite(tx.Model(&r).Update("removing", true)); err != nil {
						return err
					}
					removed = append(removed, r.ID)
				}
			}
		}
		return nil
	})
	if err != nil {
		for _, rid := range created {
			forgetForwardStops(rid)
		}
		return "", err
	}
	for _, rid := range removed {
		forwardHealth.Delete(rid)
	}
	forwardGroupCursorMu.Lock()
	for _, gid := range deleted {
		delete(forwardGroupCursors, gid)
	}
	forwardGroupCursorMu.Unlock()
	select {
	case forwardWakeCh <- struct{}{}:
	default:
	}
	return id, nil
}

// RenameCanvas updates the display name of a saved canvas and its scheduler groups atomically.
func RenameCanvas(id, newName string) error {
	id = strings.TrimSpace(id)
	name := strings.TrimSpace(newName)
	if id == "" || len(id) > 32 || name == "" || len([]rune(name)) > 64 {
		return errors.New("线路名称需为 1-64 个字符")
	}
	return database.DB.Transaction(func(tx *gorm.DB) error {
		var groups []database.ForwardGroup
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("canvas_id = ? OR (id = ? AND COALESCE(canvas_id,'') = '')", id, id).
			Order("id").Find(&groups).Error; err != nil || len(groups) == 0 {
			return errors.New("线路不存在")
		}
		for _, g := range groups {
			if _, busy := forwardGroupOps.Load(g.ID); busy {
				return errors.New("调度组正在同步，请稍后再重命名")
			}
		}
		for _, g := range groups {
			groupName := name
			if len(groups) > 1 {
				groupName = fmt.Sprintf("%s · %d", truncateRunes(name, 54), g.EntryPort)
			}
			if err := requireSingleWrite(tx.Model(&g).Updates(map[string]any{
				"canvas_id":   id,
				"canvas_name": name,
				"name":        groupName,
			})); err != nil {
				return err
			}
		}
		return nil
	})
}
