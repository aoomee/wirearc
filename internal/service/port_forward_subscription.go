package service

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"wirearc/internal/database"
)

type ForwardGroup struct {
	Key       string
	Name      string
	GroupType string // "fallback" or "load-balance"
}

func forwardGroupKey(peer string) string { return wgHash(peer)[:16] }
func managedGroupKey(groupID string) string {
	return "g" + wgHash("group:" + groupID)[:15]
}

func forwardGroups() ([]ForwardGroup, error) {
	if database.DB == nil {
		return nil, nil
	}
	vis, err := LoadSubscriptionVisibilityConfig()
	if err != nil {
		return nil, err
	}
	var groups []ForwardGroup

	// 1. User-managed ForwardGroups (with DDNS or strategy-ordered fallback/load-balance).
	if database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		var managed []database.ForwardGroup
		if err := database.DB.Order("name ASC").Find(&managed).Error; err != nil {
			return nil, err
		}
		hasPFTable := database.DB.Migrator().HasTable(&database.PortForward{})
		for _, g := range managed {
			if hasPFTable {
				var members []database.PortForward
				if err := database.DB.Select("entry_uuid").Where("group_id = ? AND removing = ?", g.ID, false).Find(&members).Error; err == nil && len(members) > 0 {
					anyVisibleEntry := false
					for _, m := range members {
						if vis.ShouldIncludeNodeInClashSub(m.EntryUUID) {
							anyVisibleEntry = true
							break
						}
					}
					if !anyVisibleEntry {
						continue
					}
				}
			}
			gType := "fallback"
			if !g.DDNSEnabled && (g.Strategy == ForwardStrategyRoundRobin || g.Strategy == ForwardStrategyWeighted) {
				gType = "load-balance"
			}
			groups = append(groups, ForwardGroup{
				Key:       managedGroupKey(g.ID),
				Name:      g.Name,
				GroupType: gType,
			})
		}
	}

	// 2. Standalone ungrouped PortForwards grouped automatically by shared landing node.
	if database.DB.Migrator().HasTable(&database.PortForward{}) {
		var routes []database.PortForward
		if err := database.DB.Where("removing = ? AND (group_id = '' OR group_id IS NULL)", false).Order("peer_uuid").Find(&routes).Error; err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, r := range routes {
			if seen[r.PeerUUID] || !vis.ShouldIncludeNodeInClashSub(r.EntryUUID) {
				continue
			}
			var peer database.NodePool
			if database.DB.First(&peer, "uuid = ?", r.PeerUUID).Error != nil {
				continue
			}
			key := forwardGroupKey(peer.UUID)
			groups = append(groups, ForwardGroup{
				Key:       key,
				Name:      fmt.Sprintf("前置主备 · %s [%s]", peer.Name, key[:6]),
				GroupType: "fallback",
			})
			seen[peer.UUID] = true
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Name == groups[j].Name {
			return groups[i].Key < groups[j].Key
		}
		return groups[i].Name < groups[j].Name
	})
	return groups, nil
}

func managedGroupSubscriptionLinks(vis SubscriptionVisibilityConfig, g database.ForwardGroup) []string {
	db := database.DB
	if db == nil {
		return nil
	}
	var peer database.NodePool
	if db.First(&peer, "uuid = ?", g.PeerUUID).Error != nil || peer.IsBlocked || peer.TrafficThresholdReached {
		return nil
	}
	var members []database.PortForward
	if db.Where("group_id = ? AND removing = ? AND enabled = ?", g.ID, false, true).Find(&members).Error != nil {
		return nil
	}
	ready := readySubscriptionRoutes(members, vis)
	now := time.Now()
	candidates := make([]ForwardCandidate, 0, len(members))
	linkByRoute := map[string]string{}
	revisions := map[string]uint64{}
	for _, r := range ready {
		if r.PeerUUID != g.PeerUUID {
			continue
		}
		v, ok := forwardHealth.Load(r.ID)
		if !ok {
			continue
		}
		obs := v.(forwardObservation)
		if !obs.fresh(now) {
			continue
		}
		t, err := forwardNodes(db, r)
		if err != nil {
			continue
		}
		link := forwardedLink(t, r)
		if !obs.matchesTarget(r, t) {
			continue
		}
		peer = t.peer
		candidates = append(candidates, buildForwardCandidate(r, t.entry, obs, now))
		linkByRoute[r.ID] = link
		revisions[r.ID] = r.Revision
	}
	sorted := SortForwardCandidates(g, candidates)
	if len(sorted) == 0 {
		return nil
	}

	// A switch can withdraw confirmation without changing UpdatedAt while
	// the candidates are being collected. Recheck both before exporting any
	// link, including raw entry IPs from a previously non-DDNS group.
	var latest database.ForwardGroup
	if db.First(&latest, "id = ?", g.ID).Error != nil || !latest.UpdatedAt.Equal(g.UpdatedAt) ||
		latest.DDNSEnabled != g.DDNSEnabled || latest.ActiveRouteID != g.ActiveRouteID || latest.ActiveIP != g.ActiveIP ||
		latest.DDNSSyncedSpec != g.DDNSSyncedSpec || latest.AllDown != g.AllDown || latest.LastDDNSError != g.LastDDNSError {
		return nil
	}

	// Member edits do not necessarily touch the group timestamp.
	var current []database.PortForward
	if db.Select("id", "revision").Where("group_id = ? AND removing = ? AND enabled = ?", g.ID, false, true).Find(&current).Error != nil {
		return nil
	}
	for _, r := range current {
		if rev, ok := revisions[r.ID]; ok && rev == r.Revision {
			delete(revisions, r.ID)
		}
	}
	if len(revisions) != 0 {
		return nil
	}

	// DDNS-enabled group exports one clean unified entry domain node only after
	// DDNS has confirmed syncing the current domain/provider/TTL/credentials/active IP
	// AND the synced active route+IP is verified healthy in the current candidate set.
	if g.DDNSEnabled {
		if checkForwardDomainConflict(db, extractDomainHost(g.DDNSDomain), g.ID) != nil {
			return nil
		}
		activeHealthy := false
		for _, c := range sorted {
			if c.RouteID == g.ActiveRouteID && strings.TrimSpace(c.EntryIP) == strings.TrimSpace(g.ActiveIP) && strings.TrimSpace(g.ActiveIP) != "" {
				activeHealthy = true
				break
			}
		}
		desiredSpec := forwardGroupDDNSSpecWithDB(db, g, g.ActiveIP)
		if g.AllDown || g.LastDDNSError != "" || !activeHealthy || desiredSpec == "" || g.DDNSSyncedSpec != desiredSpec {
			return nil
		}
		if unified, err := groupUnifiedDDNSLink(peer, g); err == nil {
			return []string{unified}
		}
		return nil
	}

	// Non-DDNS group exports all healthy members ordered by the configured strategy (active first).
	links := make([]string, 0, len(sorted))
	if g.ActiveRouteID != "" {
		if activeLink, ok := linkByRoute[g.ActiveRouteID]; ok {
			links = append(links, activeLink)
		}
	}
	for _, c := range sorted {
		if c.RouteID == g.ActiveRouteID {
			continue
		}
		if l, ok := linkByRoute[c.RouteID]; ok {
			links = append(links, l)
		}
	}
	return links
}

func ForwardProvider(key string) ([]byte, error) {
	vis, err := LoadSubscriptionVisibilityConfig()
	if err != nil {
		return nil, err
	}
	p := ClashProvider{}
	seen := map[string]int{}
	add := func(link string) {
		if n := ParseLinkToClashNode(link, ""); n != nil {
			n.Name = dedupeName(n.Name, seen)
			p.Proxies = append(p.Proxies, n)
		}
	}

	// Check managed ForwardGroups first.
	if database.DB != nil && database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		var managed []database.ForwardGroup
		if database.DB.Find(&managed).Error == nil {
			for _, g := range managed {
				if managedGroupKey(g.ID) == key {
					for _, link := range managedGroupSubscriptionLinks(vis, g) {
						add(link)
					}
					if len(p.Proxies) == 0 {
						p.Proxies = []*ClashNode{{Name: "线路暂不可用", Type: "reject"}}
					}
					return yaml.Marshal(p)
				}
			}
		}
	}

	// Legacy standalone ungrouped forwards keyed by landing peer UUID.
	for _, r := range forwardSubscriptions(vis) {
		if forwardGroupKey(r.peer.UUID) != key {
			continue
		}
		add(r.link)
	}
	if len(p.Proxies) == 0 {
		p.Proxies = []*ClashNode{{Name: "线路暂不可用", Type: "reject"}}
	}
	return yaml.Marshal(p)
}

// allForwardV2RayLinks returns all healthy managed group links (unified DDNS or ordered)
// plus ungrouped standalone forward links for V2Ray/Shadowrocket export.
func allForwardV2RayLinks(vis SubscriptionVisibilityConfig, includeLandingOverride *bool) []string {
	var lines []string
	if database.DB != nil && database.DB.Migrator().HasTable(&database.ForwardGroup{}) {
		var managed []database.ForwardGroup
		if database.DB.Order("name ASC").Find(&managed).Error == nil {
			for _, g := range managed {
				lines = append(lines, managedGroupSubscriptionLinks(vis, g)...)
			}
		}
	}
	for _, route := range forwardSubscriptions(vis) {
		if vis.ShouldIncludeNodeInClashSub(route.entry.UUID) {
			lines = append(lines, route.link)
		}
	}
	return lines
}
