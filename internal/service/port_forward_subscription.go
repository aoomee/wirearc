package service

import (
	"fmt"
	"sort"

	"gopkg.in/yaml.v3"
	"wirearc/internal/database"
)

type ForwardGroup struct{ Key, Name string }

func forwardGroupKey(peer string) string { return wgHash(peer)[:16] }

func forwardGroups() ([]ForwardGroup, error) {
	if !database.DB.Migrator().HasTable(&database.PortForward{}) {
		return nil, nil
	}
	vis, err := LoadSubscriptionVisibilityConfig()
	if err != nil {
		return nil, err
	}
	var routes []database.PortForward
	if err := database.DB.Where("removing = ?", false).Order("peer_uuid").Find(&routes).Error; err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var groups []ForwardGroup
	for _, r := range routes {
		if seen[r.PeerUUID] || !vis.ShouldIncludeNodeInClashSub(r.EntryUUID) || !vis.ShouldIncludeNodeInClashSub(r.PeerUUID) {
			continue
		}
		var peer database.NodePool
		if database.DB.First(&peer, "uuid = ?", r.PeerUUID).Error != nil {
			continue
		}
		key := forwardGroupKey(peer.UUID)
		groups = append(groups, ForwardGroup{key, fmt.Sprintf("前置主备 · %s [%s]", peer.Name, key[:6])})
		seen[peer.UUID] = true
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	return groups, nil
}

func ForwardProvider(key string) ([]byte, error) {
	vis, err := LoadSubscriptionVisibilityConfig()
	if err != nil {
		return nil, err
	}
	p := ClashProvider{}
	for _, r := range forwardSubscriptions(vis) {
		if forwardGroupKey(r.peer.UUID) != key {
			continue
		}
		if n := ParseLinkToClashNode(r.link, ""); n != nil {
			p.Proxies = append(p.Proxies, n)
		}
	}
	if len(p.Proxies) == 0 {
		p.Proxies = []*ClashNode{{Name: "线路暂不可用", Type: "reject"}}
	}
	return yaml.Marshal(p)
}
