package service

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"wirearc/internal/database"
)

const (
	ForwardStrategyFailover         = "failover"
	ForwardStrategyLowestLatency    = "lowest_latency"
	ForwardStrategyRemainingTraffic = "remaining_traffic"
	ForwardStrategyResetCycle       = "reset_cycle"
	ForwardStrategyQuotaRelay       = "quota_relay"
	ForwardStrategyLeastConn        = "least_conn"
	ForwardStrategyRoundRobin       = "round_robin"
	ForwardStrategyWeighted         = "weighted"
)

// NormalizeForwardStrategy normalizes and validates a group scheduling strategy.
func NormalizeForwardStrategy(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ForwardStrategyFailover:
		return ForwardStrategyFailover, true
	case ForwardStrategyLowestLatency:
		return ForwardStrategyLowestLatency, true
	case ForwardStrategyRemainingTraffic:
		return ForwardStrategyRemainingTraffic, true
	case ForwardStrategyResetCycle:
		return ForwardStrategyResetCycle, true
	case ForwardStrategyQuotaRelay:
		return ForwardStrategyQuotaRelay, true
	case ForwardStrategyLeastConn:
		return ForwardStrategyLeastConn, true
	case ForwardStrategyRoundRobin:
		return ForwardStrategyRoundRobin, true
	case ForwardStrategyWeighted:
		return ForwardStrategyWeighted, true
	default:
		return "", false
	}
}

// ForwardCandidate represents one healthy, eligible entry route inside a ForwardGroup.
type ForwardCandidate struct {
	RouteID          string
	EntryUUID        string
	EntryName        string
	EntryIP          string
	EntryPort        int
	Mode             string
	Priority         int
	Weight           int
	Healthy          bool
	LatencyMs        int64
	ActiveConns      int64
	HasTrafficLimit  bool
	TrafficLimit     int64
	TrafficUsed      int64
	TrafficRemaining int64
	UsedPercent      float64
	DaysUntilReset   int // -1 when reset schedule is not configured
}

// ForwardDecision is the pure scheduling output for a ForwardGroup tick.
type ForwardDecision struct {
	Selected     *ForwardCandidate
	Switched     bool
	SlotAdvanced bool
	Reason       string
}

// DaysUntilTrafficReset computes days remaining until the next scheduled traffic
// reset for node at time now, returning -1 if auto-reset is disabled.
func DaysUntilTrafficReset(node database.NodePool, now time.Time) int {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.In(time.Local)
	today := dayStartLocal(now)
	mode := NormalizeTrafficResetMode(node.TrafficResetMode, node.ResetDay)
	if shouldResetNodeTrafficNow(mode, NormalizeNodeTrafficResetDay(node.ResetDay), node.TrafficResetIntervalDays, node.TrafficResetAt, node.TrafficResetAnchorAt, node.CreatedAt, now) {
		return 0
	}
	switch mode {
	case TrafficResetModeCalendarMonth:
		next := time.Date(today.Year(), today.Month()+1, 1, 0, 0, 0, 0, today.Location())
		d := localDateDiffDays(today, next)
		if d < 0 {
			return 0
		}
		return d
	case TrafficResetModeFixedDay:
		day := NormalizeNodeTrafficResetDay(node.ResetDay)
		if day <= 0 {
			return -1
		}
		targetThisMonth := day
		if last := lastDayOfMonth(today); targetThisMonth > last {
			targetThisMonth = last
		}
		candidate := time.Date(today.Year(), today.Month(), targetThisMonth, 0, 0, 0, 0, today.Location())
		if !candidate.After(today) {
			nextMonth := time.Date(today.Year(), today.Month()+1, 1, 0, 0, 0, 0, today.Location())
			targetNext := day
			if last := lastDayOfMonth(nextMonth); targetNext > last {
				targetNext = last
			}
			candidate = time.Date(nextMonth.Year(), nextMonth.Month(), targetNext, 0, 0, 0, 0, today.Location())
		}
		return max(0, localDateDiffDays(today, candidate))
	case TrafficResetModeIntervalDays:
		interval := NormalizeTrafficResetIntervalDays(node.TrafficResetIntervalDays)
		anchor := ResolveTrafficResetAnchor(node.TrafficResetAnchorAt, node.CreatedAt, now)
		if today.Before(anchor) {
			return localDateDiffDays(today, anchor) + interval
		}
		elapsed := localDateDiffDays(anchor, today)
		rem := interval - (elapsed % interval)
		if rem <= 0 {
			rem = interval
		}
		return rem
	default:
		return -1
	}
}

func buildForwardCandidate(r database.PortForward, entry database.NodePool, obs forwardObservation, now time.Time) ForwardCandidate {
	weight := r.Weight
	if weight < 1 {
		weight = 1
	}
	c := ForwardCandidate{
		RouteID:        r.ID,
		EntryUUID:      r.EntryUUID,
		EntryName:      entry.Name,
		EntryIP:        strings.TrimSpace(entry.IPV4),
		EntryPort:      r.EntryPort,
		Mode:           r.Mode,
		Priority:       r.Priority,
		Weight:         weight,
		Healthy:        obs.fresh(now),
		LatencyMs:      obs.latencyMs,
		ActiveConns:    obs.activeConns,
		DaysUntilReset: DaysUntilTrafficReset(entry, now),
	}
	if entry.TrafficLimit > 0 {
		used := ComputeTrafficUsedByLimitType(entry.TrafficUp, entry.TrafficDown, entry.TrafficLimitType)
		if used < 0 {
			used = 0
		}
		rem := entry.TrafficLimit - used
		if rem < 0 {
			rem = 0
		}
		c.HasTrafficLimit = true
		c.TrafficLimit = entry.TrafficLimit
		c.TrafficUsed = used
		c.TrafficRemaining = rem
		c.UsedPercent = (float64(used) / float64(entry.TrafficLimit)) * 100.0
	}
	return c
}

func (c ForwardCandidate) exhausted() bool {
	return c.HasTrafficLimit && c.TrafficRemaining <= 0
}

func cmpPriorityTieBreak(a, b ForwardCandidate) bool {
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	return a.RouteID < b.RouteID
}

// SortForwardCandidates returns a sorted copy of healthy candidates according to group strategy.
func SortForwardCandidates(group database.ForwardGroup, candidates []ForwardCandidate) []ForwardCandidate {
	healthy := make([]ForwardCandidate, 0, len(candidates))
	for _, c := range candidates {
		if c.Healthy && c.EntryIP != "" {
			healthy = append(healthy, c)
		}
	}
	strategy, _ := NormalizeForwardStrategy(group.Strategy)
	relayPct := float64(group.QuotaRelayPercent)
	if relayPct <= 0 || relayPct > 100 {
		relayPct = 80
	}

	sort.SliceStable(healthy, func(i, j int) bool {
		a, b := healthy[i], healthy[j]
		if (strategy == ForwardStrategyRemainingTraffic || strategy == ForwardStrategyResetCycle) && a.exhausted() != b.exhausted() {
			return !a.exhausted()
		}
		switch strategy {
		case ForwardStrategyLowestLatency:
			la, lb := a.LatencyMs, b.LatencyMs
			if la <= 0 {
				la = math.MaxInt64
			}
			if lb <= 0 {
				lb = math.MaxInt64
			}
			if la != lb {
				return la < lb
			}
			return cmpPriorityTieBreak(a, b)
		case ForwardStrategyRemainingTraffic:
			// Nodes with known traffic quota rank ahead of unknown/unlimited fallback nodes
			// so finite quotas are utilized intentionally; among known quotas, highest remaining wins.
			if a.HasTrafficLimit != b.HasTrafficLimit {
				return a.HasTrafficLimit
			}
			if a.HasTrafficLimit && a.TrafficRemaining != b.TrafficRemaining {
				return a.TrafficRemaining > b.TrafficRemaining
			}
			return cmpPriorityTieBreak(a, b)
		case ForwardStrategyResetCycle:
			// Prefer nodes that have a known reset cycle AND remaining quota, earliest reset first.
			aHasCycle := a.DaysUntilReset >= 0 && (!a.HasTrafficLimit || a.TrafficRemaining > 0)
			bHasCycle := b.DaysUntilReset >= 0 && (!b.HasTrafficLimit || b.TrafficRemaining > 0)
			if aHasCycle != bHasCycle {
				return aHasCycle
			}
			if aHasCycle && a.DaysUntilReset != b.DaysUntilReset {
				return a.DaysUntilReset < b.DaysUntilReset
			}
			if a.HasTrafficLimit != b.HasTrafficLimit {
				return a.HasTrafficLimit
			}
			if a.HasTrafficLimit && a.TrafficRemaining != b.TrafficRemaining {
				return a.TrafficRemaining > b.TrafficRemaining
			}
			return cmpPriorityTieBreak(a, b)
		case ForwardStrategyQuotaRelay:
			aUnder := !a.HasTrafficLimit || a.UsedPercent < relayPct
			bUnder := !b.HasTrafficLimit || b.UsedPercent < relayPct
			if aUnder != bUnder {
				return aUnder
			}
			// Known quota below relay threshold comes before unknown/unlimited fallback nodes.
			if aUnder && a.HasTrafficLimit != b.HasTrafficLimit {
				return a.HasTrafficLimit
			}
			if !aUnder && a.UsedPercent != b.UsedPercent {
				return a.UsedPercent < b.UsedPercent
			}
			return cmpPriorityTieBreak(a, b)
		case ForwardStrategyLeastConn:
			if a.ActiveConns != b.ActiveConns {
				return a.ActiveConns < b.ActiveConns
			}
			return cmpPriorityTieBreak(a, b)
		case ForwardStrategyWeighted:
			if a.Weight != b.Weight {
				return a.Weight > b.Weight
			}
			return cmpPriorityTieBreak(a, b)
		default: // failover, round_robin
			return cmpPriorityTieBreak(a, b)
		}
	})
	return healthy
}

// ChooseForwardCandidate picks the next active entry route for a ForwardGroup,
// honoring failure immediacy, switchback settings, latency hysteresis, and cooldowns.
func ChooseForwardCandidate(group database.ForwardGroup, candidates []ForwardCandidate, now time.Time, rrCursor int) (ForwardDecision, int) {
	sorted := SortForwardCandidates(group, candidates)
	if len(sorted) == 0 {
		return ForwardDecision{Reason: "组内所有前置线路均不可用"}, rrCursor
	}

	strategy, _ := NormalizeForwardStrategy(group.Strategy)
	cooldown := time.Duration(group.CooldownSec) * time.Second
	if cooldown < 10*time.Second {
		cooldown = 120 * time.Second
	}
	inCooldown := group.LastSwitchAt != nil && !group.LastSwitchAt.IsZero() && now.Sub(*group.LastSwitchAt) < cooldown

	var current *ForwardCandidate
	for i := range sorted {
		if sorted[i].RouteID == group.ActiveRouteID {
			c := sorted[i]
			current = &c
			break
		}
	}

	// Hard failover / initial selection: always switch immediately, bypassing cooldown.
	if current == nil {
		chosen := sorted[0]
		if strategy == ForwardStrategyRoundRobin || strategy == ForwardStrategyWeighted {
			chosen, rrCursor = pickRotationCandidate(sorted, strategy, rrCursor)
		}
		reason := fmt.Sprintf("初始化选择 %s (%s)", chosen.EntryName, chosen.EntryIP)
		if group.ActiveRouteID != "" {
			reason = fmt.Sprintf("故障转移至 %s (%s)", chosen.EntryName, chosen.EntryIP)
		}
		return ForwardDecision{Selected: &chosen, Switched: true, Reason: reason}, rrCursor
	}

	if (strategy == ForwardStrategyRemainingTraffic || strategy == ForwardStrategyResetCycle) && current.exhausted() && !sorted[0].exhausted() {
		best := sorted[0]
		return ForwardDecision{Selected: &best, Switched: true, Reason: fmt.Sprintf("当前前置额度已用尽，切换至 %s", best.EntryName)}, rrCursor
	}
	switch strategy {
	case ForwardStrategyFailover:
		top := sorted[0]
		if top.RouteID == current.RouteID {
			return ForwardDecision{Selected: current}, rrCursor
		}
		if !group.Switchback {
			return ForwardDecision{Selected: current}, rrCursor
		}
		if inCooldown {
			return ForwardDecision{Selected: current}, rrCursor
		}
		return ForwardDecision{
			Selected: &top,
			Switched: true,
			Reason:   fmt.Sprintf("主前置恢复，回切至 %s (%s)", top.EntryName, top.EntryIP),
		}, rrCursor

	case ForwardStrategyLowestLatency:
		best := sorted[0]
		if best.RouteID == current.RouteID || inCooldown {
			return ForwardDecision{Selected: current}, rrCursor
		}
		// Require meaningful latency improvement (>= 15ms and >= 15%) to avoid flapping.
		if current.LatencyMs > 0 && best.LatencyMs > 0 {
			diff := current.LatencyMs - best.LatencyMs
			if diff < 15 || float64(diff)/float64(current.LatencyMs) < 0.15 {
				return ForwardDecision{Selected: current}, rrCursor
			}
		}
		return ForwardDecision{
			Selected: &best,
			Switched: true,
			Reason:   fmt.Sprintf("最低延迟切换至 %s (%dms → %dms)", best.EntryName, current.LatencyMs, best.LatencyMs),
		}, rrCursor

	case ForwardStrategyRemainingTraffic:
		best := sorted[0]
		if best.RouteID == current.RouteID || inCooldown {
			return ForwardDecision{Selected: current}, rrCursor
		}
		// Require at least 5% of best's limit (or 1 GiB) margin to prevent constant ping-ponging.
		if current.HasTrafficLimit && best.HasTrafficLimit {
			margin := best.TrafficLimit / 20
			if margin < 1<<30 {
				margin = 1 << 30
			}
			if best.TrafficRemaining-current.TrafficRemaining < margin {
				return ForwardDecision{Selected: current}, rrCursor
			}
		}
		return ForwardDecision{
			Selected: &best,
			Switched: true,
			Reason:   fmt.Sprintf("按剩余流量切换至 %s (%s)", best.EntryName, best.EntryIP),
		}, rrCursor

	case ForwardStrategyResetCycle:
		best := sorted[0]
		if best.RouteID == current.RouteID || inCooldown {
			return ForwardDecision{Selected: current}, rrCursor
		}
		reason := fmt.Sprintf("按重置周期切换至 %s", best.EntryName)
		if best.DaysUntilReset >= 0 {
			reason += fmt.Sprintf("（距重置 %d 天）", best.DaysUntilReset)
		}
		return ForwardDecision{Selected: &best, Switched: true, Reason: reason}, rrCursor

	case ForwardStrategyQuotaRelay:
		relayPct := float64(group.QuotaRelayPercent)
		if relayPct <= 0 || relayPct > 100 {
			relayPct = 80
		}
		best := sorted[0]
		if best.RouteID == current.RouteID {
			return ForwardDecision{Selected: current}, rrCursor
		}
		currentOverRelay := current.HasTrafficLimit && current.UsedPercent >= relayPct
		// Relay immediately to a route with quota. If every route is above the
		// threshold, small changes in usage must respect the switch cooldown.
		if currentOverRelay {
			if inCooldown && best.HasTrafficLimit && best.UsedPercent >= relayPct {
				return ForwardDecision{Selected: current}, rrCursor
			}
			return ForwardDecision{
				Selected: &best,
				Switched: true,
				Reason:   fmt.Sprintf("额度接力：%s 已用 %.0f%%，切换至 %s", current.EntryName, current.UsedPercent, best.EntryName),
			}, rrCursor
		}
		if group.Switchback && !inCooldown {
			return ForwardDecision{
				Selected: &best,
				Switched: true,
				Reason:   fmt.Sprintf("高优先级前置 %s 额度可用，回切", best.EntryName),
			}, rrCursor
		}
		return ForwardDecision{Selected: current}, rrCursor

	case ForwardStrategyLeastConn:
		best := sorted[0]
		if best.RouteID == current.RouteID || inCooldown {
			return ForwardDecision{Selected: current}, rrCursor
		}
		if current.ActiveConns-best.ActiveConns < 2 {
			return ForwardDecision{Selected: current}, rrCursor
		}
		return ForwardDecision{
			Selected: &best,
			Switched: true,
			Reason:   fmt.Sprintf("最少连接切换至 %s（%d → %d 连接）", best.EntryName, current.ActiveConns, best.ActiveConns),
		}, rrCursor

	case ForwardStrategyRoundRobin, ForwardStrategyWeighted:
		if len(sorted) <= 1 || inCooldown {
			return ForwardDecision{Selected: current}, rrCursor
		}
		next, nextCursor := pickRotationCandidate(sorted, strategy, rrCursor)
		if next.RouteID == current.RouteID {
			return ForwardDecision{Selected: current, SlotAdvanced: true}, nextCursor
		}
		label := "轮询"
		if strategy == ForwardStrategyWeighted {
			label = "加权轮换"
		}
		return ForwardDecision{
			Selected:     &next,
			Switched:     true,
			SlotAdvanced: true,
			Reason:       fmt.Sprintf("%s切换至 %s (%s)", label, next.EntryName, next.EntryIP),
		}, nextCursor
	}
	return ForwardDecision{Selected: current}, rrCursor
}

func pickRotationCandidate(sorted []ForwardCandidate, strategy string, cursor int) (ForwardCandidate, int) {
	if strategy == ForwardStrategyWeighted {
		var expanded []ForwardCandidate
		for _, c := range sorted {
			w := c.Weight
			if w < 1 {
				w = 1
			}
			if w > 20 {
				w = 20
			}
			for k := 0; k < w; k++ {
				expanded = append(expanded, c)
			}
		}
		if len(expanded) > 0 {
			idx := cursor % len(expanded)
			return expanded[idx], (idx + 1) % len(expanded)
		}
	}
	idx := cursor % len(sorted)
	return sorted[idx], (idx + 1) % len(sorted)
}
