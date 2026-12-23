package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"wirearc/internal/agent/singbox"
	"wirearc/internal/agent/wgrelay"
)

type wgLeaseTimer interface {
	Stop() bool
}

type wgRelayManager interface {
	Execute(ctx context.Context, action string, raw json.RawMessage) (json.RawMessage, error)
	RouteTarget(pairID string, revision uint64) (string, string, int, error)
	Close() error
}

type wgV2Request struct {
	PairID                string `json:"pair_id"`
	Revision              uint64 `json:"revision"`
	Method                string `json:"method,omitempty"`
	Password              string `json:"password,omitempty"`
	Port                  int    `json:"port,omitempty"`
	SSDigest              string `json:"ss_digest,omitempty"`
	ExpectedRealityDigest string `json:"expected_reality_digest,omitempty"`
}

func decodeWGV2(raw json.RawMessage) (wgV2Request, error) {
	var p wgV2Request
	if len(raw) > 8192 {
		return p, errors.New("invalid WG payload")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return p, errors.New("invalid WG payload")
	}
	id, e := hex.DecodeString(p.PairID)
	if e != nil || len(id) < 8 || len(id) > 16 || hex.EncodeToString(id) != p.PairID || p.Revision == 0 {
		return p, errors.New("invalid WG identity")
	}
	return p, nil
}

const wgRouteLeaseDuration = 90 * time.Second

func (rt *Runtime) nowTime() time.Time {
	if rt.nowFn != nil {
		return rt.nowFn()
	}
	return time.Now()
}

func (rt *Runtime) scheduleLease(d time.Duration, fn func()) wgLeaseTimer {
	if rt.afterFunc != nil {
		return rt.afterFunc(d, fn)
	}
	return time.AfterFunc(d, fn)
}

// Lease fields and route commits are serialized by wgRouteMu, independent of commandMu.
func (rt *Runtime) stopWGRouteLease() {
	rt.wgLeaseDeadline = time.Time{}
	rt.wgLeaseGeneration++
	if rt.wgRouteLease != nil {
		rt.wgRouteLease.Stop()
		rt.wgRouteLease = nil
	}
}

func (rt *Runtime) renewWGRouteLease() {
	rt.stopWGRouteLease()
	generation := rt.wgLeaseGeneration
	rt.wgLeaseDeadline = rt.nowTime().Add(wgRouteLeaseDuration)
	rt.wgRouteLease = rt.scheduleLease(wgRouteLeaseDuration, func() {
		rt.wgRouteMu.Lock()
		defer rt.wgRouteMu.Unlock()
		if generation != rt.wgLeaseGeneration {
			return
		}
		rt.stopWGRouteLease() // invalidate verification that started before expiry
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if rt.singboxMgr != nil {
			if err := rt.singboxMgr.FenceWGRoute(ctx); err != nil {
				_ = rt.singboxMgr.Stop()
			}
		}
	})
}

func validateWGV2Transition(current *singbox.WGRoute, pairID string, revision uint64, targetMode string) error {
	if current == nil {
		return nil
	}
	if pairID == current.PairID {
		if revision < current.Revision {
			return fmt.Errorf("%w: stale WG route revision", singbox.ErrWGRouteStale)
		}
		if revision == current.Revision && current.Mode == "direct" && targetMode != "direct" {
			return fmt.Errorf("%w: WG direct tombstone fences this revision", singbox.ErrWGRouteStale)
		}
		return nil
	}
	if current.Mode != "direct" || targetMode != "blocked" {
		return fmt.Errorf("%w: WG route pair mismatch", singbox.ErrWGRouteStale)
	}
	return nil
}

// settleFailedWGRoute ensures that when a valid transition fails mid-flight, we
// either confirm the entry is already blocked/stopped before stopping the lease,
// or stop the managed sing-box process immediately so traffic cannot outlive the
// lease unprotected.
func (rt *Runtime) settleFailedWGRoute(cm *singbox.ConfigManager, pairID string, revision uint64) {
	if rt.singboxMgr == nil {
		return
	}
	if !rt.singboxMgr.Status().Running {
		rt.stopWGRouteLease()
		return
	}
	route, err := cm.GetWGRoute()
	if err == nil && route != nil && route.Mode == "blocked" && !cm.WGRouteAuthorized(pairID, revision) {
		rt.stopWGRouteLease()
		return
	}
	// Could not confirm entry is blocked: stop managed forwarding immediately.
	if err := rt.singboxMgr.Stop(); err == nil {
		rt.stopWGRouteLease()
	}
	// If Stop() also failed, keep any existing active lease timer intact!
}

// fenceAndStopWGRouteLease fences the WG route before disarming the lease timer.
// If FenceWGRoute fails (e.g., sing-box Stop timed out), fall back to
// settleFailedWGRoute so the active lease timer stays armed unless the child is
// confirmed stopped/blocked.
func (rt *Runtime) fenceAndStopWGRouteLease(ctx context.Context, cm *singbox.ConfigManager, pairID string, revision uint64) {
	if rt.singboxMgr == nil {
		rt.stopWGRouteLease()
		return
	}
	if err := rt.singboxMgr.FenceWGRoute(ctx); err == nil {
		rt.stopWGRouteLease()
		return
	}
	rt.settleFailedWGRoute(cm, pairID, revision)
}

// Called only over authenticated v2 transport under commandMu. Credentials never
// reach ordinary command logs; public replies contain only digests and status.
func (rt *Runtime) executeWGV2(ctx context.Context, cmd ServerCommand) (json.RawMessage, error) {
	p, err := decodeWGV2(cmd.Payload)
	if err != nil {
		return nil, err
	}
	rt.ensureSingboxManager()
	cm := rt.singboxMgr.GetConfigManager()
	status := wgrelay.Status{PairID: p.PairID, Revision: p.Revision, Role: "entry"}
	base := wgrelay.Payload{PairID: p.PairID, Revision: p.Revision}
	raw, _ := json.Marshal(base)
	switch cmd.Action {
	case "wg-v2-ss":
		if !rt.singboxMgr.Status().Running {
			// Treat a brief sing-box crash-restart window as retryable; persistent
			// failure still trips the panel's bounded health budget.
			return nil, fmt.Errorf("SS runtime is not running: %w", wgrelay.ErrProbeTimeout)
		}
		credentials, digest, e := cm.SSConfigCredentials()
		if e != nil {
			return nil, e
		}
		return json.Marshal(struct {
			Method   string `json:"method"`
			Password string `json:"password"`
			Port     int    `json:"port"`
			Digest   string `json:"digest"`
		}{credentials.Method, credentials.Password, credentials.Port, digest})
	case "wg-v2-guard", "wg-v2-block":
		rt.wgRouteMu.Lock()
		defer rt.wgRouteMu.Unlock()
		route, e := cm.GetWGRoute()
		if e != nil {
			return nil, e
		}
		// Validate pair_id, revision, and transition BEFORE cancelling any active lease.
		if err = validateWGV2Transition(route, p.PairID, p.Revision, "blocked"); err != nil {
			return nil, err
		}
		next := singbox.WGRoute{PairID: p.PairID, Revision: p.Revision, Mode: "blocked"}
		if route != nil && route.PairID == p.PairID && route.Revision == p.Revision {
			next = *route
			next.Revision = p.Revision
			next.Mode = "blocked"
		}
		// Same-revision repeat when already blocked and unauthorized is idempotent.
		if route != nil && route.PairID == p.PairID && route.Revision == p.Revision && route.Mode == "blocked" && !cm.WGRouteAuthorized(p.PairID, p.Revision) {
			rt.stopWGRouteLease()
		} else {
			if err = rt.singboxMgr.ApplyWGRoute(ctx, next); err != nil {
				if !errors.Is(err, singbox.ErrWGRouteStale) {
					rt.settleFailedWGRoute(cm, p.PairID, p.Revision)
				}
				return nil, err
			}
			rt.stopWGRouteLease()
		}
		status.Phase = "blocked"
		if cmd.Action == "wg-v2-guard" {
			status.Phase = "guarded"
		}
		status.SourceDigest = cm.RealityConfigDigest()
	case "wg-v2-direct":
		route, e := cm.GetWGRoute()
		if e != nil {
			return nil, e
		}
		// Validate pair_id, revision, and transition BEFORE touching the active lease.
		if err = validateWGV2Transition(route, p.PairID, p.Revision, "direct"); err != nil {
			return nil, err
		}
		if err := rt.ensureWGManager(); err != nil {
			return nil, err
		}
		b, e := rt.wgManager.Execute(ctx, "wg-status", raw)
		if e != nil {
			return nil, e
		}
		var s wgrelay.Status
		if json.Unmarshal(b, &s) != nil || s.Phase != "removed" || s.Revision != p.Revision {
			return nil, errors.New("WG cleanup incomplete")
		}
		rt.wgRouteMu.Lock()
		defer rt.wgRouteMu.Unlock()
		// Re-read route under wgRouteMu to avoid TOCTOU with concurrent lease-expiry fencing.
		route, e = cm.GetWGRoute()
		if e != nil {
			return nil, e
		}
		if err = validateWGV2Transition(route, p.PairID, p.Revision, "direct"); err != nil {
			return nil, err
		}
		// Idempotent repeat when already in direct mode at the same revision.
		if route != nil && route.PairID == p.PairID && route.Revision == p.Revision && route.Mode == "direct" {
			rt.stopWGRouteLease()
		} else {
			if err = rt.singboxMgr.ApplyWGRoute(ctx, singbox.WGRoute{PairID: p.PairID, Revision: p.Revision, Mode: "direct"}); err != nil {
				if !errors.Is(err, singbox.ErrWGRouteStale) {
					rt.settleFailedWGRoute(cm, p.PairID, p.Revision)
				}
				return nil, err
			}
			rt.stopWGRouteLease()
		}
		status.Phase = "direct"
	case "wg-v2-route", "wg-v2-status":
		if err := rt.ensureWGManager(); err != nil {
			return nil, err
		}
		rt.wgRouteMu.Lock()
		defer rt.wgRouteMu.Unlock()
		route, e := cm.GetWGRoute()
		if e != nil {
			return nil, e
		}
		if route == nil || route.PairID != p.PairID || route.Revision != p.Revision {
			return nil, errors.New("missing matching REALITY guard")
		}
		if cmd.Action == "wg-v2-status" {
			if route.Mode != "active" {
				return nil, errors.New("WG REALITY route inactive")
			}
			if route.SourceDigest != cm.RealityConfigDigest() {
				rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
				return nil, errors.New("WG route lease or dependency invalid")
			}
			if !rt.nowTime().Before(rt.wgLeaseDeadline) || !cm.WGRouteAuthorized(p.PairID, p.Revision) {
				rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
				return nil, fmt.Errorf("WG route lease or dependency invalid: %w", wgrelay.ErrLeaseInvalid)
			}
			if !rt.singboxMgr.Status().Running {
				// Do not renew lease while sing-box is briefly restarting; let bounded
				// retries wait for crash-recovery, while the existing lease timer still
				// fences if recovery does not succeed before expiry.
				return nil, fmt.Errorf("entry sing-box restarting: %w", wgrelay.ErrProbeTimeout)
			}
		}
		if p.ExpectedRealityDigest != "" && cm.RealityConfigDigest() != p.ExpectedRealityDigest {
			rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
			return nil, errors.New("REALITY configuration changed")
		}
		// A probe can outlive the remaining lease. Expiry may revoke the
		// route while we wait. Never let the delayed result reauthorize it.
		generation := rt.wgLeaseGeneration
		var device, server string
		var port int
		func() {
			rt.wgRouteMu.Unlock()
			defer rt.wgRouteMu.Lock()
			_, err = rt.wgManager.Execute(ctx, "wg-verify", raw)
			if err == nil {
				device, server, port, e = rt.wgManager.RouteTarget(p.PairID, p.Revision)
			}
		}()
		if generation != rt.wgLeaseGeneration {
			return nil, errors.New("WG lease changed during verification")
		}
		if route.Mode == "active" && !rt.nowTime().Before(rt.wgLeaseDeadline) {
			rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
			return nil, errors.New("WG lease expired during verification")
		}
		if err != nil {
			// Periodic status probes may fail transiently; keep the current lease
			// (which expires on its own) and let the panel decide after retries.
			if cmd.Action == "wg-v2-route" || !errors.Is(err, wgrelay.ErrProbeTimeout) {
				rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
			}
			return nil, err
		}
		if e != nil {
			rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
			return nil, e
		}
		if cmd.Action == "wg-v2-route" {
			if p.Port != port || p.SSDigest == "" || p.ExpectedRealityDigest == "" {
				rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
				return nil, errors.New("SS or REALITY dependency mismatch")
			}
			next := singbox.WGRoute{PairID: p.PairID, Revision: p.Revision, Mode: "active", Interface: device, Server: server, Port: port, Method: p.Method, Password: p.Password, SourceDigest: p.ExpectedRealityDigest}
			// Idempotent repeat of same-revision active route when already authorized and running.
			if route.Mode == "active" && *route == next && cm.WGRouteAuthorized(p.PairID, p.Revision) && rt.singboxMgr.Status().Running {
				// Simply renew lease below without disrupting live sing-box connections.
			} else if err = rt.singboxMgr.ApplyWGRoute(ctx, next); err != nil {
				if !errors.Is(err, singbox.ErrWGRouteStale) {
					rt.settleFailedWGRoute(cm, p.PairID, p.Revision)
				}
				return nil, err
			}
		} else if !cm.WGRouteAuthorized(p.PairID, p.Revision) || !rt.nowTime().Before(rt.wgLeaseDeadline) || route.Interface != device || route.Server != server || route.Port != port || route.SourceDigest != cm.RealityConfigDigest() {
			rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
			return nil, errors.New("active route dependency changed")
		}
		// Verification drops wgRouteMu. A successful remote probe says nothing
		// about the local child still being alive when we renew the lease.
		if !rt.singboxMgr.Status().Running {
			if cmd.Action == "wg-v2-route" {
				rt.fenceAndStopWGRouteLease(ctx, cm, p.PairID, p.Revision)
			}
			return nil, fmt.Errorf("entry sing-box stopped during verification: %w", wgrelay.ErrProbeTimeout)
		}
		rt.renewWGRouteLease()
		status.Phase = "active"
		status.RouteActive = true
		status.TargetTCPVerified = true
		status.Interface = device
		status.SourceDigest = cm.RealityConfigDigest()
	default:
		return nil, errors.New("unknown v2 command")
	}
	return json.Marshal(status)
}
