package wgrelay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// PublicForwards is owned by the runtime command lock. Every listener has one
// immutable destination per revision, monotonic revision fencing, and the same
// controller lease as a WG entry listener.
type PublicForwards struct {
	routes     map[string]publicRoute
	removedRev map[string]uint64
}
type publicRoute struct {
	config Payload
	proxy  *proxy
}

func (f *PublicForwards) Apply(ctx context.Context, raw []byte, remove bool) (Status, error) {
	p, err := decodePayload(raw)
	if err != nil {
		return Status{}, err
	}
	if err = validateID(p); err != nil {
		return Status{}, err
	}
	status := Status{PairID: p.PairID, Revision: p.Revision}
	route, exists := f.routes[p.PairID]
	lastRemoved := f.removedRev[p.PairID]

	// Enforce monotonic revision fencing before touching any live listener or lease.
	if exists && p.Revision < route.config.Revision {
		return Status{}, ErrStaleRevision
	}
	if p.Revision < lastRemoved || (!remove && lastRemoved > 0 && p.Revision == lastRemoved) {
		return Status{}, ErrStaleRevision
	}

	if remove {
		if exists {
			_ = route.proxy.close()
			delete(f.routes, p.PairID)
		}
		if f.removedRev == nil {
			f.removedRev = make(map[string]uint64)
		}
		if p.Revision > f.removedRev[p.PairID] {
			f.removedRev[p.PairID] = p.Revision
		}
		status.Phase = "removed"
		return status, nil
	}

	ip, err := netip.ParseAddr(p.PeerEndpoint)
	if err != nil || !isPublicIPv4(ip) || p.TargetPort < 1 || p.TargetPort > 65535 || p.EntryPort < 1 || p.EntryPort > 65535 {
		return Status{}, errors.New("invalid public TCP forwarding destination or port")
	}
	if exists && p.Revision == route.config.Revision && route.config != p {
		return Status{}, ErrRevisionConflict
	}

	dest := net.JoinHostPort(ip.String(), strconv.Itoa(p.TargetPort))
	dial := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp4", dest) }
	probeStart := time.Now()
	conn, err := dial(ctx)
	if err != nil {
		return Status{}, ErrProbeTimeout
	}
	latencyMs := time.Since(probeStart).Milliseconds()
	if latencyMs < 1 {
		latencyMs = 1
	}
	_ = conn.Close()

	needStart := !exists
	if exists {
		if p.Revision > route.config.Revision && (route.config.EntryPort != p.EntryPort || route.config.PeerEndpoint != p.PeerEndpoint || route.config.TargetPort != p.TargetPort) {
			_ = route.proxy.close()
			delete(f.routes, p.PairID)
			needStart = true
		} else if !route.proxy.renew() {
			needStart = true
		} else if p.Revision > route.config.Revision {
			route.config = p
			f.routes[p.PairID] = route
		}
	}
	if needStart {
		listener, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(p.EntryPort)))
		if err != nil {
			return Status{}, errors.New("entry TCP port cannot be bound")
		}
		if f.routes == nil {
			f.routes = make(map[string]publicRoute)
		}
		f.routes[p.PairID] = publicRoute{p, startProxy(listener, dial)}
	}
	status.Phase = "active"
	status.ProxyListening = true
	status.TargetTCPVerified = true
	status.LatencyMs = latencyMs
	if cur, ok := f.routes[p.PairID]; ok && cur.proxy != nil {
		status.ActiveConns = cur.proxy.activeCount()
		status.ThroughputBPS = cur.proxy.throughput()
	}
	return status, nil
}

// HasLiveRoutes is called under the Agent command lock. Expired listeners
// can remain in the revision map until their next renewal or explicit stop.
func (f *PublicForwards) HasLiveRoutes() bool {
	for _, route := range f.routes {
		route.proxy.mu.Lock()
		active := !route.proxy.closed
		route.proxy.mu.Unlock()
		if active {
			return true
		}
	}
	return false
}

func (f *PublicForwards) Close() {
	for id, r := range f.routes {
		_ = r.proxy.close()
		delete(f.routes, id)
	}
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	reservedPrefix  = netip.MustParsePrefix("240.0.0.0/4")
)

func isPublicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if cgnatPrefix.Contains(ip) || benchmarkPrefix.Contains(ip) || reservedPrefix.Contains(ip) {
		return false
	}
	return true
}
