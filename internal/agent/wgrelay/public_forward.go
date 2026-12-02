package wgrelay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
)

// PublicForwards is owned by the runtime command lock. Every listener has one
// immutable destination and the same controller lease as a WG entry listener.
type PublicForwards struct{ routes map[string]publicRoute }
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
	if remove {
		if exists {
			_ = route.proxy.close()
			delete(f.routes, p.PairID)
		}
		status.Phase = "removed"
		return status, nil
	}
	ip, err := netip.ParseAddr(p.PeerEndpoint)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || p.TargetPort < 1 || p.TargetPort > 65535 || p.EntryPort < 1 || p.EntryPort > 65535 {
		return Status{}, errors.New("invalid public TCP forwarding destination or port")
	}
	if exists && route.config != p {
		return Status{}, ErrRevisionConflict
	}
	dest := net.JoinHostPort(ip.String(), strconv.Itoa(p.TargetPort))
	dial := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp4", dest) }
	conn, err := dial(ctx)
	if err != nil {
		return Status{}, ErrProbeTimeout
	}
	_ = conn.Close()
	if !exists || !route.proxy.renew() {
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
	return status, nil
}

func (f *PublicForwards) Close() {
	for id, r := range f.routes {
		_ = r.proxy.close()
		delete(f.routes, id)
	}
}
