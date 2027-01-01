package wgrelay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const maxSessions = 128
const sessionIdleTimeout = 30 * time.Minute

type dialFunc func(context.Context, string, string, string) (net.Conn, error)

type proxy struct {
	listener    net.Listener
	cancel      context.CancelFunc
	mu          sync.Mutex
	sessions    map[net.Conn]struct{}
	activeConns atomic.Int64
	transferred atomic.Uint64
	sampledAt   time.Time
	lastBPS     *float64
	closed      bool
	lease       *time.Timer
	wg          sync.WaitGroup
}

func startProxy(listener net.Listener, dial func(context.Context) (net.Conn, error)) *proxy {
	ctx, cancel := context.WithCancel(context.Background())
	p := &proxy{sampledAt: time.Now(), listener: listener, cancel: cancel, sessions: make(map[net.Conn]struct{})}
	// A disconnected/revoked controller must not leave an untracked public relay.
	p.lease = time.AfterFunc(90*time.Second, func() { _ = p.close() })
	slots := make(chan struct{}, maxSessions)
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				_ = client.Close()
				continue
			}
			if !p.track(client) {
				<-slots
				_ = client.Close()
				return
			}
			p.wg.Add(1)
			p.activeConns.Add(1)
			go func() {
				defer p.wg.Done()
				defer p.activeConns.Add(-1)
				defer func() { <-slots }()
				defer p.release(client)
				dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
				upstream, err := dial(dctx)
				dcancel()
				if err != nil {
					return
				}
				if !p.track(upstream) {
					_ = upstream.Close()
					return
				}
				defer p.release(upstream)
				// A one-way transfer keeps the whole session alive. This timer
				// is independent of the controller lease and cannot renew it.
				idle := time.AfterFunc(sessionIdleTimeout, func() {
					_ = client.Close()
					_ = upstream.Close()
				})
				defer idle.Stop()
				done := make(chan struct{})
				go func() { p.copyHalf(upstream, client, idle); close(done) }()
				p.copyHalf(client, upstream, idle)
				<-done
			}()
		}
	}()
	return p
}
func (p *proxy) activeCount() int64 {
	if p == nil {
		return 0
	}
	return p.activeConns.Load()
}

// Snapshot both TCP directions. Verify and activate may arrive back to back.
// Never renew a lease or mistake the first sample for an idle listener.
func (p *proxy) throughput() *float64 {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	now := time.Now()
	if span := now.Sub(p.sampledAt); span >= time.Second {
		bps := float64(p.transferred.Swap(0)) * 8 / span.Seconds()
		p.lastBPS = &bps
		p.sampledAt = now
	}
	return p.lastBPS
}

func (p *proxy) renew() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if p.lease != nil {
		p.lease.Reset(90 * time.Second)
	}
	return true
}

type activityWriter struct {
	dst         io.Writer
	transferred *atomic.Uint64
	idle        *time.Timer
}

func (w activityWriter) Write(b []byte) (int, error) {
	n, err := w.dst.Write(b)
	if n > 0 {
		w.transferred.Add(uint64(n))
		w.idle.Reset(sessionIdleTimeout)
	}
	return n, err
}

func (p *proxy) copyHalf(dst, src net.Conn, idle *time.Timer) {
	_, err := io.Copy(activityWriter{dst, &p.transferred, idle}, src)
	if err != nil {
		_ = dst.Close()
		_ = src.Close()
		return
	}
	if c, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	} else {
		_ = dst.Close()
	}
}
func (p *proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.sessions[c] = struct{}{}
	return true
}
func (p *proxy) release(c net.Conn) { _ = c.Close(); p.mu.Lock(); delete(p.sessions, c); p.mu.Unlock() }
func (p *proxy) close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if p.lease != nil {
		p.lease.Stop()
	}
	p.cancel()
	err := p.listener.Close()
	for c := range p.sessions {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
