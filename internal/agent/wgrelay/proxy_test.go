package wgrelay

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestProxyHalfCloseAndShutdown(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	done := make(chan error, 1)
	go func() {
		c, e := backend.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		b, e := io.ReadAll(c)
		if e == nil {
			_, e = c.Write(append([]byte("reply:"), b...))
		}
		done <- e
	}()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := startProxy(listener, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", backend.Addr().String())
	})
	defer p.close()
	c, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err = c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "reply:hello" {
		t.Fatal(string(b))
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !p.renew() {
		t.Fatal("live proxy failed renewal")
	}
	if err = p.close(); err != nil {
		t.Fatal(err)
	}
	if p.renew() {
		t.Fatal("closed proxy renewed")
	}
}

func TestProxyLeaseClosesListener(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := startProxy(listener, func(context.Context) (net.Conn, error) { return nil, context.Canceled })
	defer p.close()
	p.mu.Lock()
	p.lease.Reset(10 * time.Millisecond)
	p.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lease did not close relay")
		}
		time.Sleep(time.Millisecond)
	}
	if p.renew() {
		t.Fatal("expired lease reopened")
	}
}

// In-memory endpoints let synctest advance both the idle and control timers.
type pipeListener chan net.Conn

func (l pipeListener) Accept() (net.Conn, error) {
	c, ok := <-l
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l pipeListener) Close() error   { close(l); return nil }
func (l pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func newPipeProxy() (*proxy, net.Conn, net.Conn) {
	listener := make(pipeListener, 1)
	client, entry := net.Pipe()
	upstream, server := net.Pipe()

	listener <- entry
	p := startProxy(listener, func(context.Context) (net.Conn, error) { return upstream, nil })

	synctest.Wait()
	return p, client, server
}

func TestProxySessionTimeout(t *testing.T) {
	for _, direction := range []string{"upload", "download"} {
		t.Run(direction, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, client, server := newPipeProxy()
				defer client.Close()
				defer server.Close()
				defer p.close()
				src, dst := client, server
				if direction == "download" {
					src, dst = server, client
				}
				minute := func() {
					t.Helper()
					time.Sleep(time.Minute)
					synctest.Wait()
					if !p.renew() {
						t.Fatal("listener lease expired")
					}
				}
				// One-way traffic must keep both halves alive beyond the former absolute limit.
				for i := 0; i < 35; i++ {
					minute()
					if _, err := src.Write([]byte{42}); err != nil {
						t.Fatalf("minute %d: %v", i+1, err)
					}
					var b [1]byte
					if _, err := io.ReadFull(dst, b[:]); err != nil || b[0] != 42 {
						t.Fatalf("minute %d: %v, data %v", i+1, err, b)
					}
					synctest.Wait()
				}
				for i := 0; i < 29; i++ {
					minute()
				}
				if p.activeCount() != 1 {
					t.Fatal("session closed before idle timeout")
				}
				minute()
				if p.activeCount() != 0 {
					t.Fatal("idle session survived despite 30 minutes of inactivity")
				}
			})
		})
	}
}

func TestProxyTrafficCannotExtendLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, client, server := newPipeProxy()
		defer client.Close()
		defer server.Close()
		defer p.close()
		time.Sleep(89 * time.Second)
		if _, err := client.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(server, b[:]); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if p.activeCount() != 0 || p.renew() {
			t.Fatal("session traffic kept an expired listener alive")
		}
	})
}

func TestProxyThroughput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, client, server := newPipeProxy()
		defer p.close()
		defer client.Close()
		defer server.Close()
		if p.throughput() != nil {
			t.Fatal("missing interval published as idle")
		}
		for _, pair := range [][2]net.Conn{{client, server}, {server, client}} {
			if _, err := pair[0].Write([]byte("test")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(pair[1], make([]byte, 4)); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		time.Sleep(2 * time.Second)
		got := p.throughput()
		if got == nil || *got != 32 || p.throughput() != got {
			t.Fatal("invalid bidirectional sample")
		}
		time.Sleep(time.Second)
		if *p.throughput() != 0 || *got != 32 {
			t.Fatal("bad idle or previous sample")
		}
	})
}
