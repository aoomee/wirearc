//go:build auditv122

package wgrelay

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Model one owned interface and a healthy handshake per test agent.
type auditKernel struct{ iface, alias, peer string }

func (k *auditKernel) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case cmd == "ip -j -d link show" && k.iface != "":
		return []byte(fmt.Sprintf(`[{"ifname":%q,"alias":%q,"linkinfo":{"info_kind":"wireguard"}}]`, k.iface, k.alias)), nil
	case strings.HasPrefix(cmd, "ip -j"):
		return []byte("[]"), nil
	case strings.HasPrefix(cmd, "ip link set dev ") && len(args) == 6 && args[4] == "alias":
		k.iface, k.alias = args[3], args[5]
	case strings.HasPrefix(cmd, "ip link delete dev "):
		k.iface = ""
	case strings.HasPrefix(cmd, "wg set "):
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "peer" {
				k.peer = args[i+1]
			}
		}
	case strings.HasSuffix(cmd, " latest-handshakes"):
		return []byte(fmt.Sprintf("%s %d\n", k.peer, time.Now().Unix())), nil
	}
	return nil, nil
}

// Keep the production proxy and lease, but use loopback and a local echo target.
func AuditManager(dir string) *Manager {
	m := newManager(dir, &auditKernel{})
	m.listen = func(_, addr string) (net.Listener, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return net.Listen("tcp4", "127.0.0.1:"+port)
	}
	m.dial = func(context.Context, string, string, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { defer s.Close(); _, _ = io.Copy(s, s) }()
		return c, nil
	}
	return m
}
func AuditReopen(m *Manager) (*Manager, error) {
	if err := m.Close(); err != nil {
		return nil, err
	}
	n := AuditManager(m.dir)
	if err := n.load(); err != nil {
		return nil, err
	}
	return n, n.restore()
}
