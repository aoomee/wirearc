//go:build linux

package wgrelay

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type kernelRequest struct {
	Action string
	Config Payload
}
type kernelReply struct {
	Status Status
	Error  string
}

// The worker runs in its own private network namespace. Stdin/Stdout carry the
// same actions that the bound control channel normally sends to the agent.
func TestForwardNamespaceWorker(t *testing.T) {
	if os.Getenv("WIREARC_FORWARD_WORKER") != "1" {
		t.Skip("worker subprocess")
	}
	m, err := New(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var public PublicForwards
	defer public.Close()
	if marker := os.Getenv("WIREARC_FORWARD_LANDING"); marker != "" {
		l, err := net.Listen("tcp4", "0.0.0.0:24443")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					// Distinguish identical echo servers behind different routes.
					if _, err := io.WriteString(c, marker+":"); err == nil {
						_, _ = io.Copy(c, c)
					}
				}()
			}
		}()
	}
	fmt.Fprintln(os.Stdout, "ready")
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for {
		var req kernelRequest
		if err := decoder.Decode(&req); err != nil {
			return
		}
		var reply kernelReply
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		raw, _ := json.Marshal(req.Config)
		if req.Action == "public" || req.Action == "stop" {
			reply.Status, err = public.Apply(ctx, raw, req.Action == "stop")
		} else {
			var data json.RawMessage
			data, err = m.Execute(ctx, req.Action, raw)
			if err == nil {
				err = json.Unmarshal(data, &reply.Status)
			}
		}
		cancel()
		if err != nil {
			reply.Error = err.Error()
		}
		if err := encoder.Encode(reply); err != nil {
			return
		}
	}
}

type forwardWorker struct {
	pid     string
	encoder *json.Encoder
	decoder *json.Decoder
}

func kernelRun(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v %s", name, args, err, out)
	}
}
func newForwardWorker(t *testing.T, index int, landing bool) forwardWorker {
	t.Helper()
	cmd := exec.Command("unshare", "-n", os.Args[0], "-test.run=^TestForwardNamespaceWorker$")
	cmd.Env = append(os.Environ(), "WIREARC_FORWARD_WORKER=1")
	if landing {
		cmd.Env = append(cmd.Env, "WIREARC_FORWARD_LANDING="+strconv.Itoa(index))
	}
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	buf := bufio.NewReader(out)
	s, err := buf.ReadString('\n')
	if err != nil || strings.TrimSpace(s) != "ready" {
		t.Fatalf("namespace worker startup: %q %v", s, err)
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	uplink := fmt.Sprintf("fweth%d", index)
	remote := fmt.Sprintf("fwpeer%d", index)
	kernelRun(t, "ip", "link", "add", uplink, "type", "veth", "peer", "name", remote)
	kernelRun(t, "ip", "link", "set", uplink, "master", "fwbr")
	kernelRun(t, "ip", "link", "set", uplink, "up")
	kernelRun(t, "ip", "link", "set", remote, "netns", pid)
	ns := func(args ...string) { kernelRun(t, "nsenter", append([]string{"-t", pid, "-n", "ip"}, args...)...) }
	ns("link", "set", "lo", "up")
	ns("address", "add", fmt.Sprintf("192.0.2.%d/24", index), "dev", remote)
	ns("link", "set", remote, "up")
	return forwardWorker{pid, json.NewEncoder(in), json.NewDecoder(buf)}
}
func (w forwardWorker) call(t *testing.T, action string, p Payload) Status {
	t.Helper()
	if err := w.encoder.Encode(kernelRequest{action, p}); err != nil {
		t.Fatal(err)
	}
	var reply kernelReply
	if err := w.decoder.Decode(&reply); err != nil || reply.Error != "" {
		t.Fatalf("%s: %s %v", action, reply.Error, err)
	}
	return reply.Status
}
func TestRealLinuxKernelWireGuardForwards(t *testing.T) {
	if os.Getenv("WIREARC_TEST_KERNEL_WG") != "1" {
		t.Skip("requires isolated Linux netns")
	}
	kernelRun(t, "ip", "link", "add", "fwbr", "type", "bridge")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "delete", "fwbr").Run() })
	kernelRun(t, "ip", "address", "add", "192.0.2.1/24", "dev", "fwbr")
	kernelRun(t, "ip", "link", "set", "fwbr", "up")
	landing := newForwardWorker(t, 10, true)
	otherLanding := newForwardWorker(t, 13, true)
	frontA := newForwardWorker(t, 11, false)
	frontB := newForwardWorker(t, 12, false)
	setup := func(w, target forwardWorker, frontIP, index, port int) Payload {
		t.Helper()
		a := Payload{Topology: TransparentTopology, PairID: fmt.Sprintf("%032x", index), Revision: 1, Role: "entry", LocalAddress: fmt.Sprintf("10.210.%d.1/32", index), PeerAddress: fmt.Sprintf("10.210.%d.2/32", index), ListenPort: 36100 + index, EntryPort: port, TargetPort: 24443}
		b := a
		b.Role = "landing"
		b.LocalAddress, b.PeerAddress = a.PeerAddress, a.LocalAddress
		ka := w.call(t, "wg-prepare", a).PublicKey
		kb := target.call(t, "wg-prepare", b).PublicKey
		a.PeerPublicKey = kb
		a.PeerPort = b.ListenPort
		b.PeerPublicKey = ka
		b.PeerPort = a.ListenPort
		b.PeerEndpoint = fmt.Sprintf("192.0.2.%d", frontIP)
		w.call(t, "wg-configure", a)
		target.call(t, "wg-configure", b)
		ref := Payload{PairID: a.PairID, Revision: 1}
		w.call(t, "wg-verify", ref)
		if !w.call(t, "wg-activate", ref).ProxyListening {
			t.Fatal("front did not bind")
		}
		return ref
	}
	check := func(addr string, landingID int) {
		t.Helper()
		c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		const payload = "\x00\x01\xff transparent TCP"
		if _, err = c.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		want := strconv.Itoa(landingID) + ":" + payload
		buf := make([]byte, len(want))
		if _, err = io.ReadFull(c, buf); err != nil || string(buf) != want {
			t.Fatalf("TCP stream mismatch: %q %v", buf, err)
		}
	}
	a := setup(frontA, landing, 11, 11, 24444)
	setup(frontB, landing, 12, 12, 24444)
	setup(frontA, otherLanding, 11, 13, 24446)
	check("192.0.2.11:24444", 10)
	check("192.0.2.12:24444", 10)
	public := Payload{PairID: "aaaaaaaaaaaaaaaa", Revision: 1, EntryPort: 24445, TargetPort: 24443, PeerEndpoint: "192.0.2.10"}
	frontA.call(t, "public", public)
	public.PairID = "bbbbbbbbbbbbbbbb"
	public.EntryPort = 24447
	public.PeerEndpoint = "192.0.2.13"
	frontA.call(t, "public", public)
	check("192.0.2.11:24445", 10)
	check("192.0.2.11:24446", 13)
	check("192.0.2.11:24447", 13)
	a.Revision++
	frontA.call(t, "wg-remove", a)
	landing.call(t, "wg-remove", a)
	if c, err := net.DialTimeout("tcp4", "192.0.2.11:24444", time.Second); err == nil {
		c.Close()
		t.Fatal("removed listener still open")
	}
	check("192.0.2.12:24444", 10)
	check("192.0.2.11:24445", 10)
	check("192.0.2.11:24446", 13)
	check("192.0.2.11:24447", 13)
	// Sever only B's tunnel. Its public listener must never reach the same
	// landing's still-working public echo socket as an alternative.
	kernelRun(t, "nsenter", "-t", frontB.pid, "-n", "ip", "link", "set", interfaceName(fmt.Sprintf("%032x", 12)), "down")
	c, err := net.DialTimeout("tcp4", "192.0.2.12:24444", time.Second)
	if err == nil {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("x"))
		buf := make([]byte, 1)
		if _, e := c.Read(buf); e == nil {
			t.Fatal("broken WG route delivered data")
		}
	}
	check("192.0.2.11:24445", 10)
	check("192.0.2.11:24446", 13)
	check("192.0.2.11:24447", 13)
}
