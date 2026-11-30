package internet

import (
	"context"
	go_errors "errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
)

// familyDNS answers every name with its addresses.
type familyDNS struct{ ips []net.IP }

func (*familyDNS) Type() interface{} { return dns.ClientType() }
func (*familyDNS) Start() error      { return nil }
func (*familyDNS) Close() error      { return nil }
func (d *familyDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return d.ips, 600, nil
}

// refusingSystemDialer fails every dial, and keeps the addresses dialed.
type refusingSystemDialer struct {
	mu     sync.Mutex
	dialed []string
}

func (d *refusingSystemDialer) Dial(_ context.Context, _ net.Address, dest net.Destination, _ *SocketConfig) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dialed = append(d.dialed, dest.Address.String())
	return nil, fmt.Errorf("refused")
}

func (*refusingSystemDialer) DestIpAddress() net.IP { return nil }

// A pick is the first DialSystem's under its context: another under the
// same context (a dialerProxy's outbound, a lookup of ECH's) neither
// steers its name by it nor writes it, from whatever goroutine.
func TestFamilyPickIsTheFirstDialsAlone(t *testing.T) {
	v4, v6 := net.IP{192, 0, 2, 1}, net.ParseAddress("2001:db8::1").IP()
	InitSystemDialer(&familyDNS{ips: []net.IP{v6, v4}}, nil)
	sys := &refusingSystemDialer{}
	UseAlternativeSystemDialer(sys)
	defer func() {
		InitSystemDialer(nil, nil)
		UseAlternativeSystemDialer(nil)
	}()
	sockopt := &SocketConfig{DomainStrategy: DomainStrategy_USE_IP}
	dest := net.TCPDestination(net.DomainAddress("name.example"), 443)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: dest, Name: "freedom"}})

	p := &FamilyPick{Dead: net.IPAddress(v6)}
	ctx = ContextWithFamilyPick(ctx, p)
	DialSystem(ctx, dest, sockopt)
	if p.Picked == nil || p.Picked.String() != "192.0.2.1" || !p.Both {
		t.Fatal("the first dial's pick: ", p.Picked, p.Both)
	}
	p.Picked, p.Both = nil, false
	for range 64 {
		done := make(chan struct{})
		go func() { // as redirect's Dispatch
			DialSystem(ctx, dest, sockopt)
			close(done)
		}()
		<-done
	}
	if p.Picked != nil || p.Both {
		t.Fatal("a later dial wrote the pick: ", p.Picked, p.Both)
	}
	sys.mu.Lock()
	defer sys.mu.Unlock()
	v6dials := 0
	for _, a := range sys.dialed[1:] {
		if a == "[2001:db8::1]" {
			v6dials++
		}
	}
	if v6dials == 0 {
		t.Fatal("64 later dials were steered past IPv6 by the first's pick: ", sys.dialed)
	}
}

// The route lookup is the dial's: a route to loopback; no pick, or a
// system dialer of another kind, is a route. Where there is no route to
// 2001:db8::1 (a node without IPv6, or a network namespace of the test's
// own: unshare -rn), the lookup finds none, and the dial's socket options
// are applied: one that fails to apply counts as a route (any doubt pays).
func TestFamilyPickNoRoute(t *testing.T) {
	if (&FamilyPick{Picked: net.LocalHostIP, sockopt: &SocketConfig{}}).NoRoute(443) {
		t.Fatal("no route to 127.0.0.1")
	}
	if (*FamilyPick)(nil).NoRoute(443) || (&FamilyPick{}).NoRoute(443) {
		t.Fatal("no pick, no route")
	}
	v6 := net.ParseAddress("2001:db8::1")
	if conn, err := net.Dial("udp", "[2001:db8::1]:443"); !go_errors.Is(err, syscall.ENETUNREACH) {
		if err == nil {
			conn.Close()
		}
		if go_errors.Is(err, syscall.EAFNOSUPPORT) {
			t.Skip("no IPv6 in this kernel (ipv6.disable=1): no IPv6 route to look up")
		}
		if os.Getenv(routelessEnv) != "" {
			t.Fatal("a route to 2001:db8::1 in the test's network namespace: ", err)
		}
		runRouteless(t, "TestFamilyPickNoRoute")
		return
	}
	if !(&FamilyPick{Picked: v6}).NoRoute(443) {
		t.Fatal("a route to 2001:db8::1, where a plain socket's connect finds none")
	}
	if runtime.GOOS == "linux" {
		bad := &SocketConfig{Interface: "no-such-if0"}
		if (&FamilyPick{Picked: v6, sockopt: bad}).NoRoute(443) {
			t.Fatal("no route through an interface that is not there")
		}
	}
	UseAlternativeSystemDialer(&refusingSystemDialer{})
	defer UseAlternativeSystemDialer(nil)
	if (&FamilyPick{Picked: v6}).NoRoute(443) {
		t.Fatal("no route under a system dialer not the default one")
	}
}

// routelessEnv marks a test run in a network namespace without routes.
const routelessEnv = "XRAY_TEST_ROUTELESS"

// runRouteless runs the test again in a network namespace of its own,
// with loopback up and no other route (unshare -rn, ip link set lo up), or
// skips it where the host has no unprivileged user namespaces or no ip.
func runRouteless(t *testing.T, name string) {
	const up = `ip link set lo up && exec "$@"`
	unshare, err := exec.LookPath("unshare")
	if runtime.GOOS != "linux" || err != nil || exec.Command(unshare, "-rn", "sh", "-c", up, "sh", "true").Run() != nil {
		t.Skip("a route to 2001:db8::1 here, and no network namespace without one (unshare -rn, ip link set lo up)")
	}
	cmd := exec.Command(unshare, "-rn", "sh", "-c", up, "sh", os.Args[0], "-test.run", "^"+name+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), routelessEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+name) {
		t.Fatalf("under unshare -rn: %v\n%s", err, out)
	}
	t.Log("a route to 2001:db8::1 here: the route lookup ran under unshare -rn")
}
