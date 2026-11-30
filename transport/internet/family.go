package internet

// fork: the per-user connection limits (FORK.md §2, proxy/freedom/limit.go).

import (
	"context"
	go_errors "errors"
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/common/net"
)

// FamilyPick is what a caller that dials a name more than once learns of
// DialSystem's pick of the name's address, and how it steers the next
// pick: past a family the node could not reach while the name has
// addresses of the other. Each dial still goes to one address; a dial
// again is the caller's, and paid by it.
type FamilyPick struct {
	// Dead is an address the node could not reach, set by the caller: the
	// picks pass over its family while the name has addresses of the
	// other. nil for none.
	Dead net.Address
	// Picked is the address the dial went to, nil when it picked none (an
	// IP dialed, a failed lookup, happyEyeballs' race); the caller clears
	// it before the dial. Both: the name had addresses of both families.
	Picked net.Address
	Both   bool

	// The source address and the socket options of the dial to Picked.
	src     net.Address
	sockopt *SocketConfig
}

type familyPickKey struct{}

// ContextWithFamilyPick has the first DialSystem under ctx, and no other,
// steer and report its pick of a name's address in p. Another DialSystem
// under the same context (a dialerProxy's outbound, a lookup of ECH's over
// DoH; another goroutine, maybe) finds none.
func ContextWithFamilyPick(ctx context.Context, p *FamilyPick) context.Context {
	slot := new(atomic.Pointer[FamilyPick])
	slot.Store(p)
	return context.WithValue(ctx, familyPickKey{}, slot)
}

// takeFamilyPick is the pick of ctx, which no other DialSystem gets after.
func takeFamilyPick(ctx context.Context) *FamilyPick {
	slot, _ := ctx.Value(familyPickKey{}).(*atomic.Pointer[FamilyPick])
	if slot == nil {
		return nil
	}
	return slot.Swap(nil)
}

// steer is the addresses of a name to pick from: without Dead's family
// when the name has addresses of the other.
func (p *FamilyPick) steer(ips []net.IP) []net.IP {
	if p == nil {
		return ips
	}
	v4 := 0
	for _, ip := range ips {
		if ip.To4() != nil {
			v4++
		}
	}
	p.Both = v4 > 0 && v4 < len(ips)
	if !p.Both || p.Dead == nil {
		return ips
	}
	var other []net.IP
	for _, ip := range ips {
		if (ip.To4() != nil) != p.Dead.Family().IsIPv4() {
			other = append(other, ip)
		}
	}
	return other
}

// picked keeps the dial's address, but for a dial through a dialerProxy:
// its errors are not the node's.
func (p *FamilyPick) picked(addr net.Address, src net.Address, sockopt *SocketConfig) {
	if p != nil && len(sockopt.DialerProxy) == 0 {
		p.Picked, p.src, p.sockopt = addr, src, sockopt
	}
}

// NoRoute reports whether the kernel has no route to Picked, as the dial's
// socket looked it up: the connect of a UDP socket with the dial's source
// address, its mark and interface (sockopt) and the dialer controllers
// looks the route up, sends nothing, and fails with ENETUNREACH without
// one. Anything else is false: a route, an error of another kind, a system
// dialer not the default one (its sockets are not seen here), no pick.
func (p *FamilyPick) NoRoute(port net.Port) bool {
	if p == nil || p.Picked == nil {
		return false
	}
	if _, ok := effectiveSystemDialer.(*DefaultSystemDialer); !ok {
		return false
	}
	dest := &net.UDPAddr{IP: p.Picked.IP(), Port: int(port)}
	d := net.Dialer{Control: func(network, _ string, c syscall.RawConn) error {
		for _, ctl := range Controllers {
			if err := ctl(network, dest.String(), c); err != nil {
				return err
			}
		}
		if p.sockopt == nil {
			return nil
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = applyOutboundSocketOptions(network, dest.String(), fd, p.sockopt)
		}); err != nil {
			return err
		}
		return sockErr
	}}
	if src := resolveSrcAddr(net.Network_UDP, p.src); src != nil {
		d.LocalAddr = src
	}
	conn, err := d.Dial("udp", dest.String())
	if err != nil {
		return go_errors.Is(err, syscall.ENETUNREACH)
	}
	conn.Close()
	return false
}
