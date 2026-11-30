package internet

// fork: the per-user connection limits (FORK.md §2, proxy/freedom/limit.go).

import (
	"context"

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
}

type familyPickKey struct{}

// ContextWithFamilyPick has DialSystem steer and report its pick of a
// name's address in p.
func ContextWithFamilyPick(ctx context.Context, p *FamilyPick) context.Context {
	return context.WithValue(ctx, familyPickKey{}, p)
}

func familyPickFromContext(ctx context.Context) *FamilyPick {
	p, _ := ctx.Value(familyPickKey{}).(*FamilyPick)
	return p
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

func (p *FamilyPick) picked(addr net.Address) {
	if p != nil {
		p.Picked = addr
	}
}
