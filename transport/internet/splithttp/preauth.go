package splithttp

// fork: the streams a client may open before VLESS reads their UUID (FORK.md, 8). The defaults are raycontrol's
// starting numbers (xhttp-a-v1 §9), to be set by measurement; serverPreAuthStreams, serverPreAuthRate and
// serverPreAuthBurst change them.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// preAuthStreamsPerConn is how many streams of one connection may wait for their UUID at once.
	preAuthStreamsPerConn = 128
	// preAuthRate and preAuthBurst are the bucket of new streams of a source address (an IPv4 address, an IPv6 /64):
	// preAuthRate tokens a second, preAuthBurst at most.
	preAuthRate  = 50
	preAuthBurst = 1000
	// preAuthSources is how many sources a generation of the buckets holds; a generation turns once it is full or
	// a generation old, and the one before it is forgotten. A generation is a minute, or the time an empty bucket
	// takes to fill if longer: a bucket that old is full again, so forgetting it changes nothing.
	preAuthSources    = 65536
	preAuthGeneration = time.Minute
)

// normalizedPreAuth is v of the config: 0 for def, negative for none (0).
func normalizedPreAuth(v int32, def int32) int32 {
	switch {
	case v == 0:
		return def
	case v < 0:
		return 0
	}
	return v
}

func (c *Config) GetNormalizedServerPreAuthStreams() int32 {
	return normalizedPreAuth(c.ServerPreAuthStreams, preAuthStreamsPerConn)
}

func (c *Config) GetNormalizedServerPreAuthRate() int32 {
	return normalizedPreAuth(c.ServerPreAuthRate, preAuthRate)
}

func (c *Config) GetNormalizedServerPreAuthBurst() int32 {
	return normalizedPreAuth(c.ServerPreAuthBurst, preAuthBurst)
}

type preAuthConnKey struct{}

// preAuthConn counts the streams of a connection that wait for their UUID.
type preAuthConn struct {
	n atomic.Int32
}

// preAuthConnContext is the ConnContext of the server: each connection its count.
func preAuthConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, preAuthConnKey{}, new(preAuthConn))
}

type sourceBucket struct {
	tokens float64
	at     int64 // UnixNano of the last take
}

// sourceBuckets are the buckets of new streams by source, in two generations.
type sourceBuckets struct {
	rate, burst float64
	generation  time.Duration
	exempt      []netip.Prefix
	mu          sync.Mutex
	now         func() time.Time
	turned      time.Time
	cur, old    map[[16]byte]sourceBucket
}

// newSourceBuckets returns the buckets of config, nil if it has none.
func newSourceBuckets(config *Config) (*sourceBuckets, error) {
	rate, burst := config.GetNormalizedServerPreAuthRate(), config.GetNormalizedServerPreAuthBurst()
	if rate == 0 || burst == 0 {
		return nil, nil
	}
	exempt, err := ParsePreAuthExempt(config.ServerPreAuthExempt)
	if err != nil {
		return nil, err
	}
	return &sourceBuckets{
		rate:       float64(rate),
		burst:      float64(burst),
		generation: max(preAuthGeneration, time.Duration(burst)*time.Second/time.Duration(rate)),
		exempt:     exempt,
		now:        time.Now,
	}, nil
}

// ParsePreAuthExempt parses serverPreAuthExempt: prefixes (CIDR) or addresses, an IPv4 one mapped to IPv6 as IPv4.
func ParsePreAuthExempt(list []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			addr, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, fmt.Errorf("serverPreAuthExempt: %q is neither a prefix nor an address", s)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("serverPreAuthExempt: %q is wider than IPv4 mapped to IPv6", s)
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes, nil
}

// sourceAddr is the address of remoteAddr ("ip:port"), IPv4 unmapped. A unix socket's is none: "@", empty, or
// 0.0.0.0:0 (internet.UnixConnWrapper's).
func sourceAddr(remoteAddr string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil || ap.Addr().IsUnspecified() {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// sourceKeyOf is the source of addr: an IPv4 address, or an IPv6 /64.
func sourceKeyOf(addr netip.Addr) [16]byte {
	if addr.Is6() {
		addr = netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr.As16()
}

// sourceKey is the source of remoteAddr, if it has one.
func sourceKey(remoteAddr string) ([16]byte, bool) {
	addr, ok := sourceAddr(remoteAddr)
	if !ok {
		return [16]byte{}, false
	}
	return sourceKeyOf(addr), true
}

// take takes a token of the source of remoteAddr. A request without a source (a unix socket without PROXY) has no
// bucket: one bucket for all such requests would throttle every client behind them together. Nor has one from an
// exempt prefix: a relay's clients all have its address.
func (b *sourceBuckets) take(remoteAddr string) bool {
	addr, ok := sourceAddr(remoteAddr)
	if !ok {
		return true
	}
	for _, p := range b.exempt {
		if p.Contains(addr) {
			return true
		}
	}
	key := sourceKeyOf(addr)
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if b.cur == nil || len(b.cur) >= preAuthSources || now.Sub(b.turned) >= b.generation {
		b.old, b.cur, b.turned = b.cur, make(map[[16]byte]sourceBucket), now
	}
	s, ok := b.cur[key]
	if !ok {
		if s, ok = b.old[key]; ok {
			delete(b.old, key)
		} else {
			s = sourceBucket{tokens: b.burst, at: now.UnixNano()}
		}
	}
	if elapsed := now.UnixNano() - s.at; elapsed > 0 {
		s.tokens = min(b.burst, s.tokens+float64(elapsed)*b.rate/float64(time.Second))
	}
	s.at = now.UnixNano()
	ok = s.tokens >= 1
	if ok {
		s.tokens--
	}
	b.cur[key] = s
	return ok
}

// admitPreAuth gives a new stream of request its place among the streams that wait for their UUID: one of its
// connection's serverPreAuthStreams, and a token of its source's bucket, by request.RemoteAddr, the address of
// the connection (PROXY's, when the listener takes it), never X-Forwarded-For. release gives the place back; it may
// be called more than once, from any goroutine.
func (h *requestHandler) admitPreAuth(request *http.Request) (release func(), ok bool) {
	c, _ := request.Context().Value(preAuthConnKey{}).(*preAuthConn)
	limit := h.config.GetNormalizedServerPreAuthStreams()
	if limit == 0 {
		c = nil
	}
	if c != nil && c.n.Add(1) > limit {
		c.n.Add(-1)
		return nil, false
	}
	if h.buckets != nil && !h.buckets.take(request.RemoteAddr) {
		if c != nil {
			c.n.Add(-1)
		}
		return nil, false
	}
	var released atomic.Bool
	return func() {
		if c != nil && released.CompareAndSwap(false, true) {
			c.n.Add(-1)
		}
	}, true
}
