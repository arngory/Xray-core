package splithttp

// fork: the streams a client may open before VLESS reads their UUID (FORK.md, 8). The defaults are raycontrol's
// starting numbers (xhttp-a-v1 §9), to be set by measurement; serverPreAuthStreams, serverPreAuthRate and
// serverPreAuthBurst change them, serverPreAuthExemptRate and serverPreAuthExemptBurst those of the sources in
// serverPreAuthExempt, and serverPreAuthCeiling the listener's, and with it the share of a source.

import (
	"context"
	"fmt"
	"math"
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
	// preAuthExemptFactor times the others' rate and burst are the bucket of a source in serverPreAuthExempt (a
	// relay, whose clients all have its address), unless set apart.
	preAuthExemptFactor = 10
	// preAuthSources is how many sources a generation of the buckets holds; a generation turns once it is full or
	// a generation old, and the one before it is forgotten. A generation is a minute, or the time an empty bucket
	// takes to fill if longer: a bucket that old is full again, so forgetting it changes nothing.
	preAuthSources    = 65536
	preAuthGeneration = time.Minute
	// preAuthCeiling is how many streams of a listener may wait for their UUID at once, from all its connections
	// and sources, whatever the limits of a connection and of a source let through: some 70 to 110 MiB, at the 34
	// to 54 KiB a stream holds before its UUID (TestXHTTPPreAuthMemory in proxy/vless/inbound).
	preAuthCeiling = 2048
	// preAuthShareDivisor and preAuthExemptShareDivisor: a source may hold at most the ceiling over these of the
	// listener's streams that wait for their UUID, an exempt one (a relay) twice as many; at least one.
	preAuthShareDivisor       = 4
	preAuthExemptShareDivisor = 2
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

func (c *Config) GetNormalizedServerPreAuthCeiling() int32 {
	return normalizedPreAuth(c.ServerPreAuthCeiling, preAuthCeiling)
}

// exemptDefault is preAuthExemptFactor times the others' number v, which follows them: their bucket off, the
// exempt one is off too.
func exemptDefault(v int32) int32 {
	return int32(min(int64(v)*preAuthExemptFactor, math.MaxInt32))
}

func (c *Config) GetNormalizedServerPreAuthExemptRate() int32 {
	return normalizedPreAuth(c.ServerPreAuthExemptRate, exemptDefault(c.GetNormalizedServerPreAuthRate()))
}

func (c *Config) GetNormalizedServerPreAuthExemptBurst() int32 {
	return normalizedPreAuth(c.ServerPreAuthExemptBurst, exemptDefault(c.GetNormalizedServerPreAuthBurst()))
}

type preAuthConnKey struct{}

// preAuthConn counts the streams of a connection that wait for their UUID.
type preAuthConn struct {
	n atomic.Int32
}

// takeBelow adds one to n if it stays at most limit; past limit it does not, so a stream refused by it never
// counts.
func takeBelow(n *atomic.Int32, limit int32) bool {
	for {
		v := n.Load()
		if v >= limit {
			return false
		}
		if n.CompareAndSwap(v, v+1) {
			return true
		}
	}
}

// preAuthConnContext is the ConnContext of the server: each connection its count.
func preAuthConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, preAuthConnKey{}, new(preAuthConn))
}

type sourceBucket struct {
	tokens float64
	at     int64 // UnixNano of the last take
}

// preAuthBuckets are the buckets of a listener: those of the sources in serverPreAuthExempt, and the others'.
type preAuthBuckets struct {
	normal, exempt *sourceBuckets // nil: none
	exemptPrefixes []netip.Prefix
}

// newPreAuthBuckets returns the buckets of config. serverPreAuthExempt is checked even with no bucket on.
func newPreAuthBuckets(config *Config) (*preAuthBuckets, error) {
	prefixes, err := ParsePreAuthExempt(config.ServerPreAuthExempt)
	if err != nil {
		return nil, err
	}
	return &preAuthBuckets{
		normal:         newSourceBuckets(config.GetNormalizedServerPreAuthRate(), config.GetNormalizedServerPreAuthBurst()),
		exempt:         newSourceBuckets(config.GetNormalizedServerPreAuthExemptRate(), config.GetNormalizedServerPreAuthExemptBurst()),
		exemptPrefixes: prefixes,
	}, nil
}

// source is the address of remoteAddr, and whether it is in serverPreAuthExempt; ok is false without one (a unix
// socket without PROXY).
func (p *preAuthBuckets) source(remoteAddr string) (addr netip.Addr, exempt, ok bool) {
	addr, ok = sourceAddr(remoteAddr)
	if !ok {
		return addr, false, false
	}
	for _, prefix := range p.exemptPrefixes {
		if prefix.Contains(addr) {
			return addr, true, true
		}
	}
	return addr, false, true
}

// take takes a token of the bucket of the source of remoteAddr: the exempt ones' for a source in serverPreAuthExempt,
// else the others'. A request without a source (a unix socket without PROXY) has no bucket: one bucket for all such
// requests would throttle every client behind them together.
func (p *preAuthBuckets) take(remoteAddr string) bool {
	addr, exempt, ok := p.source(remoteAddr)
	if !ok {
		return true
	}
	return p.takeSource(addr, exempt)
}

// takeSource takes a token of the bucket of addr, exempt or not.
func (p *preAuthBuckets) takeSource(addr netip.Addr, exempt bool) bool {
	b := p.normal
	if exempt {
		b = p.exempt
	}
	if b == nil {
		return true
	}
	return b.takeAddr(addr)
}

// preAuthShare is how many of the listener's streams that wait for their UUID a source may hold, under ceiling.
func preAuthShare(ceiling int32, exempt bool) int32 {
	if exempt {
		return max(1, ceiling/preAuthExemptShareDivisor)
	}
	return max(1, ceiling/preAuthShareDivisor)
}

// preAuthShares counts the streams of a listener that wait for their UUID, by source (an IPv4 address, an IPv6
// /64): a listener has one for the sources in serverPreAuthExempt, one for the others, as it has two tables of
// buckets, so that an exempt address and the others of its /64 do not count together. Apart from the buckets, whose generations forget sources: an entry is there while its source has a stream
// that waits, and goes at 0. A stream takes its source's after a place under the ceiling, so the entries are at most
// the ceiling, and at most preAuthSources whatever it is: a source new to a full table is over its share.
type preAuthShares struct {
	mu sync.Mutex
	n  map[[16]byte]int32
}

// take counts a stream of key, unless key holds limit already or is new to a full table.
func (s *preAuthShares) take(key [16]byte, limit int32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.n[key]
	if v >= limit || v == 0 && len(s.n) >= preAuthSources {
		return false
	}
	if s.n == nil {
		s.n = make(map[[16]byte]int32)
	}
	s.n[key] = v + 1
	return true
}

// sharesOf is the table of shares of the exempt sources, or of the others.
func (h *requestHandler) sharesOf(exempt bool) *preAuthShares {
	if exempt {
		return &h.preAuthShares[1]
	}
	return &h.preAuthShares[0]
}

// release counts one stream of key less.
func (s *preAuthShares) release(key [16]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.n[key]; v > 1 {
		s.n[key] = v - 1
	} else {
		delete(s.n, key)
	}
}

// sourceBuckets are the buckets of new streams by source, in two generations.
type sourceBuckets struct {
	rate, burst float64
	generation  time.Duration
	mu          sync.Mutex
	now         func() time.Time
	turned      time.Time
	cur, old    map[[16]byte]sourceBucket
}

// newSourceBuckets returns the buckets of rate and burst, nil if either is 0.
func newSourceBuckets(rate, burst int32) *sourceBuckets {
	if rate == 0 || burst == 0 {
		return nil
	}
	return &sourceBuckets{
		rate:       float64(rate),
		burst:      float64(burst),
		generation: max(preAuthGeneration, time.Duration(burst)*time.Second/time.Duration(rate)),
		now:        time.Now,
	}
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

// take takes a token of the source of remoteAddr; one without a source has no bucket.
func (b *sourceBuckets) take(remoteAddr string) bool {
	addr, ok := sourceAddr(remoteAddr)
	if !ok {
		return true
	}
	return b.takeAddr(addr)
}

// takeAddr takes a token of the source of addr.
func (b *sourceBuckets) takeAddr(addr netip.Addr) bool {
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
// connection's serverPreAuthStreams, one of its listener's serverPreAuthCeiling, one of its source's share of that
// ceiling, and a token of its source's bucket. Its source is request.RemoteAddr, the address of the connection
// (PROXY's, when the listener takes it), never X-Forwarded-For. In that order: a check that refuses the stream gives
// back the places it took before; the token is not given back, so it is taken last, only by a stream that will wait.
// The share comes after the ceiling, so that its table holds no more sources than the ceiling streams. release gives
// the places back; it may be called more than once, from any goroutine, and gives them back once.
func (h *requestHandler) admitPreAuth(request *http.Request) (release func(), ok bool) {
	c, _ := request.Context().Value(preAuthConnKey{}).(*preAuthConn)
	limit := h.config.GetNormalizedServerPreAuthStreams()
	ceiling := h.config.GetNormalizedServerPreAuthCeiling()
	addr, exempt, hasSource := h.buckets.source(request.RemoteAddr)

	var held []func() // the places taken, to give back
	free := func() {
		for _, give := range held {
			give()
		}
	}
	if c != nil && limit != 0 {
		if c.n.Add(1) > limit {
			c.n.Add(-1)
			return nil, false
		}
		held = append(held, func() { c.n.Add(-1) })
	}
	if ceiling != 0 {
		if !takeBelow(&h.preAuthWaiting, ceiling) {
			free()
			return nil, false
		}
		held = append(held, func() { h.preAuthWaiting.Add(-1) })
		if hasSource {
			key, shares := sourceKeyOf(addr), h.sharesOf(exempt)
			if !shares.take(key, preAuthShare(ceiling, exempt)) {
				free()
				return nil, false
			}
			held = append(held, func() { shares.release(key) })
		}
	}
	if hasSource && !h.buckets.takeSource(addr, exempt) {
		free()
		return nil, false
	}
	var released atomic.Bool
	return func() {
		if released.CompareAndSwap(false, true) {
			free()
		}
	}, true
}
