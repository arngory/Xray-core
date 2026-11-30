package splithttp

// fork: the streams a client may open before VLESS reads their UUID (FORK.md, 8). The numbers are raycontrol's
// starting ones (xhttp-a-v1 §9), to be set by measurement.

import (
	"context"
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
	// a token a second's preAuthRate-th, preAuthBurst at most.
	preAuthRate  = 50
	preAuthBurst = 1000
	// preAuthSources is how many sources a generation of the buckets holds; a generation turns once it is full or
	// preAuthGeneration old, and the one before it is forgotten. A bucket left alone for preAuthBurst/preAuthRate
	// (20 s) is full again, so forgetting it after a generation changes nothing.
	preAuthSources    = 65536
	preAuthGeneration = time.Minute
)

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
	mu       sync.Mutex
	now      func() time.Time
	turned   time.Time
	cur, old map[[16]byte]sourceBucket
}

func newSourceBuckets() *sourceBuckets {
	return &sourceBuckets{now: time.Now}
}

// sourceKey is the source of remoteAddr ("ip:port"): its IPv4 address or its IPv6 /64.
func sourceKey(remoteAddr string) ([16]byte, bool) {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return [16]byte{}, false
	}
	addr := ap.Addr().Unmap()
	if addr.Is6() {
		addr = netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr.As16(), true
}

// take takes a token of the source of remoteAddr. An address it cannot read (a unix socket without PROXY) has no
// bucket.
func (b *sourceBuckets) take(remoteAddr string) bool {
	key, ok := sourceKey(remoteAddr)
	if !ok {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if b.cur == nil || len(b.cur) >= preAuthSources || now.Sub(b.turned) >= preAuthGeneration {
		b.old, b.cur, b.turned = b.cur, make(map[[16]byte]sourceBucket), now
	}
	s, ok := b.cur[key]
	if !ok {
		if s, ok = b.old[key]; ok {
			delete(b.old, key)
		} else {
			s = sourceBucket{tokens: preAuthBurst, at: now.UnixNano()}
		}
	}
	if elapsed := now.UnixNano() - s.at; elapsed > 0 {
		s.tokens = min(preAuthBurst, s.tokens+float64(elapsed)*preAuthRate/float64(time.Second))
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
// connection's preAuthStreamsPerConn, and a token of its source's bucket, by request.RemoteAddr, the address of
// the connection (PROXY's, when the listener takes it), never X-Forwarded-For. release gives the place back; it may
// be called more than once, from any goroutine.
func (h *requestHandler) admitPreAuth(request *http.Request) (release func(), ok bool) {
	c, _ := request.Context().Value(preAuthConnKey{}).(*preAuthConn)
	if c != nil && c.n.Add(1) > preAuthStreamsPerConn {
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
