package splithttp

// fork: the streams a client may open before VLESS reads their UUID (FORK.md, 8).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

// openStreams opens n streams of stream-one on cc at once and returns their
// statuses, counted.
func openStreams(t *testing.T, cc *http2.ClientConn, config *Config, n int) map[int]int {
	var mu sync.Mutex
	statuses := make(map[int]int)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			resp, _ := roundTrip(t, cc, config)
			mu.Lock()
			statuses[resp.StatusCode]++
			mu.Unlock()
			if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("X-Padding") == "" {
				t.Error("429 without the padding of a response")
			}
		})
	}
	wg.Wait()
	return statuses
}

func TestPreAuthStreamsPerConnection(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one"}
	conns, dial := listenH2C(t, config)
	cc := dial()

	// Silent streams: 128 are taken, the rest refused.
	if got := openStreams(t, cc, config, preAuthStreamsPerConn+5); got[http.StatusOK] != preAuthStreamsPerConn || got[http.StatusTooManyRequests] != 5 {
		t.Fatal("statuses: ", got)
	}
	taken := make([]stat.Connection, 0, preAuthStreamsPerConn)
	for range preAuthStreamsPerConn {
		taken = append(taken, receive(t, conns))
	}
	if got := openStreams(t, cc, config, 1); got[http.StatusTooManyRequests] != 1 {
		t.Fatal("statuses at the limit: ", got)
	}

	// Another connection has its own.
	if got := openStreams(t, dial(), config, 1); got[http.StatusOK] != 1 {
		t.Fatal("another connection: ", got)
	}
	receive(t, conns)

	// Once the user is found, the stream leaves its place; twice is once.
	taken[0].(interface{ Authenticated() }).Authenticated()
	taken[0].(interface{ Authenticated() }).Authenticated()
	if got := openStreams(t, cc, config, 2); got[http.StatusOK] != 1 || got[http.StatusTooManyRequests] != 1 {
		t.Fatal("after one is authenticated: ", got)
	}
	receive(t, conns)

	// A stream that ends before its UUID leaves its place too; an authenticated
	// one that ends gives no more.
	taken[0].Close()
	taken[1].Close()
	time.Sleep(100 * time.Millisecond) // ServeHTTP returns
	if got := openStreams(t, cc, config, 2); got[http.StatusOK] != 1 || got[http.StatusTooManyRequests] != 1 {
		t.Fatal("after two ended: ", got)
	}
}

func TestPreAuthBucket(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one"}
	h := newTestHandler(config, func(c stat.Connection) { c.Close() })
	now := time.Unix(1_000_000, 0)
	h.buckets = newSourceBuckets()
	h.buckets.now = func() time.Time { return now }
	// X-Forwarded-For is no source, even when trusted.
	h.socketSettings = &internet.SocketConfig{TrustedXForwardedFor: []string{"X-Forwarded-For"}}

	stream := func(remoteAddr string) int {
		req := newTestRequest(context.Background(), config, "POST", "", "", strings.NewReader("x"))
		req.RemoteAddr = remoteAddr
		req.Header.Set("X-Forwarded-For", fmt.Sprint("198.51.100.", len(remoteAddr)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	streams := func(remoteAddr string, n int) (taken int) {
		for range n {
			if stream(remoteAddr) == http.StatusOK {
				taken++
			}
		}
		return taken
	}

	if got := streams("192.0.2.1:1000", preAuthBurst+10); got != preAuthBurst {
		t.Fatal("from one address: ", got, " taken")
	}
	if got := stream("192.0.2.1:2000"); got != http.StatusTooManyRequests {
		t.Fatal("another port: ", got)
	}
	if got := stream("[::ffff:192.0.2.1]:1000"); got != http.StatusTooManyRequests {
		t.Fatal("the address mapped to IPv6: ", got)
	}
	if got := stream("192.0.2.2:1000"); got != http.StatusOK {
		t.Fatal("another address: ", got)
	}

	// The bucket fills again at 50 a second.
	now = now.Add(time.Second)
	if got := streams("192.0.2.1:1000", 2*preAuthRate); got != preAuthRate {
		t.Fatal("a second later: ", got, " taken")
	}
	now = now.Add(time.Hour)
	if got := streams("192.0.2.1:1000", preAuthBurst+10); got != preAuthBurst {
		t.Fatal("an hour later: ", got, " taken")
	}

	// IPv6 by /64.
	if got := streams("[2001:db8::1]:1000", preAuthBurst); got != preAuthBurst {
		t.Fatal("IPv6: ", got, " taken")
	}
	if got := stream("[2001:db8::ffff:2]:1000"); got != http.StatusTooManyRequests {
		t.Fatal("the same /64: ", got)
	}
	if got := stream("[2001:db8:0:1::1]:1000"); got != http.StatusOK {
		t.Fatal("another /64: ", got)
	}

	// An address that is not one (a unix socket) has no bucket.
	if got := streams("@", preAuthBurst+10); got != preAuthBurst+10 {
		t.Fatal("no address: ", got, " taken")
	}
}

func TestPreAuthBucketGenerations(t *testing.T) {
	b := newSourceBuckets()
	now := time.Unix(1_000_000, 0)
	b.now = func() time.Time { return now }
	for range preAuthBurst {
		b.take("192.0.2.1:1")
	}
	if b.take("192.0.2.1:1") {
		t.Fatal("a token past the bucket")
	}

	source := func(i int) string { return fmt.Sprintf("10.%d.%d.%d:1", i>>16, i>>8&255, i&255) }

	// Once its generation turned, the source is found in the old one, still empty.
	for i := range preAuthSources {
		b.take(source(i))
	}
	if len(b.old) != preAuthSources {
		t.Fatal("the generation did not turn: ", len(b.cur), " and ", len(b.old))
	}
	if b.take("192.0.2.1:1") {
		t.Fatal("a token past the bucket, after a turn")
	}

	// A generation old, it turns too; a bucket that old is full again.
	now = now.Add(preAuthGeneration)
	b.take("192.0.2.2:1")
	if len(b.cur) != 1 || !b.take("192.0.2.1:1") {
		t.Fatal("a generation later: ", len(b.cur), " sources")
	}

	// A full generation turns: the table holds two at most.
	for i := range 3 * preAuthSources {
		b.take(source(i))
	}
	if n := len(b.cur) + len(b.old); n > 2*preAuthSources {
		t.Fatal(n, " sources held")
	}
	if _, ok := b.cur[[16]byte{10: 0xff, 11: 0xff, 12: 192, 15: 1}]; ok {
		t.Fatal("192.0.2.1 held after two full generations")
	}
}
