package splithttp

// fork: the streams a client may open before VLESS reads their UUID (FORK.md, 8).

import (
	"bytes"
	"context"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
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
	h.buckets.normal.now = func() time.Time { return now }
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

	// An address that is not one (a unix socket without PROXY) has no bucket.
	for _, addr := range []string{"@", "", "0.0.0.0:0", "[::]:0"} {
		if got := streams(addr, preAuthBurst+10); got != preAuthBurst+10 {
			t.Fatal("no address (", addr, "): ", got, " taken")
		}
	}
}

func TestPreAuthBucketGenerations(t *testing.T) {
	b := newSourceBuckets(preAuthRate, preAuthBurst)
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

	// A full generation turns: the table holds two at most, and forgets.
	for i := range 3 * preAuthSources {
		b.take(source(i))
	}
	if n := len(b.cur) + len(b.old); n > 2*preAuthSources {
		t.Fatal(n, " sources held")
	}
	key, _ := sourceKey("192.0.2.1:1")
	_, inCur := b.cur[key]
	_, inOld := b.old[key]
	if inCur || inOld {
		t.Fatal("192.0.2.1 held after two full generations")
	}
}

func TestPreAuthSettings(t *testing.T) {
	stream := func(h *requestHandler, config *Config) int {
		req := newTestRequest(context.Background(), config, "POST", "", "", strings.NewReader("x"))
		req.RemoteAddr = "192.0.2.1:1000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}

	// Smaller numbers.
	config := &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthRate: 1, ServerPreAuthBurst: 3}
	h := newTestHandler(config, func(c stat.Connection) { c.Close() })
	now := time.Unix(1_000_000, 0)
	h.buckets.normal.now = func() time.Time { return now }
	for i := range 4 {
		if got, want := stream(h, config), map[bool]int{true: 200, false: 429}[i < 3]; got != want {
			t.Fatal("stream ", i, ": ", got)
		}
	}
	now = now.Add(time.Second)
	if got := stream(h, config); got != http.StatusOK {
		t.Fatal("a second later: ", got)
	}
	if h.buckets.normal.generation != time.Minute {
		t.Fatal("generation ", h.buckets.normal.generation)
	}
	// A generation no shorter than an empty bucket takes to fill.
	if b := newSourceBuckets(1, 600); b.generation != 10*time.Minute {
		t.Fatal("generation ", b.generation)
	}

	// Turned off, negative in the protobuf (0 in JSON).
	for _, config := range []*Config{
		{Path: "/sh", Mode: "stream-one", ServerPreAuthRate: -1},
		{Path: "/sh", Mode: "stream-one", ServerPreAuthBurst: -1},
	} {
		h := newTestHandler(config, func(c stat.Connection) { c.Close() })
		if h.buckets.normal != nil {
			t.Fatal("a bucket without its numbers")
		}
		for range preAuthBurst + 10 {
			if got := stream(h, config); got != http.StatusOK {
				t.Fatal("without a bucket: ", got)
			}
		}
	}

	// The limit of a connection: 2, or none.
	for _, c := range []struct{ setting, want int32 }{{0, preAuthStreamsPerConn}, {2, 2}, {-1, 0}} {
		if got := (&Config{ServerPreAuthStreams: c.setting}).GetNormalizedServerPreAuthStreams(); got != c.want {
			t.Error("serverPreAuthStreams ", c.setting, ": ", got)
		}
	}
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthStreams: 2}
	conns, dial := listenH2C(t, config)
	cc := dial()
	if got := openStreams(t, cc, config, 3); got[http.StatusOK] != 2 || got[http.StatusTooManyRequests] != 1 {
		t.Fatal("serverPreAuthStreams 2: ", got)
	}
	receive(t, conns)
	receive(t, conns)
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthStreams: -1}
	conns, dial = listenH2C(t, config)
	cc = dial()
	if got := openStreams(t, cc, config, preAuthStreamsPerConn+5); got[http.StatusOK] != preAuthStreamsPerConn+5 {
		t.Fatal("no serverPreAuthStreams: ", got)
	}
}

// TestPreAuthPROXY: behind a front that speaks PROXY v2 over a unix socket,
// as raycontrol's, the bucket is the source's that PROXY names; without PROXY
// a unix socket has no source, and no bucket.
func TestPreAuthPROXY(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthRate: 1, ServerPreAuthBurst: 2}
	for _, withPROXY := range []bool{true, false} {
		dir, err := os.MkdirTemp("", "xs")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		path := filepath.Join(dir, "xhttp.sock")
		remotes := make(chan string, 16)
		ln, err := ListenXH(context.Background(), net.DomainAddress(path), 0, &internet.MemoryStreamConfig{
			ProtocolName:     "splithttp",
			ProtocolSettings: config,
			SocketSettings:   &internet.SocketConfig{AcceptProxyProtocol: withPROXY},
		}, func(c stat.Connection) {
			remotes <- c.RemoteAddr().String()
			c.Close()
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })

		dial := func(source string) *http2.ClientConn {
			raw, err := gonet.Dial("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { raw.Close() })
			if withPROXY {
				src, _ := gonet.ResolveTCPAddr("tcp", source)
				dst, _ := gonet.ResolveTCPAddr("tcp", "198.51.100.1:443")
				if _, err := proxyproto.HeaderProxyFromAddrs(2, src, dst).WriteTo(raw); err != nil {
					t.Fatal(err)
				}
			}
			cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(raw)
			if err != nil {
				t.Fatal(err)
			}
			return cc
		}
		statuses := func(cc *http2.ClientConn, n int) []int {
			var got []int
			for range n {
				resp, _ := roundTrip(t, cc, config)
				got = append(got, resp.StatusCode)
			}
			return got
		}

		if withPROXY {
			if got := statuses(dial("192.0.2.1:1000"), 3); got[0] != 200 || got[1] != 200 || got[2] != 429 {
				t.Fatal("from 192.0.2.1: ", got)
			}
			if r := <-remotes; r != "192.0.2.1:1000" {
				t.Fatal("the inbound sees ", r)
			}
			// Another connection of that source shares its bucket; another source has its own.
			if got := statuses(dial("192.0.2.1:2000"), 1); got[0] != 429 {
				t.Fatal("192.0.2.1 again: ", got)
			}
			if got := statuses(dial("192.0.2.2:1000"), 2); got[0] != 200 || got[1] != 200 {
				t.Fatal("from 192.0.2.2: ", got)
			}
		} else {
			cc := dial("")
			for i, s := range statuses(cc, 5) {
				if s != 200 {
					t.Fatal("without PROXY, stream ", i, ": ", s)
				}
			}
			t.Log("without PROXY the inbound sees ", strconv.Quote(<-remotes), "; no bucket")
		}
	}
}

// TestPreAuth429Stream: a 429 is HEADERS that end the response, then a reset
// of the stream with NO_ERROR, as Go's h2 ends a response whose request is
// still open (RFC 9113 §8.1): neither REFUSED_STREAM nor INTERNAL_ERROR.
func TestPreAuth429Stream(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthStreams: 1}
	port := tcp.PickPort()
	ln, err := ListenXH(context.Background(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: config,
	}, func(c stat.Connection) {}) // silent: it holds its place
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	raw, err := gonet.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(raw, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(raw, raw)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	headers := func(id uint32) {
		req := newTestRequest(context.Background(), config, "POST", "", "", strings.NewReader("x"))
		var b bytes.Buffer
		enc := hpack.NewEncoder(&b)
		for _, f := range [][2]string{{":method", "POST"}, {":scheme", "http"}, {":authority", "localhost"}, {":path", req.URL.Path}} {
			enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
		}
		for k, vs := range req.Header {
			for _, v := range vs {
				enc.WriteField(hpack.HeaderField{Name: strings.ToLower(k), Value: v})
			}
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: b.Bytes(), EndHeaders: true}); err != nil {
			t.Fatal(err)
		}
	}
	dec := hpack.NewDecoder(4096, nil)
	var status string
	// Stream 3 goes once stream 1's 200 is in: the server runs the handler of
	// each stream in a goroutine of its own, so streams sent together may be
	// counted in either order, and stream 1 would be the one past the limit.
	// The 200 is written after stream 1 took its place.
	headers(1) // taken, and held
	for sent3 := false; ; {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal("status ", status, ": ", err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			fields, err := dec.DecodeFull(f.HeaderBlockFragment())
			if err != nil {
				t.Fatal(err)
			}
			if f.StreamID == 1 && !sent3 {
				var status1 string
				for _, h := range fields {
					if h.Name == ":status" {
						status1 = h.Value
					}
				}
				if status1 != "200" || f.StreamEnded() {
					t.Fatal("stream 1: status ", status1, ", ended ", f.StreamEnded())
				}
				headers(3) // past the limit
				sent3 = true
				continue
			}
			if f.StreamID != 3 {
				t.Fatal("headers of stream ", f.StreamID)
			}
			for _, h := range fields {
				if h.Name == ":status" {
					status = h.Value
				}
			}
			if status != "429" || !f.StreamEnded() {
				t.Fatal("stream 3: status ", status, ", ended ", f.StreamEnded())
			}
		case *http2.RSTStreamFrame:
			if f.StreamID != 3 {
				t.Fatal("reset of stream ", f.StreamID)
			}
			if status != "429" || f.ErrCode != http2.ErrCodeNo {
				t.Fatal("stream 3 reset with ", f.ErrCode, " after status ", status)
			}
			return
		}
	}
}

// TestPreAuthExempt: a source in serverPreAuthExempt (a relay, whose clients
// all have its address) has a bucket of its own numbers, ten times the others'
// by default, and keeps the limit of a connection.
func TestPreAuthExempt(t *testing.T) {
	// The list is checked whatever buckets are on.
	for _, config := range []*Config{
		{ServerPreAuthExempt: []string{"relay.example"}},
		{ServerPreAuthExempt: []string{"relay.example"}, ServerPreAuthRate: -1, ServerPreAuthExemptRate: -1},
	} {
		if _, err := newPreAuthBuckets(config); err == nil {
			t.Fatal("a name taken for a prefix")
		}
	}

	if got := (&Config{}).GetNormalizedServerPreAuthExemptRate(); got != 500 {
		t.Error("serverPreAuthExemptRate by default: ", got)
	}
	if got := (&Config{}).GetNormalizedServerPreAuthExemptBurst(); got != 10000 {
		t.Error("serverPreAuthExemptBurst by default: ", got)
	}

	newHandler := func(config *Config) (stream func(string) int, now *time.Time) {
		h := newTestHandler(config, func(c stat.Connection) { c.Close() })
		t0 := time.Unix(1_000_000, 0)
		now = &t0
		for _, b := range []*sourceBuckets{h.buckets.normal, h.buckets.exempt} {
			if b != nil {
				b.now = func() time.Time { return *now }
			}
		}
		return func(remoteAddr string) int {
			req := newTestRequest(context.Background(), config, "POST", "", "", strings.NewReader("x"))
			req.RemoteAddr = remoteAddr
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			return w.Code
		}, now
	}
	taken := func(stream func(string) int, addr string, n int) (k int) {
		for range n {
			if stream(addr) == http.StatusOK {
				k++
			}
		}
		return k
	}
	exempt := []string{"192.0.2.0/24", "2001:db8::/32", "::ffff:203.0.113.0/120"}
	const exemptBurst = preAuthExemptFactor * preAuthBurst

	// The defaults: an exempt source passes more than the others' 1000, up to its own 10,000.
	config := &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthExempt: exempt}
	stream, _ := newHandler(config)
	if got := taken(stream, "192.0.2.1:1000", exemptBurst+10); got != exemptBurst {
		t.Fatal("an exempt source: ", got, " taken")
	}
	if got := taken(stream, "198.51.100.1:1000", preAuthBurst+10); got != preAuthBurst {
		t.Fatal("another source: ", got, " taken")
	}

	// Smaller numbers: by address, IPv4 mapped or not, IPv6 by /64; its rate.
	config = &Config{
		Path: "/sh", Mode: "stream-one", ServerPreAuthExempt: exempt,
		ServerPreAuthRate: 1, ServerPreAuthBurst: 2, ServerPreAuthExemptRate: 3, ServerPreAuthExemptBurst: 5,
	}
	stream, now := newHandler(config)
	for _, c := range []struct {
		addr string
		want int
	}{
		{"192.0.2.1:1000", 5},
		{"[::ffff:192.0.2.1]:2000", 0}, // the same source
		{"192.0.2.2:1000", 5},          // another relay
		{"[2001:db8:1:2::3]:1000", 5},
		{"[2001:db8:1:2::4]:1000", 0}, // the same /64
		{"203.0.113.9:1000", 5},
		{"192.0.3.1:1000", 2}, // not exempt
		{"[2001:db9::1]:1000", 2},
	} {
		if got := taken(stream, c.addr, 10); got != c.want {
			t.Fatal(c.addr, ": ", got, " taken, want ", c.want)
		}
	}
	*now = now.Add(time.Second)
	if got := taken(stream, "192.0.2.1:1000", 10); got != 3 {
		t.Fatal("an exempt source a second later: ", got, " taken")
	}

	// Its bucket off (0 in JSON, negative here), an exempt source has none.
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthExempt: exempt, ServerPreAuthExemptBurst: -1}
	stream, _ = newHandler(config)
	if got := taken(stream, "192.0.2.1:1000", exemptBurst+10); got != exemptBurst+10 {
		t.Fatal("no exempt bucket: ", got, " taken")
	}
	if got := taken(stream, "198.51.100.1:1000", preAuthBurst+10); got != preAuthBurst {
		t.Fatal("no exempt bucket, another source: ", got, " taken")
	}

	// Left out, the exempt numbers follow the others': their bucket off, the
	// relays' is off too. Set, they hold whatever the others'.
	for _, c := range []struct {
		config *Config
		want   int
	}{
		{&Config{ServerPreAuthRate: -1}, exemptBurst + 10},
		{&Config{ServerPreAuthBurst: -1}, exemptBurst + 10},
		{&Config{ServerPreAuthRate: -1, ServerPreAuthExemptRate: 1, ServerPreAuthExemptBurst: 5}, 5},
		{&Config{ServerPreAuthRate: 1, ServerPreAuthBurst: 2}, 20},
	} {
		c.config.Path, c.config.Mode, c.config.ServerPreAuthExempt = "/sh", "stream-one", exempt
		stream, _ := newHandler(c.config)
		if got := taken(stream, "192.0.2.1:1000", exemptBurst+10); got != c.want {
			t.Fatal("exempt, with the others' rate ", c.config.ServerPreAuthRate, " and burst ", c.config.ServerPreAuthBurst,
				": ", got, " taken, want ", c.want)
		}
	}

	// The limit of a connection still holds for an exempt source.
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthStreams: 2, ServerPreAuthExempt: []string{"127.0.0.1/32"}}
	conns, dial := listenH2C(t, config)
	if got := openStreams(t, dial(), config, 3); got[http.StatusOK] != 2 || got[http.StatusTooManyRequests] != 1 {
		t.Fatal("exempt, on one connection: ", got)
	}
	receive(t, conns)
	receive(t, conns)
}

// holdingHandler is a handler of config whose streams wait until they are
// closed or their request ends; open serves one in the background.
func holdingHandler(t *testing.T, config *Config) (h *requestHandler, open func(ctx context.Context, remoteAddr string) (code int, conn stat.Connection, end func())) {
	conns := make(chan stat.Connection, 1)
	h = newTestHandler(config, func(c stat.Connection) { conns <- c })
	return h, func(ctx context.Context, remoteAddr string) (int, stat.Connection, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(ctx)
		req := newTestRequest(ctx, config, "POST", "", "", strings.NewReader("x"))
		req.RemoteAddr = remoteAddr
		w := httptest.NewRecorder()
		returned := make(chan struct{})
		go func() {
			h.ServeHTTP(w, req)
			close(returned)
		}()
		select {
		case c := <-conns:
			end := func() { cancel(); <-returned }
			t.Cleanup(end)
			return w.Code, c, end
		case <-returned:
			cancel()
			return w.Code, nil, func() {}
		case <-time.After(5 * time.Second):
			t.Fatal("neither taken nor refused")
			return 0, nil, nil
		}
	}
}

// TestPreAuthCeiling: the streams of a listener that wait for their UUID, from
// all its connections and sources, are at most serverPreAuthCeiling.
func TestPreAuthCeiling(t *testing.T) {
	for _, c := range []struct{ setting, want int32 }{{0, preAuthCeiling}, {5, 5}, {-1, 0}} {
		if got := (&Config{ServerPreAuthCeiling: c.setting}).GetNormalizedServerPreAuthCeiling(); got != c.want {
			t.Error("serverPreAuthCeiling ", c.setting, ": ", got)
		}
	}

	const ceiling = 5
	config := &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: ceiling}
	h, open := holdingHandler(t, config)
	source := func(i int) string { return fmt.Sprint("192.0.2.", i, ":1000") }

	// Six sources, a stream each, each within its bucket: one 429.
	var taken []stat.Connection
	var ends []func()
	refused := 0
	for i := range ceiling + 1 {
		code, conn, end := open(context.Background(), source(i))
		switch code {
		case http.StatusOK:
			taken, ends = append(taken, conn), append(ends, end)
		case http.StatusTooManyRequests:
			refused++
		default:
			t.Fatal("stream ", i, ": ", code)
		}
	}
	if len(taken) != ceiling || refused != 1 || h.preAuthWaiting.Load() != ceiling {
		t.Fatal(len(taken), " taken, ", refused, " refused, ", h.preAuthWaiting.Load(), " waiting")
	}
	// A request without a source has no bucket, and is under the ceiling too.
	if code, _, _ := open(context.Background(), "@"); code != http.StatusTooManyRequests {
		t.Fatal("without a source, at the ceiling: ", code)
	}

	next := 100
	openOne := func() int {
		next++
		code, _, _ := open(context.Background(), source(next))
		return code
	}
	// Once its user is found, a stream leaves its place to another; twice is once.
	taken[0].(interface{ Authenticated() }).Authenticated()
	taken[0].(interface{ Authenticated() }).Authenticated()
	if a, b := openOne(), openOne(); a != http.StatusOK || b != http.StatusTooManyRequests {
		t.Fatal("after one is authenticated: ", a, " ", b)
	}
	// A stream that ends before its UUID leaves its place; an authenticated one
	// that ends gives no more.
	ends[0]()
	ends[1]()
	if a, b := openOne(), openOne(); a != http.StatusOK || b != http.StatusTooManyRequests {
		t.Fatal("after two ended: ", a, " ", b)
	}
	// A stream closed by the inbound, before its UUID, too.
	taken[2].Close()
	for deadline := time.Now().Add(5 * time.Second); h.preAuthWaiting.Load() == ceiling; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a closed stream holds its place")
		}
	}
	if a, b := openOne(), openOne(); a != http.StatusOK || b != http.StatusTooManyRequests {
		t.Fatal("after one is closed: ", a, " ", b)
	}

	// Off: no ceiling.
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: -1}
	h, open = holdingHandler(t, config)
	for i := range preAuthCeiling + 10 {
		if code, _, _ := open(context.Background(), source(i%250)); code != http.StatusOK {
			t.Fatal("without a ceiling, stream ", i, ": ", code)
		}
	}
	if h.preAuthWaiting.Load() != 0 {
		t.Fatal("counted without a ceiling: ", h.preAuthWaiting.Load())
	}

	// Over h2c: one listener, its connections together; all of them from
	// 127.0.0.1, whose share of 12 is 3.
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: 12}
	conns, dial := listenH2C(t, config)
	a, b := dial(), dial()
	for i, c := range []struct {
		cc   *http2.ClientConn
		want int
	}{{a, http.StatusOK}, {a, http.StatusOK}, {b, http.StatusOK}, {b, http.StatusTooManyRequests}, {a, http.StatusTooManyRequests}} {
		if got := openStreams(t, c.cc, config, 1); got[c.want] != 1 {
			t.Fatal("over h2c, stream ", i, ": ", got)
		}
	}
	held := receive(t, conns)
	receive(t, conns)
	receive(t, conns)
	held.(interface{ Authenticated() }).Authenticated()
	if got := openStreams(t, dial(), config, 2); got[http.StatusOK] != 1 || got[http.StatusTooManyRequests] != 1 {
		t.Fatal("over h2c, after one is authenticated: ", got)
	}
}

// shareOf is what the source of remoteAddr holds of h's ceiling.
func shareOf(h *requestHandler, remoteAddr string) int32 {
	key, _ := sourceKey(remoteAddr)
	_, exempt, _ := h.buckets.source(remoteAddr)
	shares := h.sharesOf(exempt)
	shares.mu.Lock()
	defer shares.mu.Unlock()
	return shares.n[key]
}

// TestPreAuthShare: a source holds at most a quarter of the ceiling, an exempt
// one half, while the others still get in; by IPv4 address or IPv6 /64.
func TestPreAuthShare(t *testing.T) {
	for _, c := range []struct {
		ceiling int32
		exempt  bool
		want    int32
	}{{2048, false, 512}, {2048, true, 1024}, {12, false, 3}, {12, true, 6}, {2, false, 1}, {1, true, 1}} {
		if got := preAuthShare(c.ceiling, c.exempt); got != c.want {
			t.Error("share of ", c.ceiling, ", exempt ", c.exempt, ": ", got)
		}
	}

	config := &Config{
		Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: 12,
		ServerPreAuthExempt: []string{"198.51.100.0/24"},
	}
	h, open := holdingHandler(t, config)
	connCtx := preAuthConnContext(context.Background(), nil)
	conn := connCtx.Value(preAuthConnKey{}).(*preAuthConn)
	taken := func(remoteAddr string, n int) (k int, first stat.Connection, end func()) {
		for range n {
			code, c, e := open(connCtx, remoteAddr)
			if code == http.StatusOK {
				if k++; first == nil {
					first, end = c, e
				}
			}
		}
		return k, first, end
	}
	// A source: 3 of 12, its buckets' token and its connection's place given back
	// when refused.
	key, _ := sourceKey("192.0.2.1:1")
	got, first, _ := taken("192.0.2.1:1", 5)
	if got != 3 || shareOf(h, "192.0.2.1:2") != 3 || h.preAuthWaiting.Load() != 3 || conn.n.Load() != 3 ||
		h.buckets.normal.cur[key].tokens < preAuthBurst-4 {
		t.Fatal("one source: ", got, " taken, ", shareOf(h, "192.0.2.1:2"), " counted, ", h.preAuthWaiting.Load(),
			" waiting, ", conn.n.Load(), " places, ", h.buckets.normal.cur[key].tokens, " tokens")
	}
	// IPv6 by /64.
	got, _, end := taken("[2001:db8::1]:1", 2)
	if got != 2 {
		t.Fatal("IPv6: ", got)
	}
	if got, _, _ := taken("[2001:db8::ffff:1]:1", 2); got != 1 {
		t.Fatal("the same /64: ", got)
	}
	// An exempt source: 6.
	if got, _, _ := taken("198.51.100.7:1", 8); got != 6 {
		t.Fatal("an exempt source: ", got)
	}
	// The ceiling is full: the others are refused by it, not by a share.
	if h.preAuthWaiting.Load() != 12 {
		t.Fatal(h.preAuthWaiting.Load(), " waiting")
	}
	if got, _, _ := taken("192.0.2.9:1", 1); got != 0 {
		t.Fatal("at the ceiling: ", got)
	}
	// Its stream gone, a source has its place again; then another source too.
	first.(interface{ Authenticated() }).Authenticated()
	if got, _, _ := taken("192.0.2.1:1", 2); got != 1 {
		t.Fatal("after one is authenticated: ", got)
	}
	end()
	if shareOf(h, "[2001:db8::]:1") != 2 {
		t.Fatal("the /64 holds ", shareOf(h, "[2001:db8::]:1"))
	}
	if got, _, _ := taken("192.0.2.9:1", 2); got != 1 {
		t.Fatal("another source, after one ended: ", got)
	}

	// Without a source, no share; with the ceiling off, none either.
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: 12}
	h, open = holdingHandler(t, config)
	for i := range 12 {
		if code, _, _ := open(context.Background(), "@"); code != http.StatusOK {
			t.Fatal("without a source, stream ", i, ": ", code)
		}
	}
	if len(h.preAuthShares[0].n)+len(h.preAuthShares[1].n) != 0 {
		t.Fatal("counted without a source")
	}
	config = &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: -1}
	h, open = holdingHandler(t, config)
	for i := range 20 {
		if code, _, _ := open(context.Background(), "192.0.2.1:1"); code != http.StatusOK {
			t.Fatal("without a ceiling, stream ", i, ": ", code)
		}
	}
	if len(h.preAuthShares[0].n)+len(h.preAuthShares[1].n) != 0 {
		t.Fatal("counted without a ceiling")
	}
}

// TestPreAuthShareExemptApart: an exempt address and the others of its /64
// count apart, each to its own share, whichever comes first.
func TestPreAuthShareExemptApart(t *testing.T) {
	for _, exemptFirst := range []bool{true, false} {
		config := &Config{
			Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: 12,
			ServerPreAuthExempt: []string{"2001:db8::1/128"},
		}
		_, open := holdingHandler(t, config)
		taken := func(remoteAddr string) (k int) {
			for range 8 {
				if code, _, _ := open(context.Background(), remoteAddr); code == http.StatusOK {
					k++
				}
			}
			return k
		}
		var relay, neighbour int
		if exemptFirst {
			relay, neighbour = taken("[2001:db8::1]:1"), taken("[2001:db8::2]:1")
		} else {
			neighbour, relay = taken("[2001:db8::2]:1"), taken("[2001:db8::1]:1")
		}
		if relay != 6 || neighbour != 3 {
			t.Fatal("exempt first ", exemptFirst, ": the relay took ", relay, ", its neighbour ", neighbour)
		}
	}
}

// TestPreAuthCeilingPROXY: over h2c behind PROXY, streams of four sources
// from their connections: the listener's ceiling of 3 refuses the fourth,
// which its share (1 of 3) would not.
func TestPreAuthCeilingPROXY(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one", ServerPreAuthCeiling: 3}
	dir, err := os.MkdirTemp("", "xs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "xhttp.sock")
	ln, err := ListenXH(context.Background(), net.DomainAddress(path), 0, &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: config,
		SocketSettings:   &internet.SocketConfig{AcceptProxyProtocol: true},
	}, func(c stat.Connection) {}) // silent: each holds its place
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	h := ln.(*Listener).server.Handler.(*requestHandler)
	dial := func(source string) *http2.ClientConn {
		raw, err := gonet.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { raw.Close() })
		src, _ := gonet.ResolveTCPAddr("tcp", source)
		dst, _ := gonet.ResolveTCPAddr("tcp", "198.51.100.1:443")
		if _, err := proxyproto.HeaderProxyFromAddrs(2, src, dst).WriteTo(raw); err != nil {
			t.Fatal(err)
		}
		cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cc
	}
	for i := range 4 {
		want := http.StatusOK
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if got := openStreams(t, dial(fmt.Sprint("192.0.2.", i+1, ":1000")), config, 1); got[want] != 1 {
			t.Fatal("source ", i+1, ": ", got)
		}
	}
	if n := h.preAuthWaiting.Load(); n != 3 {
		t.Fatal(n, " waiting")
	}
}

// TestPreAuthShareTable: the table of shares holds a source while it has a
// stream that waits, and preAuthSources at most: a source new to a full table
// is over its share.
func TestPreAuthShareTable(t *testing.T) {
	var s preAuthShares
	key := func(i int) [16]byte {
		k, _ := sourceKey(fmt.Sprintf("10.%d.%d.%d:1", i>>16, i>>8&255, i&255))
		return k
	}
	for i := range preAuthSources {
		if !s.take(key(i), 2) {
			t.Fatal("source ", i, " refused")
		}
	}
	if s.take(key(preAuthSources), 2) {
		t.Fatal("a source past a full table")
	}
	if len(s.n) != preAuthSources {
		t.Fatal(len(s.n), " sources")
	}
	// One there still takes its share, and no more.
	if !s.take(key(0), 2) || s.take(key(0), 2) {
		t.Fatal("a source in a full table")
	}
	// At 0 a source goes, and leaves its room.
	s.release(key(1))
	if len(s.n) != preAuthSources-1 || !s.take(key(preAuthSources), 2) {
		t.Fatal("after one went: ", len(s.n))
	}
	s.release(key(0))
	s.release(key(0))
	s.release(key(preAuthSources))
	for i := 2; i < preAuthSources; i++ {
		s.release(key(i))
	}
	if len(s.n) != 0 {
		t.Fatal(len(s.n), " sources left")
	}
}

// TestPreAuthCeilingTakesNothing: a stream refused by the ceiling takes no
// token of its bucket, no place of its connection and none of its source's
// share; one refused by its connection, its share or its bucket takes no
// place under the ceiling, and none of its share.
func TestPreAuthCeilingTakesNothing(t *testing.T) {
	config := &Config{
		Path: "/sh", Mode: "stream-one",
		ServerPreAuthCeiling: 2, ServerPreAuthStreams: 3, ServerPreAuthRate: 1, ServerPreAuthBurst: 3,
	}
	h, open := holdingHandler(t, config)
	now := time.Unix(1_000_000, 0)
	h.buckets.normal.now = func() time.Time { return now }
	connCtx := preAuthConnContext(context.Background(), nil)
	conn := connCtx.Value(preAuthConnKey{}).(*preAuthConn)
	const src = "192.0.2.1:1000"
	key, _ := sourceKey(src)
	tokens := func() float64 { return h.buckets.normal.cur[key].tokens }

	_, first, _ := open(connCtx, src)
	open(connCtx, "192.0.2.2:1000")
	if conn.n.Load() != 2 || tokens() != 2 || shareOf(h, src) != 1 {
		t.Fatal("two taken: ", conn.n.Load(), " places, ", tokens(), " tokens, ", shareOf(h, src), " of the share")
	}
	if code, _, _ := open(connCtx, src); code != http.StatusTooManyRequests {
		t.Fatal("past the ceiling: ", code)
	}
	if conn.n.Load() != 2 || tokens() != 2 || h.preAuthWaiting.Load() != 2 || shareOf(h, src) != 1 {
		t.Fatal("refused by the ceiling, it took: ", conn.n.Load(), " places, ", tokens(), " tokens left, ",
			h.preAuthWaiting.Load(), " waiting, ", shareOf(h, src), " of the share")
	}
	// The token it did not take is there for the next.
	first.(interface{ Authenticated() }).Authenticated()
	if code, _, _ := open(connCtx, src); code != http.StatusOK || tokens() != 1 {
		t.Fatal("the next: ", code, ", ", tokens(), " tokens")
	}

	// Refused by its connection or its bucket, it gives back its place under
	// the ceiling.
	config = &Config{
		Path: "/sh", Mode: "stream-one",
		ServerPreAuthCeiling: 10, ServerPreAuthStreams: 1, ServerPreAuthRate: 1, ServerPreAuthBurst: 1,
	}
	h, open = holdingHandler(t, config)
	h.buckets.normal.now = func() time.Time { return now }
	connCtx = preAuthConnContext(context.Background(), nil)
	open(connCtx, "192.0.2.1:1000")
	if code, _, _ := open(connCtx, "192.0.2.2:1000"); code != http.StatusTooManyRequests || h.preAuthWaiting.Load() != 1 {
		t.Fatal("refused by its connection: ", code, ", ", h.preAuthWaiting.Load(), " waiting")
	}
	if code, _, _ := open(context.Background(), "192.0.2.1:2000"); code != http.StatusTooManyRequests ||
		h.preAuthWaiting.Load() != 1 || shareOf(h, "192.0.2.1:1") != 1 {
		t.Fatal("refused by its bucket: ", code, ", ", h.preAuthWaiting.Load(), " waiting, ", shareOf(h, "192.0.2.1:1"),
			" of the share")
	}

	// Refused by its share (a quarter of 4, 1), it gives back its places: of its
	// connection and under the ceiling; and takes no token.
	config = &Config{
		Path: "/sh", Mode: "stream-one",
		ServerPreAuthCeiling: 4, ServerPreAuthStreams: 3, ServerPreAuthRate: 1, ServerPreAuthBurst: 3,
	}
	h, open = holdingHandler(t, config)
	h.buckets.normal.now = func() time.Time { return now }
	connCtx = preAuthConnContext(context.Background(), nil)
	conn = connCtx.Value(preAuthConnKey{}).(*preAuthConn)
	open(connCtx, src)
	if code, _, _ := open(connCtx, src); code != http.StatusTooManyRequests || conn.n.Load() != 1 ||
		h.preAuthWaiting.Load() != 1 || shareOf(h, src) != 1 || tokens() != 2 {
		t.Fatal("refused by its share: ", code, ", ", conn.n.Load(), " places, ", h.preAuthWaiting.Load(), " waiting, ",
			shareOf(h, src), " of the share, ", tokens(), " tokens")
	}
}

// TestPreAuthCeilingRace: streams that open, authenticate (once, twice, at
// once), close and end, all at once: the count of the listener, of each
// connection and of each source is never below 0 nor above its limit, and
// ends at 0.
func TestPreAuthCeilingRace(t *testing.T) {
	const ceiling, perConn = 16, 4
	config := &Config{
		Path: "/sh", Mode: "stream-one",
		ServerPreAuthCeiling: ceiling, ServerPreAuthStreams: perConn, ServerPreAuthRate: -1,
	}
	var ops atomic.Int64
	h := newTestHandler(config, func(c stat.Connection) {
		auth := c.(interface{ Authenticated() }).Authenticated
		switch ops.Add(1) % 5 {
		case 0: // authenticated, then closed
			go func() { auth(); c.Close() }()
		case 1: // closed, then authenticated
			go func() { c.Close(); auth() }()
		case 2: // authenticated twice at once, and closed
			go auth()
			go auth()
			go c.Close()
		case 3: // closed: it ends before its UUID
			go c.Close()
		case 4: // left to its request's end, then authenticated
			go func() { time.Sleep(time.Millisecond); auth() }()
		}
	})
	conns := make([]*preAuthConn, 8)
	ctxs := make([]context.Context, len(conns))
	for i := range ctxs {
		ctxs[i] = preAuthConnContext(context.Background(), nil)
		conns[i] = ctxs[i].Value(preAuthConnKey{}).(*preAuthConn)
	}

	stop := make(chan struct{})
	var bad atomic.Value
	var checks sync.WaitGroup
	checks.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if n := h.preAuthWaiting.Load(); n < 0 || n > ceiling {
				bad.Store(fmt.Sprint(n, " waiting on the listener"))
			}
			for _, c := range conns {
				if n := c.n.Load(); n < 0 {
					bad.Store(fmt.Sprint(n, " waiting on a connection"))
				}
			}
			h.preAuthShares[0].mu.Lock()
			for _, n := range h.preAuthShares[0].n {
				if n < 1 || n > ceiling/preAuthShareDivisor {
					bad.Store(fmt.Sprint(n, " waiting of a source"))
				}
			}
			h.preAuthShares[0].mu.Unlock()
		}
	})

	var codes [600]atomic.Int64
	var wg sync.WaitGroup
	for g := range 32 {
		wg.Go(func() {
			for i := range 300 {
				ctx, cancel := context.WithTimeout(ctxs[(g+i)%len(ctxs)], time.Duration(i%3)*time.Millisecond+time.Millisecond)
				req := newTestRequest(ctx, config, "POST", "", "", strings.NewReader("x"))
				req.RemoteAddr = fmt.Sprint("192.0.2.", g%6, ":1000") // 6 sources, of 4 each
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				cancel()
				codes[w.Code].Add(1)
			}
		})
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond) // the last Authenticated
	close(stop)
	checks.Wait()
	if v := bad.Load(); v != nil {
		t.Fatal(v)
	}
	if n := h.preAuthWaiting.Load(); n != 0 {
		t.Fatal(n, " waiting on the listener at the end")
	}
	for i, c := range conns {
		if n := c.n.Load(); n != 0 {
			t.Fatal(n, " waiting on connection ", i, " at the end")
		}
	}
	if len(h.preAuthShares[0].n) != 0 {
		t.Fatal(h.preAuthShares[0].n, " waiting of sources at the end")
	}
	if codes[http.StatusOK].Load() == 0 || codes[http.StatusTooManyRequests].Load() == 0 {
		t.Fatal(codes[http.StatusOK].Load(), " taken, ", codes[http.StatusTooManyRequests].Load(), " refused")
	}
	t.Log(codes[http.StatusOK].Load(), " taken, ", codes[http.StatusTooManyRequests].Load(), " refused")
}
