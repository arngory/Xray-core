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
	headers(1) // taken, and held
	headers(3) // past the limit
	dec := hpack.NewDecoder(4096, nil)
	var status string
	for {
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
			if f.StreamID != 3 {
				continue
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
