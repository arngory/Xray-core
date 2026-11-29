package reality

// fork: a ClientHello that REALITY accepted, replayed byte for byte, goes to the target (FORK.md, 7).

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	gonet "net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/net"
)

const authFailed = "authentication failed or validation criteria not met"

// TestReplayGoesToTarget: the fork's client connects through a proxy that sends its ClientHello to REALITY, drops the
// answer, then sends the same hello again on a new connection and joins the client to that one. The first is
// REALITY's; the second, byte for byte the first, is relayed to the target, and the client gets the target's
// certificate (without the change REALITY answers it again and the client's handshake succeeds). A fresh hello passes.
func TestReplayGoesToTarget(t *testing.T) {
	target, sentByTarget := recordingTarget(t)
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	server := (&Config{
		Dest:        target,
		Type:        "tcp",
		ServerNames: []string{"localhost"},
		PrivateKey:  privateKey.Bytes(),
		ShortIds:    [][]byte{shortID},
		MaxTimeDiff: 60000,
	}).GetREALITYConfig()
	waitDetected(t, server, "localhost 2")
	addr, results := realityListener(t, server)
	client := &Config{
		Fingerprint: "chrome",
		ServerName:  "localhost",
		PublicKey:   privateKey.PublicKey().Bytes(),
		ShortId:     shortID,
		SpiderX:     "/",
	}
	serverResult := func() error {
		t.Helper()
		select {
		case err := <-results:
			return err
		case <-time.After(15 * time.Second):
			t.Fatal("the server did not finish")
			return nil
		}
	}

	replayer := listen(t)
	type first struct {
		answer []byte
		server error
	}
	firstDone := make(chan first, 1)
	go func() {
		c, err := replayer.Accept()
		if err != nil {
			firstDone <- first{}
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		hello, err := readRecord(c)
		if err != nil {
			firstDone <- first{}
			return
		}
		a, err := gonet.Dial("tcp", addr)
		if err != nil {
			firstDone <- first{}
			return
		}
		a.SetDeadline(time.Now().Add(10 * time.Second))
		var f first
		f.answer = writeRead(t, a, hello)
		select {
		case f.server = <-results:
		case <-time.After(15 * time.Second):
			f.server = errors.New(authFailed + "? the server did not finish") // fails the test below
		}
		firstDone <- f
		b, err := gonet.Dial("tcp", addr)
		if err != nil {
			return
		}
		defer b.Close()
		b.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := b.Write(hello); err != nil {
			return
		}
		go io.Copy(b, c)
		io.Copy(c, b)
	}()

	connect := func(addr string) (answer []byte, err error) {
		c, err := gonet.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		rc := &recordingConn{Conn: c}
		conn, err := UClient(rc, client, context.Background(), net.TCPDestination(net.LocalHostIP, 443))
		if err == nil {
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 4)
			if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
				t.Fatalf("echo: %q, %v", got, err)
			}
		}
		_, answer, _ = rc.firstRecords()
		return answer, err
	}

	answer, err := connect(replayer.Addr().String())
	f := <-firstDone
	if f.answer == nil || sentByTarget(f.answer) {
		t.Error("first: the answer is not REALITY's")
	}
	if f.server == nil || strings.Contains(f.server.Error(), authFailed) {
		t.Errorf("first: server %v, want REALITY's handshake, which the replayer left", f.server)
	}
	if err == nil {
		t.Fatal("replay: the client's handshake succeeded: REALITY took the replayed hello")
	}
	if !sentByTarget(answer) {
		t.Errorf("replay: the client's answer is not the target's (client: %v)", err)
	}
	t.Logf("replay: the client: %v", err) // the target's certificate, which the client's check does not take
	if err := serverResult(); err == nil || !strings.Contains(err.Error(), authFailed) {
		t.Errorf("replay: server %v, want %q", err, authFailed)
	}

	answer, err = connect(addr)
	if err != nil || sentByTarget(answer) {
		t.Errorf("fresh: client %v", err)
	}
	if err := serverResult(); err != nil {
		t.Errorf("fresh: server %v", err)
	}
}

// TestReplayAfterAuthentication: the cache is asked only of a hello that passed the AEAD, the time and the shortId,
// the replay as much as the first: a hit and a miss do the same work up to the decision. Hellos near the window's
// edges (to a second or two) are accepted once.
func TestReplayAfterAuthentication(t *testing.T) {
	const window = 10 * time.Second
	h := newReplayHarness(t, window)
	var calls atomic.Int32
	cache := h.server.FirstSeen
	h.server.FirstSeen = func(random []byte, clientTime time.Time) bool {
		calls.Add(1)
		return cache(random, clientTime)
	}
	now := time.Now().Unix()
	for _, tc := range []struct {
		name  string
		hello []byte
	}{
		{name: "wrong shortId", hello: h.forge(t, now, []byte{9, 9, 9, 9, 9, 9, 9, 9})},
		{name: "AEAD fails", hello: tamper(h.forge(t, now, h.shortID))},
		{name: "past the window", hello: h.forge(t, now+int64(window/time.Second)+5, h.shortID)},
	} {
		if relayed := h.probe(t, tc.hello); !relayed || calls.Load() != 0 {
			t.Errorf("%s: relayed %v, the cache asked %d times; want relayed, not asked", tc.name, relayed, calls.Load())
		}
		h.wantServer(t, authFailed)
	}
	// ClientTime is in whole seconds and the clock is not: from now, truncated, two seconds inside the early edge leave
	// the time check a second's margin, and the late edge itself, now+W, passes while less than 2W has gone by
	for i, offset := range []int64{0, -int64(window/time.Second) + 2, int64(window / time.Second)} {
		hello := h.forge(t, time.Now().Unix()+offset, h.shortID)
		if h.probe(t, hello) {
			t.Errorf("ClientTime now%+d s: the first is relayed", offset)
		}
		h.wantServer(t, "")
		if !h.probe(t, hello) {
			t.Errorf("ClientTime now%+d s: the replay is REALITY's", offset)
		}
		h.wantServer(t, authFailed)
		if got, want := calls.Load(), int32(2*(i+1)); got != want {
			t.Errorf("ClientTime now%+d s: the cache asked %d times, want %d", offset, got, want)
		}
	}
}

// TestReplayConcurrent: the same hello on many connections at once: exactly one is REALITY's.
func TestReplayConcurrent(t *testing.T) {
	const n = 16
	h := newReplayHarness(t, time.Minute)
	hello := h.forge(t, time.Now().Unix(), h.shortID)
	conns := make([]gonet.Conn, n)
	for i := range conns {
		c, err := gonet.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		conns[i] = c
	}
	var wg sync.WaitGroup
	var reality atomic.Int32
	start := make(chan struct{})
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if !h.sentByTarget(writeRead(t, c, hello)) {
				reality.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if reality.Load() != 1 {
		t.Errorf("%d of %d connections got REALITY's answer, want 1", reality.Load(), n)
	}
	others := 0
	for range n {
		select {
		case err := <-h.results:
			if err == nil || !strings.Contains(err.Error(), authFailed) {
				others++
			}
		case <-time.After(15 * time.Second):
			t.Fatal("the server did not finish")
		}
	}
	if others != 1 {
		t.Errorf("the server authenticated %d of %d connections, want 1", others, n)
	}
}

// TestReplayCacheClockAhead: a client whose clock is 100 s fast (ClientTime = t+100) is accepted at t, one second
// before two generations by the time of insertion would turn, and replayed at t+150, inside the window: the buckets
// by ClientTime still hold it.
func TestReplayCacheClockAhead(t *testing.T) {
	const w = 120 * time.Second
	at := time.Unix(1_800_000_000/120*120-1, 0) // a generation would turn at at+1 s and at+1 s+W
	now := at
	c := newReplayCache(w, func() time.Time { return now })
	random := randomOf(1)
	ct := at.Add(100 * time.Second)
	if !c.firstSeen(random, ct) {
		t.Fatal("the first is a hit")
	}
	now = at.Add(150 * time.Second)
	if now.Sub(ct).Abs() > w {
		t.Fatal("the test's replay is past the window")
	}
	if c.firstSeen(random, ct) {
		t.Error("the replay at t+150 is not caught")
	}
}

// TestReplayCacheWindowEdges: a ClientTime at either edge of the window, to the nanosecond, is remembered for as long
// as it can pass the time check; then its bucket goes and its memory with it.
func TestReplayCacheWindowEdges(t *testing.T) {
	const w = 10 * time.Second
	t0 := time.Unix(1_800_000_003, 500_000_000)
	for _, ct := range []time.Time{t0.Add(-w), t0.Add(w)} {
		now := t0
		c := newReplayCache(w, func() time.Time { return now })
		random := randomOf(7)
		if !c.firstSeen(random, ct) {
			t.Fatalf("ClientTime %v: the first is a hit", ct.Sub(t0))
		}
		for _, at := range []time.Time{ct.Add(-w), t0, ct.Add(w)} { // all the time it passes the time check
			now = at
			if c.firstSeen(random, ct) {
				t.Errorf("ClientTime %v: the replay at %v is not caught", ct.Sub(t0), at.Sub(t0))
			}
		}
		k := floorDiv(ct.UnixNano(), int64(w))
		now = time.Unix(0, (k+2)*int64(w)) // the bucket's last instant
		c.firstSeen(randomOf(8), now)
		if _, ok := c.buckets[k]; !ok {
			t.Errorf("ClientTime %v: the bucket is gone at (k+2)·W", ct.Sub(t0))
		}
		now = now.Add(time.Nanosecond)
		c.firstSeen(randomOf(8), now)
		if _, ok := c.buckets[k]; ok {
			t.Errorf("ClientTime %v: the bucket is there past (k+2)·W", ct.Sub(t0))
		}
	}
}

// TestReplayCacheOverflow: a bucket past its cap starts again, is counted, and is logged once a minute at most.
func TestReplayCacheOverflow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newReplayCache(time.Minute, func() time.Time { return now })
	var logged []uint64
	c.logf = func(restarts uint64) { logged = append(logged, restarts) }
	fill := func(from int) {
		for i := from; i < from+replayBucketCap; i++ {
			if !c.firstSeen(randomOf(i), now) {
				t.Fatalf("hello %d: a hit", i)
			}
		}
	}
	fill(0)
	if c.restartsTotal != 0 || len(c.buckets[floorDiv(now.UnixNano(), int64(time.Minute))]) != replayBucketCap {
		t.Fatal("the bucket is not full at its cap")
	}
	if c.firstSeen(randomOf(0), now) {
		t.Fatal("a full bucket forgot a hello")
	}
	if !c.firstSeen(randomOf(-1), now) { // one past the cap
		t.Fatal("the hello past the cap is a hit")
	}
	if n := len(c.buckets[floorDiv(now.UnixNano(), int64(time.Minute))]); c.restartsTotal != 1 || n != 1 {
		t.Fatalf("restarts %d, bucket %d; want 1, 1", c.restartsTotal, n)
	}
	if !c.firstSeen(randomOf(0), now) {
		t.Error("the bucket started again remembers a hello of before")
	}
	fill(1_000_000) // a second restart within the minute: not logged
	c.firstSeen(randomOf(-2), now)
	now = now.Add(replayLogEvery)
	fill(2_000_000) // the window is a minute: a new bucket
	c.firstSeen(randomOf(-3), now)
	if c.restartsTotal != 3 || fmt.Sprint(logged) != "[1 2]" {
		t.Errorf("restarts %d, logged %v; want 3, [1 2]", c.restartsTotal, logged)
	}
}

// TestReplayCacheConcurrent: of many calls with one random at once, exactly one is first.
func TestReplayCacheConcurrent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newReplayCache(time.Minute, func() time.Time { return now })
	var wg sync.WaitGroup
	var first atomic.Int32
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.firstSeen(randomOf(42), now) {
				first.Add(1)
			}
		}()
	}
	wg.Wait()
	if first.Load() != 1 || c.hits != 63 {
		t.Errorf("%d calls were first, %d hits; want 1, 63", first.Load(), c.hits)
	}
}

// TestReplayCacheConfig: maxTimeDiff 0 has no cache; each config its own, which a clone shares.
func TestReplayCacheConfig(t *testing.T) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := &Config{PrivateKey: privateKey.Bytes()}
	if config.GetREALITYConfig().FirstSeen != nil {
		t.Error("a cache without maxTimeDiff")
	}
	config.MaxTimeDiff = 60000
	a, b := config.GetREALITYConfig(), config.GetREALITYConfig()
	now := time.Now()
	if !a.FirstSeen(randomOf(1), now) || !b.FirstSeen(randomOf(1), now) {
		t.Error("two listeners share a cache")
	}
	if a.Clone().FirstSeen(randomOf(1), now) {
		t.Error("a clone has a cache of its own")
	}
	off := newReplayCache(0, time.Now)
	if !off.firstSeen(randomOf(1), now) || !off.firstSeen(randomOf(1), now) {
		t.Error("a cache of window 0 remembers")
	}
}

// TestReplayCacheMemory: three full buckets, the most a listener holds (now's, the one before, the one after), and
// their memory back once they are gone.
func TestReplayCacheMemory(t *testing.T) {
	const w = time.Minute
	now := time.Unix(1_800_000_000, 0)
	c := newReplayCache(w, func() time.Time { return now })
	before := heapAlloc()
	for b := range 3 {
		ct := now.Add(time.Duration(b-1) * w)
		for i := range replayBucketCap {
			c.firstSeen(randomOf(b<<20|i), ct)
		}
	}
	full := heapAlloc()
	used := int64(full) - int64(before)
	t.Logf("three full buckets of %d hellos: %.2f MiB", replayBucketCap, float64(used)/(1<<20))
	if len(c.buckets) != 3 || used > 8<<20 {
		t.Errorf("%d buckets, %d bytes; want 3, at most 8 MiB", len(c.buckets), used)
	}
	now = now.Add(4 * w)
	c.firstSeen(randomOf(-1), now)
	if len(c.buckets) != 1 {
		t.Errorf("%d buckets after expiry, want 1", len(c.buckets))
	}
	freed := int64(full) - int64(heapAlloc())
	if freed < used*3/4 {
		t.Errorf("%d of %d bytes freed after expiry", freed, used)
	}
	runtime.KeepAlive(c)
}

// BenchmarkFirstSeen: the cache on the handshake path, a new hello each time (buckets fill and start again, as on a
// busy node) or the same one (a replay).
func BenchmarkFirstSeen(b *testing.B) {
	now := time.Unix(1_800_000_000, 0)
	b.Run("miss", func(b *testing.B) {
		c := newReplayCache(time.Minute, func() time.Time { return now })
		c.logf = func(uint64) {}
		random := make([]byte, 32)
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			binary.BigEndian.PutUint64(random, uint64(i))
			c.firstSeen(random, now)
		}
	})
	b.Run("hit", func(b *testing.B) {
		c := newReplayCache(time.Minute, func() time.Time { return now })
		random := randomOf(1)
		c.firstSeen(random, now)
		b.ReportAllocs()
		for b.Loop() {
			c.firstSeen(random, now)
		}
	})
}

func randomOf(i int) []byte {
	random := make([]byte, 32)
	binary.BigEndian.PutUint64(random[8:], uint64(i))
	random[0] = 0xff
	return random
}

func heapAlloc() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// replayHarness is a REALITY listener with a cache of window, in front of a target that records its answers, and a
// ClientHello of the fork's own client to forge hellos from.
type replayHarness struct {
	server       *goreality.Config
	addr         string
	results      <-chan error
	sentByTarget func([]byte) bool
	privateKey   *ecdh.PrivateKey
	shortID      []byte
	template     []byte
}

func newReplayHarness(t *testing.T, window time.Duration) *replayHarness {
	t.Helper()
	h := &replayHarness{shortID: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	var target string
	target, h.sentByTarget = recordingTarget(t)
	var err error
	if h.privateKey, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	h.server = (&Config{
		Dest:        target,
		Type:        "tcp",
		ServerNames: []string{"localhost"},
		PrivateKey:  h.privateKey.Bytes(),
		ShortIds:    [][]byte{h.shortID},
		MaxTimeDiff: uint64(window / time.Millisecond),
	}).GetREALITYConfig()
	h.addr, h.results = realityListener(t, h.server)

	rc := &recordingConn{Conn: nopConn{}}
	UClient(rc, &Config{
		Fingerprint: "chrome",
		ServerName:  "localhost",
		PublicKey:   h.privateKey.PublicKey().Bytes(),
		ShortId:     h.shortID,
	}, context.Background(), net.TCPDestination(net.LocalHostIP, 443))
	if h.template, _, err = rc.firstRecords(); err != nil || len(h.template) == 0 {
		t.Fatalf("the client's hello: %v", err)
	}
	return h
}

// forge is the template with a random of its own, sealed as the client seals it with clientTime and shortID.
func (h *replayHarness) forge(t *testing.T, clientTime int64, shortID []byte) []byte {
	t.Helper()
	hello := bytes.Clone(h.template)
	msg := hello[5:] // the handshake message, the AEAD's associated data
	random, sessionID := msg[6:38], msg[39:71]
	if msg[38] != 32 {
		t.Fatal("the template's session id is not 32 bytes")
	}
	rand.Read(random)
	peer := x25519Share(t, msg)
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := h.privateKey.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, shared, random[:20], "REALITY", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	plain := make([]byte, 16)
	copy(plain, []byte{26, 11, 9, 0})
	binary.BigEndian.PutUint32(plain[4:], uint32(clientTime))
	copy(plain[8:], shortID)
	clear(sessionID)
	sealed := aead.Seal(nil, random[20:], plain, msg)
	copy(sessionID, sealed)
	return hello
}

// probe sends hello on a connection of its own and reports whether the answer is the target's.
func (h *replayHarness) probe(t *testing.T, hello []byte) (relayed bool) {
	t.Helper()
	c, err := gonet.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return h.sentByTarget(writeRead(t, c, hello))
}

// wantServer: the server's result for the last connection; "" is REALITY's own handshake, which the probe left.
func (h *replayHarness) wantServer(t *testing.T, reason string) {
	t.Helper()
	select {
	case err := <-h.results:
		if err == nil {
			t.Error("server: a probe completed a handshake")
		} else if got := strings.Contains(err.Error(), authFailed); got != (reason == authFailed) {
			t.Errorf("server: %v, want %q", err, reason)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not finish")
	}
}

// writeRead writes hello to c, reads the first record of the answer and closes c.
func writeRead(t *testing.T, c gonet.Conn, hello []byte) []byte {
	defer c.Close()
	if _, err := c.Write(hello); err != nil {
		t.Error(err)
		return nil
	}
	record, err := readRecord(c)
	if err != nil {
		t.Error(err)
	}
	return record
}

func readRecord(r io.Reader) ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	record := make([]byte, 5+int(binary.BigEndian.Uint16(header[3:])))
	copy(record, header)
	_, err := io.ReadFull(r, record[5:])
	return record, err
}

// x25519Share is the X25519 key the server takes from the hello: the X25519 share, else that in X25519MLKEM768.
func x25519Share(t *testing.T, msg []byte) []byte {
	t.Helper()
	p := 4 + 2 + 32
	vector := func(lenBytes int) []byte {
		if p+lenBytes > len(msg) {
			t.Fatal("a short hello")
		}
		n := 0
		for _, b := range msg[p : p+lenBytes] {
			n = n<<8 | int(b)
		}
		p += lenBytes
		if p+n > len(msg) {
			t.Fatal("a short hello")
		}
		v := msg[p : p+n]
		p += n
		return v
	}
	vector(1) // legacy_session_id
	vector(2) // cipher_suites
	vector(1) // legacy_compression_methods
	exts := vector(2)
	for len(exts) >= 4 {
		typ, n := binary.BigEndian.Uint16(exts), int(binary.BigEndian.Uint16(exts[2:]))
		data := exts[4 : 4+n]
		exts = exts[4+n:]
		if typ != 51 { // key_share
			continue
		}
		var hybrid []byte
		for shares := data[2:]; len(shares) >= 4; {
			group, n := binary.BigEndian.Uint16(shares), int(binary.BigEndian.Uint16(shares[2:]))
			key := shares[4 : 4+n]
			shares = shares[4+n:]
			if group == 0x11ec && n == 1184+32 {
				hybrid = key[1184:]
			} else if group == 0x001d && n == 32 {
				return key
			}
		}
		if hybrid != nil {
			return hybrid
		}
	}
	t.Fatal("no X25519 share in the hello")
	return nil
}

// tamper breaks the session id's tag: the AEAD fails.
func tamper(hello []byte) []byte {
	hello[5+39+31] ^= 1
	return hello
}

// recordingTarget is tlsTarget behind a proxy that remembers the first record the target sends on each connection.
func recordingTarget(t *testing.T) (addr string, sentByTarget func([]byte) bool) {
	t.Helper()
	target := tlsTarget(t, nil, false)
	var mu sync.Mutex
	sent := make(map[string]bool)
	proxy := listen(t)
	go func() {
		for {
			c, err := proxy.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				d, err := gonet.Dial("tcp", target)
				if err != nil {
					return
				}
				defer d.Close()
				go func() {
					io.Copy(d, c)
					d.(*gonet.TCPConn).CloseWrite()
				}()
				record, err := readRecord(d)
				if err != nil {
					return
				}
				mu.Lock()
				sent[string(record)] = true
				mu.Unlock()
				if _, err := c.Write(record); err != nil {
					return
				}
				io.Copy(c, d)
			}()
		}
	}()
	return proxy.Addr().String(), func(record []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		return len(record) > 0 && sent[string(record)]
	}
}

// realityListener runs Server on each connection to it, sends its result and echoes what a client sends after.
func realityListener(t *testing.T, config *goreality.Config) (addr string, results <-chan error) {
	t.Helper()
	ln := listen(t)
	ch := make(chan error, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				conn, err := Server(c, config)
				ch <- err
				if err == nil {
					io.Copy(conn, conn)
				}
			}()
		}
	}()
	return ln.Addr().String(), ch
}

// recordingConn keeps what goes through it, both ways.
type recordingConn struct {
	gonet.Conn
	mu            sync.Mutex
	sent, arrived bytes.Buffer
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.sent.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.arrived.Write(b[:n])
	c.mu.Unlock()
	return n, err
}

// firstRecords: the first record sent and the first received (nil if none came whole).
func (c *recordingConn) firstRecords() (sent, arrived []byte, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sent, err = readRecord(bytes.NewReader(c.sent.Bytes()))
	arrived, _ = readRecord(bytes.NewReader(c.arrived.Bytes()))
	return sent, arrived, err
}

// nopConn takes the client's hello and ends the handshake there.
type nopConn struct{ gonet.Conn }

func (nopConn) Write(b []byte) (int, error)      { return len(b), nil }
func (nopConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (nopConn) Close() error                     { return nil }
func (nopConn) LocalAddr() gonet.Addr            { return &gonet.TCPAddr{} }
func (nopConn) RemoteAddr() gonet.Addr           { return &gonet.TCPAddr{} }
func (nopConn) SetDeadline(time.Time) error      { return nil }
func (nopConn) SetReadDeadline(time.Time) error  { return nil }
func (nopConn) SetWriteDeadline(time.Time) error { return nil }
