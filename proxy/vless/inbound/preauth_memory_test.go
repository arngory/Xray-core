package inbound

// fork: what a stream of XHTTP holds on the server before its UUID, measured (FORK.md, 8).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/hex"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

// memStreamsPerConn is how many streams the client opens on a connection, under
// the 128 of serverPreAuthStreams.
const memStreamsPerConn = 100

// Each measurement of TestXHTTPPreAuthMemory has a server of its own, in a
// process that measured nothing before, and its client runs in another, so
// that its memory is not the server's.
const (
	memServerEnv = "XRAY_TEST_PREAUTH_MEMORY_SERVER"
	memClientEnv = "XRAY_TEST_PREAUTH_MEMORY_CLIENT" // the server's address
	memModeEnv   = "XRAY_TEST_PREAUTH_MEMORY_MODE"
	memNEnv      = "XRAY_TEST_PREAUTH_MEMORY_N"
	memKeyEnv    = "XRAY_TEST_PREAUTH_MEMORY_KEY" // the client's key of VLESS Encryption
)

// TestXHTTPPreAuthMemory measures what the server holds for a stream of
// stream-one that waits for its UUID: the stream of h2, the request, ServeHTTP's
// goroutine, the connection, and VLESS's Process. Over h2c: REALITY's state
// is the connection's, not the stream's. A client in another process opens N
// streams, 100 a connection; the server's HeapInuse + StackInuse after a GC,
// once they all wait, less that once the connections are open, over N. Without
// -race, which makes both bigger. It checks nothing and takes some 10 s, so it
// runs only with XRAY_TEST_MEASURE=1. In three states: VLESS without VLESS Encryption, where Process waits in the read
// of the request's first 8 KiB; VLESS Encryption whose client sent nothing,
// where it waits in the read of the client's hello; and VLESS Encryption whose
// 1-RTT handshake is done, where it waits in the read of the first 8 KiB again,
// over the encrypted connection, and the ticket's session (FORK.md, 9) is kept.
func TestXHTTPPreAuthMemory(t *testing.T) {
	if os.Getenv("XRAY_TEST_MEASURE") != "1" {
		t.Skip("a measure, not a check: XRAY_TEST_MEASURE=1 runs it")
	}
	for _, mode := range []string{"plain", "enc-silent", "enc-1rtt"} {
		for _, n := range []int{1000, 4000} {
			cmd := exec.Command(os.Args[0], "-test.run=^TestXHTTPPreAuthMemoryServer$")
			cmd.Env = append(os.Environ(), memServerEnv+"=1", memModeEnv+"="+mode, memNEnv+"="+strconv.Itoa(n))
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(mode, ", N = ", n, ": ", err, "\n", string(out))
			}
			var m preAuthMemory
			if _, err := fmt.Sscanf(string(out[bytes.Index(out, []byte("memory "))+len("memory "):]), "%g %g %g %g", &m.heap, &m.stack, &m.goroutines, &m.conn); err != nil {
				t.Fatal(mode, ", N = ", n, ": ", err, "\n", string(out))
			}
			t.Logf("%s, N = %d: %.0f bytes (%.1f KiB) a stream: heap %.1f KiB, stacks %.1f KiB; %.2f goroutines; "+
				"a connection %.1f KiB", mode, n, m.heap+m.stack, (m.heap+m.stack)/1024, m.heap/1024, m.stack/1024,
				m.goroutines, m.conn/1024)
		}
	}
}

// TestXHTTPPreAuthMemoryServer is a server of TestXHTTPPreAuthMemory, in its
// own process: it says "memory", what a stream holds, and ends.
func TestXHTTPPreAuthMemoryServer(t *testing.T) {
	if os.Getenv(memServerEnv) == "" {
		t.Skip("a server of TestXHTTPPreAuthMemory")
	}
	n, _ := strconv.Atoi(os.Getenv(memNEnv))
	m := measurePreAuthMemory(t, os.Getenv(memModeEnv), n)
	fmt.Println("memory", m.heap, m.stack, m.goroutines, m.conn)
}

// preAuthMemory is what a stream holds: HeapInuse and StackInuse, and
// goroutines; and what a connection of h2c without streams holds.
type preAuthMemory struct{ heap, stack, goroutines, conn float64 }

func measurePreAuthMemory(t *testing.T, mode string, n int) preAuthMemory {
	config := xhttpConfig()
	config.ServerPreAuthRate = -1    // all from 127.0.0.1
	config.ServerPreAuthCeiling = -1 // all of them
	waiting := new(atomic.Int32)
	conns := make(chan stat.Connection, n)
	port := tcp.PickPort()
	ln, err := splithttp.ListenXH(context.Background(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: config,
	}, func(c stat.Connection) { conns <- c })
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	h := newHandler(newValidator(t, newUser(t, "u", "a06fe789-5ab1-480b-8124-ae4599801ff3")))
	var key []byte
	if mode != "plain" {
		seed := make([]byte, mlkem.SeedSize)
		for i := range seed {
			seed[i] = byte(i)
		}
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			t.Fatal(err)
		}
		server := &encryption.ServerInstance{}
		if err := server.Init([][]byte{seed}, 0, 600, 0, ""); err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		h.decryption = server
		key = dk.EncapsulationKey().Bytes()
	}
	// As the inbound's worker: a goroutine for each connection, and Process.
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case c := <-conns:
				waiting.Add(1)
				go func() {
					ctx, cancel := context.WithCancel(context.Background())
					ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "test", Conn: c})
					h.Process(ctx, net.Network_TCP, c, &testDispatcher{})
					cancel()
					c.Close()
				}()
			case <-done:
				return
			}
		}
	}()

	measure := func() preAuthMemory {
		time.Sleep(500 * time.Millisecond) // the server's goroutines settle
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return preAuthMemory{heap: float64(m.HeapInuse), stack: float64(m.StackInuse), goroutines: float64(runtime.NumGoroutine())}
	}
	idle := measure()

	cmd := exec.Command(os.Args[0], "-test.run=^TestXHTTPPreAuthMemoryClient$")
	cmd.Env = append(os.Environ(),
		memServerEnv+"=", memClientEnv+"="+ln.Addr().String(), memModeEnv+"="+mode, memNEnv+"="+strconv.Itoa(n), memKeyEnv+"="+hex.EncodeToString(key))
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer stdin.Close()
	lines := bufio.NewScanner(stdout)
	expect := func(want string) {
		for lines.Scan() {
			if lines.Text() == want {
				return
			}
		}
		t.Fatal("the client did not say ", want)
	}

	expect("conns")
	before := measure()
	io.WriteString(stdin, "go\n")
	expect("streams")
	for deadline := time.Now().Add(30 * time.Second); waiting.Load() < int32(n); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(waiting.Load(), " of ", n, " streams given to VLESS")
		}
	}
	after := measure()
	return preAuthMemory{
		heap:       (after.heap - before.heap) / float64(n),
		stack:      (after.stack - before.stack) / float64(n),
		goroutines: (after.goroutines - before.goroutines) / float64(n),
		conn:       (before.heap + before.stack - idle.heap - idle.stack) / float64((n+memStreamsPerConn-1)/memStreamsPerConn),
	}
}

// TestXHTTPPreAuthMemoryClient is the client of TestXHTTPPreAuthMemory, in its
// own process: it opens the connections, says "conns", waits for a line, opens
// the streams, says "streams", and holds them until its input ends.
func TestXHTTPPreAuthMemoryClient(t *testing.T) {
	addr := os.Getenv(memClientEnv)
	if addr == "" {
		t.Skip("the client of TestXHTTPPreAuthMemory")
	}
	mode := os.Getenv(memModeEnv)
	n, _ := strconv.Atoi(os.Getenv(memNEnv))
	var client *encryption.ClientInstance
	if mode == "enc-1rtt" {
		key, _ := hex.DecodeString(os.Getenv(memKeyEnv))
		client = &encryption.ClientInstance{}
		if err := client.Init([][]byte{key}, 0, 0, ""); err != nil { // no 0-RTT: each its 1-RTT
			t.Fatal(err)
		}
	}

	ccs := make([]*http2.ClientConn, (n+memStreamsPerConn-1)/memStreamsPerConn)
	for i := range ccs {
		raw, err := gonet.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if ccs[i], err = (&http2.Transport{AllowHTTP: true}).NewClientConn(raw); err != nil {
			t.Fatal(err)
		}
		if err := ccs[i].Ping(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("conns")
	in := bufio.NewScanner(os.Stdin)
	in.Scan()

	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := range n {
		cc := ccs[i/memStreamsPerConn]
		wg.Go(func() {
			if client == nil {
				resp, _, err := openStream(cc, "")
				if err != nil || resp.StatusCode != http.StatusOK {
					failed.Add(1)
				}
				return
			}
			conn, err := streamConn(cc, func() {})
			if err == nil {
				_, err = client.Handshake(conn)
			}
			if err != nil {
				failed.Add(1)
			}
		})
	}
	wg.Wait()
	if failed.Load() > 0 {
		t.Fatal(failed.Load(), " streams failed")
	}
	fmt.Println("streams")
	for in.Scan() {
	}
}
