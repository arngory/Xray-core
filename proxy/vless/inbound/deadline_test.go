package inbound

// fork: the handshake's deadline covers VLESS Encryption's handshake (FORK.md, 5), on a stream of XHTTP too (8).

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	gonet "net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/transport/internet/reality"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// shortHandshake is the default policy with a short handshake timeout.
type shortHandshake struct {
	policy.DefaultManager
	timeout time.Duration
}

func (m shortHandshake) ForLevel(level uint32) policy.Session {
	s := m.DefaultManager.ForLevel(level)
	s.Timeouts.Handshake = m.timeout
	return s
}

// TestEncryptionHandshakeDeadline: a client that gets through the transport's
// security and then sends nothing, not even VLESS Encryption's handshake, is
// dropped at the handshake's deadline: over XHTTP, its stream.
func TestEncryptionHandshakeDeadline(t *testing.T) {
	const timeout = 300 * time.Millisecond
	for _, tr := range testTransports(t) {
		t.Run(tr.name, func(t *testing.T) {
			h := newHandler(newValidator(t, newUser(t, "u5", "a06fe789-5ab1-480b-8124-ae4599801ff3")))
			h.policyManager = shortHandshake{timeout: timeout}
			h.decryption, _ = newEncryption(t, 0)
			ln := tr.listen(t)
			results := serveOn(t, h, &testDispatcher{}, ln, tr.server)

			raw, err := gonet.Dial(ln.Addr().Network(), ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			conn := raw
			if tr.client != nil {
				if conn, err = tr.client(raw); err != nil {
					t.Fatal(err)
				}
			}
			defer conn.Close()
			start := time.Now()
			errs := waitResults(t, results, 1, 10*timeout+5*time.Second)
			if errs[0] == nil {
				t.Fatal("Process returned no error")
			}
			t.Log("dropped after ", time.Since(start), ": ", errs[0])
			waitClosed(t, conn, time.Second)
		})
	}
}

// h2StreamConn is a stream of h2, spoken by hand: its writes are DATA, it
// never reads.
type h2StreamConn struct {
	gonet.Conn
	fr *http2.Framer
	id uint32
}

func (c h2StreamConn) Write(b []byte) (int, error) {
	if err := c.fr.WriteData(c.id, false, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c h2StreamConn) Read([]byte) (int, error) { select {} }

// TestEncryptionHandshakeDeadlineWindow0: over XHTTP, a client that gives the
// server no window (SETTINGS_INITIAL_WINDOW_SIZE 0, no WINDOW_UPDATE) and sends
// VLESS Encryption's 1-RTT hello, or a 0-RTT one with a ticket the server does
// not know: the server's answer, its hello or its noise, cannot be written.
// The handshake's deadline ends that write, and the stream is reset.
func TestEncryptionHandshakeDeadlineWindow0(t *testing.T) {
	const timeout = 300 * time.Millisecond
	for _, zeroRTT := range []bool{false, true} {
		t.Run(map[bool]string{false: "1-RTT", true: "0-RTT"}[zeroRTT], func(t *testing.T) {
			realityServer, realityClient := newREALITY(t, newTLSConfig(t))
			h := newHandler(newValidator(t, newUser(t, "u5", "a06fe789-5ab1-480b-8124-ae4599801ff3")))
			h.policyManager = shortHandshake{timeout: timeout}
			var client *encryption.ClientInstance
			h.decryption, client = newEncryption(t, 0)
			if zeroRTT { // a ticket the server never gave
				client.Expire = time.Now().Add(time.Hour)
				client.PfsKey = make([]byte, 64)
				client.Ticket = make([]byte, 16)
				rand.Read(client.PfsKey)
				rand.Read(client.Ticket)
			}
			ln := listenXHTTP(t, realityServer)
			results := serveOn(t, h, &testDispatcher{}, ln, nil)

			raw, err := gonet.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			addr := raw.RemoteAddr().(*gonet.TCPAddr)
			tc, err := reality.UClient(raw, realityClient, context.Background(), net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(tc, http2.ClientPreface); err != nil {
				t.Fatal(err)
			}
			fr := http2.NewFramer(tc, tc)
			if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest("POST", "https://localhost"+xhttpPath+"/", nil)
			xhttpConfig().FillStreamRequest(req, "", "")
			var block bytes.Buffer
			enc := hpack.NewEncoder(&block)
			for _, f := range [][2]string{{":method", "POST"}, {":scheme", "https"}, {":authority", "localhost"}, {":path", req.URL.Path}} {
				enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
			}
			for k, vs := range req.Header {
				for _, v := range vs {
					enc.WriteField(hpack.HeaderField{Name: strings.ToLower(k), Value: v})
				}
			}
			if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
				t.Fatal(err)
			}

			// Frames are read here, so the hello is written from another
			// goroutine, which then never reads.
			go func() {
				cc, err := client.Handshake(h2StreamConn{tc, fr, 1})
				if err == nil && zeroRTT {
					cc.Write([]byte{1}) // 0-RTT's hello goes with the first data
				}
			}()

			start := time.Now()
			tc.SetReadDeadline(time.Now().Add(10*timeout + 5*time.Second))
			for {
				f, err := fr.ReadFrame()
				if err != nil {
					t.Fatal("no end of the stream after ", time.Since(start), ": ", err)
				}
				if f, ok := f.(*http2.RSTStreamFrame); ok && f.StreamID == 1 {
					t.Log("stream reset with ", f.ErrCode, " after ", time.Since(start))
					break
				}
				if f.Header().StreamID == 1 && f.Header().Flags.Has(http2.FlagDataEndStream) {
					t.Log("stream ended after ", time.Since(start))
					break
				}
			}
			errs := waitResults(t, results, 1, 5*time.Second)
			if errs[0] == nil {
				t.Fatal("Process returned no error")
			}
			t.Log("Process: ", errs[0])
		})
	}
}
