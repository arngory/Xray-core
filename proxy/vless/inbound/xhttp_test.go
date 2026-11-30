package inbound

// fork: VLESS over XHTTP in stream-one over REALITY, raycontrol's form A (FORK.md, 8).

import (
	"context"
	"errors"
	"io"
	gonet "net"
	"net/http"
	"sync"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

const xhttpPath = "/x"

func xhttpConfig() *splithttp.Config {
	return &splithttp.Config{Path: xhttpPath, Mode: "stream-one"}
}

// xhttpTransport is VLESS over XHTTP in stream-one over REALITY: a dial is a
// connection of its own, with one stream.
func xhttpTransport(t *testing.T) testTransport {
	realityServer, realityClient := newREALITY(t, newTLSConfig(t))
	return testTransport{
		name: "xhttp",
		listen: func(t *testing.T) gonet.Listener {
			return listenXHTTP(t, realityServer)
		},
		client: func(c gonet.Conn) (gonet.Conn, error) {
			return dialXHTTP(c, realityClient)
		},
		raw: "*splithttp.splitConn",
	}
}

// xhttpListener gives the streams of an XHTTP listener as its connections.
type xhttpListener struct {
	ln     internet.Listener
	addr   gonet.Addr
	conns  chan stat.Connection
	done   chan struct{}
	closed sync.Once
}

func listenXHTTP(t *testing.T, realityServer *reality.Config) *xhttpListener {
	// As the listener does, and waited for: else REALITY's first handshake
	// to the target may sleep 5 s for it.
	goreality.DetectPostHandshakeRecordsLens(realityServer.GetREALITYConfig())
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if v, _ := goreality.GlobalPostHandshakeRecordsLens.Load(realityServer.Dest + " localhost 2"); v != nil {
			if _, ok := v.([]int); ok {
				break
			}
		}
	}
	port := tcp.PickPort()
	l := &xhttpListener{
		addr:  &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: int(port)},
		conns: make(chan stat.Connection),
		done:  make(chan struct{}),
	}
	var err error
	l.ln, err = splithttp.ListenXH(context.Background(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: xhttpConfig(),
		SecurityType:     "reality",
		SecuritySettings: realityServer,
	}, func(c stat.Connection) {
		select {
		case l.conns <- c:
		case <-l.done:
			c.Close()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *xhttpListener) Accept() (gonet.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, gonet.ErrClosed
	}
}

func (l *xhttpListener) Close() error {
	l.closed.Do(func() {
		close(l.done)
		l.ln.Close()
	})
	return nil
}

func (l *xhttpListener) Addr() gonet.Addr { return l.addr }

// dialXHTTP opens a stream of stream-one over REALITY on raw, as the client
// of XHTTP does, and returns it as a connection: its writes are the request's
// body, its reads the response's. The stream's headers are sent at once.
func dialXHTTP(raw gonet.Conn, realityClient *reality.Config) (gonet.Conn, error) {
	addr := raw.RemoteAddr().(*gonet.TCPAddr)
	tc, err := reality.UClient(raw, realityClient, context.Background(), net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port)))
	if err != nil {
		return nil, err
	}
	cc, err := (&http2.Transport{}).NewClientConn(tc)
	if err != nil {
		return nil, err
	}
	conn, err := streamConn(cc, func() { tc.Close() })
	if err != nil {
		tc.Close()
	}
	return conn, err
}

// streamConn opens a stream of stream-one on cc and returns it as a
// connection; its close calls closed.
func streamConn(cc *http2.ClientConn, closed func()) (gonet.Conn, error) {
	resp, body, err := openStream(cc, "")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		body.Close()
		resp.Body.Close()
		return nil, errors.New("XHTTP: " + resp.Status)
	}
	// A pipe for the deadlines and the close of a net.Conn.
	client, server := gonet.Pipe()
	go func() {
		io.Copy(server, resp.Body)
		server.Close()
	}()
	go func() {
		io.Copy(body, server)
		body.Close()
		resp.Body.Close()
		closed()
	}()
	return client, nil
}

// openStream opens a stream of stream-one on cc, and returns its response and
// the writer of its body. A session id makes it a request of another mode.
func openStream(cc *http2.ClientConn, sessionId string) (*http.Response, *io.PipeWriter, error) {
	pr, pw := io.Pipe()
	req, err := http.NewRequest("POST", "https://localhost"+xhttpPath+"/", pr)
	if err != nil {
		return nil, nil, err
	}
	xhttpConfig().FillStreamRequest(req, sessionId, "")
	resp, err := cc.RoundTrip(req)
	if err != nil {
		pw.Close()
		return nil, nil, err
	}
	return resp, pw, nil
}

// TestXHTTPPreAuthStreams: of the streams of a connection, those whose user
// VLESS found leave the 128 that may wait for their UUID.
func TestXHTTPPreAuthStreams(t *testing.T) {
	realityServer, realityClient := newREALITY(t, newTLSConfig(t))
	u := newUser(t, "u5", "a06fe789-5ab1-480b-8124-ae4599801ff3")
	h := newHandler(newValidator(t, u))
	ln := listenXHTTP(t, realityServer)
	serveOn(t, h, &testDispatcher{}, ln, nil)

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
	cc, err := (&http2.Transport{}).NewClientConn(tc)
	if err != nil {
		t.Fatal(err)
	}

	// Two streams of the user, then silent ones.
	for range 2 {
		mustConnectWith(t, func() (gonet.Conn, error) { return streamConn(cc, func() {}) }, u)
	}
	statuses := make(map[int]int)
	for range 130 {
		resp, body, err := openStream(cc, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { body.Close(); resp.Body.Close() })
		statuses[resp.StatusCode]++
	}
	if statuses[http.StatusOK] != 128 || statuses[http.StatusTooManyRequests] != 2 {
		t.Fatal("statuses: ", statuses)
	}
}
