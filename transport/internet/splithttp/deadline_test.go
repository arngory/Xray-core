package splithttp

// fork: the deadlines of a stream-one connection on the server are its stream's (FORK.md, 8).

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	gonet "net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

// listenH2C serves config over h2c and gives the connections it hands to the
// inbound; dial opens a connection of h2 to it.
func listenH2C(t *testing.T, config *Config) (conns <-chan stat.Connection, dial func() *http2.ClientConn) {
	port := tcp.PickPort()
	c := make(chan stat.Connection, 1024)
	ln, err := ListenXH(context.Background(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: config,
	}, func(conn stat.Connection) { c <- conn })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return c, func() *http2.ClientConn {
		raw, err := gonet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { raw.Close() })
		cc, err := (&http2.Transport{AllowHTTP: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (gonet.Conn, error) {
			return nil, errors.New("one connection")
		}}).NewClientConn(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cc
	}
}

// roundTrip sends a request of stream-one on cc, its body open.
func roundTrip(t *testing.T, cc *http2.ClientConn, config *Config) (*http.Response, *io.PipeWriter) {
	pr, pw := io.Pipe()
	req, err := http.NewRequest("POST", "http://localhost"+config.GetNormalizedPath(), pr)
	if err != nil {
		t.Fatal(err)
	}
	config.FillStreamRequest(req, "", "")
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pw.Close(); resp.Body.Close() })
	return resp, pw
}

func receive(t *testing.T, conns <-chan stat.Connection) stat.Connection {
	t.Helper()
	select {
	case c := <-conns:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no connection")
		return nil
	}
}

func TestStreamOneDeadlines(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one"}
	conns, dial := listenH2C(t, config)
	cc := dial()

	// A read deadline ends a read the client does not answer.
	resp, _ := roundTrip(t, cc, config)
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	conn := receive(t, conns)
	start := time.Now()
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("read: ", err)
	} else if took := time.Since(start); took > 2*time.Second {
		t.Fatal("read ended after ", took)
	}
	conn.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal("response: ", err)
	}

	// The deadline cleared, a read waits for the client's data.
	resp, pw := roundTrip(t, cc, config)
	conn = receive(t, conns)
	conn.SetDeadline(time.Now().Add(50 * time.Millisecond))
	conn.SetDeadline(time.Time{})
	go func() {
		time.Sleep(200 * time.Millisecond)
		pw.Write([]byte("x"))
	}()
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal("read: ", err)
	}

	// Once the stream is over, the deadlines fail and do not touch it.
	pw.CloseWithError(errors.New("gone"))
	resp.Body.Close()
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("read from a stream that is over")
	}
	deadline := time.Now().Add(5 * time.Second)
	for conn.SetReadDeadline(time.Now().Add(time.Second)) == nil {
		if time.Now().After(deadline) {
			t.Fatal("a deadline set on a stream that is over")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := conn.SetWriteDeadline(time.Now()); err == nil {
		t.Fatal("a deadline set on a stream that is over")
	}
}
