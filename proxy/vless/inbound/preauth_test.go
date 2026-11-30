package inbound

// fork: VLESS tells a stream of XHTTP that its user is found (FORK.md, 8).

import (
	gonet "net"
	"sync/atomic"
	"testing"
	"time"
)

// authConn records Authenticated, as a splitConn takes it.
type authConn struct {
	gonet.Conn
	authenticated *atomic.Int32
}

func (c authConn) Authenticated() { c.authenticated.Add(1) }

func TestAuthenticatedOnceTheUserIsFound(t *testing.T) {
	u := newUser(t, "u5", "a06fe789-5ab1-480b-8124-ae4599801ff3")
	stranger := newUser(t, "u6", "b06fe789-5ab1-480b-8124-ae4599801ff3")
	h := newHandler(newValidator(t, u))
	var authenticated atomic.Int32
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	results := serveOn(t, h, &testDispatcher{}, ln, func(c gonet.Conn) (gonet.Conn, error) {
		return authConn{c, &authenticated}, nil
	})
	dial := tcpDialer(ln.Addr().String())

	conn, err := dialWith(dial, stranger)
	if err != nil {
		t.Fatal(err)
	}
	waitResults(t, results, 1, 5*time.Second)
	conn.Close()
	if n := authenticated.Load(); n != 0 {
		t.Fatal("an unknown UUID: Authenticated ", n, " times")
	}

	conn = mustConnectWith(t, dial, u)
	if n := authenticated.Load(); n != 1 {
		t.Fatal("the user: Authenticated ", n, " times")
	}
	conn.Close()
	waitResults(t, results, 1, 5*time.Second)
}
