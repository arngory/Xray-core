package encryption

// fork: the sessions of tickets and their 0-RTT keys have a budget (FORK.md, 9).

import (
	"crypto/mlkem"
	"crypto/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPadding has no gaps: the default sleeps up to 111 ms a handshake.
const testPadding = "100-111-1111"

// newInstances returns both sides of VLESS Encryption ("native", tickets of
// 600 s), the client's without 0-RTT if zeroRTT is false.
func newInstances(t testing.TB, zeroRTT bool) (*ServerInstance, *ClientInstance) {
	seed := make([]byte, mlkem.SeedSize)
	rand.Read(seed)
	key, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	if err := server.Init([][]byte{seed}, 0, 600, 0, testPadding); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	var seconds uint32
	if zeroRTT {
		seconds = 1
	}
	client := newClient(t, key.EncapsulationKey().Bytes(), seconds)
	return server, client
}

func newClient(t testing.TB, publicKey []byte, seconds uint32) *ClientInstance {
	client := &ClientInstance{}
	if err := client.Init([][]byte{publicKey}, 0, seconds, testPadding); err != nil {
		t.Fatal(err)
	}
	return client
}

// handshake runs a handshake of client with server and returns the server's
// error. The client writes a byte, which 0-RTT needs to send its hello, and
// reads the server's answer to it, which marks an expired ticket.
func handshake(server *ServerInstance, client *ClientInstance) error {
	c, s := pipePair()
	defer c.Close()
	defer s.Close()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		cc, err := client.Handshake(c)
		if err != nil {
			return
		}
		if _, err := cc.Write([]byte{1}); err != nil {
			return
		}
		cc.Read(make([]byte, 1))
	}()
	sc, err := server.Handshake(s, nil)
	if err == nil {
		// The client's byte, then an answer.
		if _, err = sc.Read(make([]byte, 1)); err == nil {
			_, err = sc.Write([]byte{1})
		}
	} else {
		// The client reads the answer, or fails, before its end is closed.
		select {
		case <-clientDone:
		case <-time.After(5 * time.Second):
		}
		s.Close()
	}
	<-clientDone
	return err
}

// asyncConn writes through a goroutine: net.Pipe has no buffer, both sides of
// a handshake write before they read, and a client reads only the header of
// the server's answer to an expired ticket. Its close drops what is unsent.
type asyncConn struct {
	net.Conn
	ch   chan []byte
	done chan struct{}
	once sync.Once
}

func newAsyncConn(c net.Conn) *asyncConn {
	a := &asyncConn{Conn: c, ch: make(chan []byte, 64), done: make(chan struct{})}
	go func() {
		for {
			select {
			case b := <-a.ch:
				if _, err := c.Write(b); err != nil {
					return
				}
			case <-a.done:
				return
			}
		}
	}()
	return a
}

func (a *asyncConn) Write(b []byte) (int, error) {
	select {
	case a.ch <- append([]byte(nil), b...):
		return len(b), nil
	case <-a.done:
		return 0, net.ErrClosed
	}
}

func (a *asyncConn) Close() error {
	a.once.Do(func() { close(a.done) })
	return a.Conn.Close()
}

// pipePair is a connection in memory, both its ends.
func pipePair() (client, server net.Conn) {
	c, s := net.Pipe()
	return newAsyncConn(c), newAsyncConn(s)
}

func entries(i *ServerInstance) (sessions, keys, counted int64) {
	i.RWLock.RLock()
	defer i.RWLock.RUnlock()
	for _, s := range i.Sessions {
		sessions++
		keys += s.keys.Load()
	}
	return sessions, keys, i.entries.Load()
}

// checkEntries checks the count of the budget against the table.
func checkEntries(t *testing.T, i *ServerInstance, want int64) {
	t.Helper()
	sessions, keys, counted := entries(i)
	if counted != sessions+keys {
		t.Fatal("entries counted ", counted, ", in the table ", sessions, " sessions and ", keys, " keys")
	}
	if want >= 0 && counted != want {
		t.Fatal(counted, " entries, want ", want)
	}
	i.RWLock.RLock()
	defer i.RWLock.RUnlock()
	if len(i.Tickets) != len(i.Sessions) {
		t.Fatal(len(i.Tickets), " tickets for ", len(i.Sessions), " sessions")
	}
}

func newTicket() (ticket [16]byte) {
	rand.Read(ticket[:])
	return
}

func isExpired(err error) bool { return err != nil && strings.Contains(err.Error(), "expired ticket") }

// TestSessionBudget: 1-RTT handshakes past the budget evict the oldest
// sessions, and a client whose session was evicted makes a new one.
func TestSessionBudget(t *testing.T) {
	server, client := newInstances(t, true)
	if err := handshake(server, client); err != nil { // 1-RTT
		t.Fatal(err)
	}
	if err := handshake(server, client); err != nil { // 0-RTT
		t.Fatal(err)
	}
	checkEntries(t, server, 2)

	// What a 1-RTT handshake does with its session, 70,000 times: as many real
	// ones take some 15 s.
	tickets := make([][16]byte, 70000)
	for j := range tickets {
		tickets[j] = newTicket()
		server.addSession(tickets[j], make([]byte, 64))
	}
	checkEntries(t, server, sessionBudget)
	if server.Sessions[tickets[70000-sessionBudget-1]] != nil || server.Sessions[tickets[70000-sessionBudget]] == nil {
		t.Fatal("not the oldest evicted")
	}
	if server.Tickets[0] != tickets[70000-sessionBudget] {
		t.Fatal("Tickets does not start at the oldest session")
	}

	// The client's ticket is gone: its 0-RTT gets the answer to an expired
	// ticket, and its next handshake is a 1-RTT that makes a session.
	if err := handshake(server, client); !isExpired(err) {
		t.Fatal("0-RTT on an evicted ticket: ", err)
	}
	if err := handshake(server, client); err != nil {
		t.Fatal("1-RTT after: ", err)
	}
	if server.Sessions[[16]byte(client.Ticket)] == nil {
		t.Fatal("no session for the client's new ticket")
	}
	if err := handshake(server, client); err != nil {
		t.Fatal("0-RTT on the new ticket: ", err)
	}
	checkEntries(t, server, sessionBudget)
}

// TestSessionKeys: a session takes 1024 0-RTT keys; the next 0-RTT on its
// ticket gets the answer to an expired ticket, and the client makes a new
// session with 1-RTT.
func TestSessionKeys(t *testing.T) {
	server, client := newInstances(t, true)
	if err := handshake(server, client); err != nil { // 1-RTT
		t.Fatal(err)
	}
	first := [16]byte(client.Ticket)
	for j := range maxSessionKeys {
		if err := handshake(server, client); err != nil {
			t.Fatal("0-RTT ", j+1, ": ", err)
		}
	}
	checkEntries(t, server, 1+maxSessionKeys)
	if err := handshake(server, client); !isExpired(err) {
		t.Fatal("0-RTT ", maxSessionKeys+1, ": ", err)
	}
	checkEntries(t, server, 1+maxSessionKeys)
	if err := handshake(server, client); err != nil {
		t.Fatal("1-RTT after: ", err)
	}
	if [16]byte(client.Ticket) == first || server.Sessions[[16]byte(client.Ticket)] == nil {
		t.Fatal("no new session")
	}
	checkEntries(t, server, 2+maxSessionKeys)

	// A key seen is a replay, and counts once.
	s := server.Sessions[[16]byte(client.Ticket)]
	key := [32]byte{1}
	if _, replay := server.addKey(s, key); replay {
		t.Fatal("a new key taken for a replay")
	}
	if _, replay := server.addKey(s, key); !replay {
		t.Fatal("a replay taken")
	}
	checkEntries(t, server, 3+maxSessionKeys)
}

// TestReapByIssueTime: the reaper takes the sessions by the time of their
// ticket, past evicted ones. Upstream's took them up to the ticket it noted
// for the minute; with that one evicted, it took them all.
func TestReapByIssueTime(t *testing.T) {
	server, _ := newInstances(t, false)
	now := time.Unix(1_000_000_020, 0) // a minute and 20 s
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	var old, recent [][16]byte
	for range 3 {
		old = append(old, newTicket())
		server.addSession(old[len(old)-1], nil)
	}
	now = now.Add(5 * time.Minute)
	for range 3 {
		recent = append(recent, newTicket())
		server.addSession(recent[len(recent)-1], nil)
	}
	// The three old ones evicted, the last of them the one upstream noted.
	server.RWLock.Lock()
	for range 3 {
		server.dropFirstLocked()
	}
	server.RWLock.Unlock()
	checkEntries(t, server, 3)

	// The minute upstream's reaper would have reached for the old ones:
	// the recent ones stay.
	reap := func(at time.Time) {
		server.RWLock.Lock()
		server.reapLocked(at)
		server.RWLock.Unlock()
	}
	reap(time.Unix(((1_000_000_020+600)/60+2)*60, 0))
	for _, ticket := range recent {
		if server.Sessions[ticket] == nil {
			t.Fatal("a session reaped before its time")
		}
	}
	checkEntries(t, server, 3)

	// Their time: 600 s and 2 min after their ticket, and not a second before.
	reap(now.Add(600*time.Second + 2*time.Minute - time.Second))
	checkEntries(t, server, 3)
	reap(now.Add(600*time.Second + 2*time.Minute))
	checkEntries(t, server, 0)
}

// TestKeyIntoEvictedSession: a 0-RTT handshake whose session is evicted
// between its lookup and its key gets the answer to an expired ticket, and the
// key is not counted.
func TestKeyIntoEvictedSession(t *testing.T) {
	server, client := newInstances(t, true)
	if err := handshake(server, client); err != nil { // 1-RTT
		t.Fatal(err)
	}
	testHookAddKey = func(s *ServerSession) {
		server.RWLock.Lock()
		for !s.evicted {
			server.dropFirstLocked()
		}
		server.RWLock.Unlock()
	}
	t.Cleanup(func() { testHookAddKey = nil })
	if err := handshake(server, client); !isExpired(err) {
		t.Fatal("0-RTT into an evicted session: ", err)
	}
	checkEntries(t, server, 0)
}

// TestSessionsConcurrent: handshakes at once, 0-RTT ones on shared tickets,
// with the budget small enough to evict: the count stays the table's.
func TestSessionsConcurrent(t *testing.T) {
	server, _ := newInstances(t, false)
	publicKey := server.NfsSKeys[0].(*mlkem.DecapsulationKey768).EncapsulationKey().Bytes()
	var wg sync.WaitGroup
	for range 16 {
		client := newClient(t, publicKey, 1)
		wg.Go(func() {
			for range 50 {
				handshake(server, client)
			}
		})
	}
	wg.Go(func() {
		for range 2 * sessionBudget {
			server.addSession(newTicket(), nil)
		}
	})
	wg.Wait()
	checkEntries(t, server, -1)
}
