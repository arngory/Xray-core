package encryption

// fork: what a client's 1-RTT hello may make the server hold (FORK.md, 9).

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// newServerKey returns a server of VLESS Encryption ("native", one ML-KEM-768
// key, tickets of 600 s) and its public key.
func newServerKey(t *testing.T) (*ServerInstance, *mlkem.EncapsulationKey768) {
	seed := make([]byte, mlkem.SeedSize)
	rand.Read(seed)
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	if err := server.Init([][]byte{seed}, 0, 600, 0, testPadding); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server, dk.EncapsulationKey()
}

// craftedHello is a client's 1-RTT hello to key as ClientInstance.Handshake
// writes it, but its key exchange of length bytes (its keys and zeros, then
// the tag), and no padding.
func craftedHello(t *testing.T, key *mlkem.EncapsulationKey768, length int) []byte {
	nfsKey, ciphertext := key.Encapsulate()
	iv := make([]byte, 16)
	rand.Read(iv)
	hello := append(iv, ciphertext...)
	aead := NewAEAD(iv, nfsKey, true)
	hello = aead.Seal(hello, nil, EncodeLength(length), nil)
	pfs, _ := mlkem.GenerateKey768()
	x25519, _ := ecdh.X25519().GenerateKey(rand.Reader)
	body := make([]byte, length-16)
	copy(body, pfs.EncapsulationKey().Bytes())
	copy(body[1184:], x25519.PublicKey().Bytes())
	return aead.Seal(hello, nil, body, nil)
}

// serverAnswers writes hello to server and returns its error, or nil if it
// answered with its hello within a second.
func serverAnswers(t *testing.T, server *ServerInstance, hello []byte) error {
	c, s := pipePair()
	defer c.Close()
	defer s.Close()
	errs := make(chan error, 1)
	go func() {
		_, err := server.Handshake(s, nil)
		errs <- err
	}()
	c.Write(hello)
	answered := make(chan struct{})
	go func() {
		if _, err := io.ReadFull(c, make([]byte, 1088+32+16)); err == nil {
			close(answered)
		}
	}()
	select {
	case err := <-errs:
		return err
	case <-answered:
		return nil
	case <-time.After(5 * time.Second):
		t.Fatal("neither answered nor refused")
		return nil
	}
}

// TestHelloLength: a key exchange longer than the fork's client sends is
// refused, before the server waits for it; the longest it sends is taken.
func TestHelloLength(t *testing.T) {
	server, key := newServerKey(t)
	if err := serverAnswers(t, server, craftedHello(t, key, maxPfsKeyExchangeLength)); err != nil {
		t.Fatal("the longest key exchange: ", err)
	}
	for _, length := range []int{maxPfsKeyExchangeLength + 1, 65535} {
		err := serverAnswers(t, server, craftedHello(t, key, length)[:16+1088+18])
		if err == nil || !strings.Contains(err.Error(), "too long length") {
			t.Fatal("a key exchange of ", length, ": ", err)
		}
	}
	if err := serverAnswers(t, server, craftedHello(t, key, maxPfsKeyExchangeLength-1)); err == nil {
		t.Fatal("a key exchange too short taken")
	}
}

// TestHelloLargestPadding: a client with the largest padding its config takes
// (65,553 bytes, a record of 65,535) still connects, in each mode of XOR.
func TestHelloLargestPadding(t *testing.T) {
	const padding = "100-65553-65553"
	if err := ParsePadding("100-65554-65554", new([][3]int), new([][3]int)); err == nil {
		t.Fatal("a padding past the largest taken")
	}
	for _, xorMode := range []uint32{0, 1, 2} {
		seed := make([]byte, mlkem.SeedSize)
		rand.Read(seed)
		dk, _ := mlkem.NewDecapsulationKey768(seed)
		server := &ServerInstance{}
		if err := server.Init([][]byte{seed}, xorMode, 600, 0, testPadding); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { server.Close() })
		client := &ClientInstance{}
		if err := client.Init([][]byte{dk.EncapsulationKey().Bytes()}, xorMode, 0, padding); err != nil {
			t.Fatal(err)
		}
		if err := handshake(server, client); err != nil {
			t.Fatal("xor ", xorMode, ": ", err)
		}
	}
}

// readSizes records the largest buffer a Read was given.
type readSizes struct {
	net.Conn
	mu  sync.Mutex
	max int
}

func (r *readSizes) Read(b []byte) (int, error) {
	r.mu.Lock()
	r.max = max(r.max, len(b))
	r.mu.Unlock()
	return r.Conn.Read(b)
}

// truncated writes its first n bytes, and drops the rest.
type truncated struct {
	net.Conn
	n int
}

func (c *truncated) Write(b []byte) (int, error) {
	if k := min(len(b), c.n); k > 0 {
		if _, err := c.Conn.Write(b[:k]); err != nil {
			return 0, err
		}
		c.n -= k
	}
	return len(b), nil
}

// TestHelloPaddingGrows: a client that declares 65,535 bytes of padding and
// sends none holds no buffer of them: it grows as they come.
func TestHelloPaddingGrows(t *testing.T) {
	server, key := newServerKey(t)
	client := &ClientInstance{}
	if err := client.Init([][]byte{key.Bytes()}, 0, 0, "100-65553-65553"); err != nil {
		t.Fatal(err)
	}
	c, s := pipePair()
	defer c.Close()
	defer s.Close()
	rs := &readSizes{Conn: s}
	done := make(chan error, 1)
	go func() { _, err := server.Handshake(rs, nil); done <- err }()
	// The hello and the header of its padding, not the padding.
	go client.Handshake(&truncated{Conn: c, n: 16 + 1088 + 18 + maxPfsKeyExchangeLength + 18})
	// The server reaches the padding's read: readGrowing's first read is
	// 4 KiB, the only read of that size; every earlier one is at most 1232.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		rs.mu.Lock()
		got := rs.max
		rs.mu.Unlock()
		if got == 4096 {
			break
		}
		if got > 4096 {
			t.Fatal("a read of ", got, " bytes, for padding never sent")
		}
		select {
		case err := <-done:
			t.Fatal("the server ended before the padding's read: ", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the server never reached the padding's read (largest read ", got, ")")
		}
	}
	time.Sleep(100 * time.Millisecond) // still waiting in that read, not past it
	select {
	case err := <-done:
		t.Fatal("the server ended without the padding: ", err)
	default:
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.max != 4096 {
		t.Fatal("a read of ", rs.max, " bytes, for padding never sent")
	}
}
