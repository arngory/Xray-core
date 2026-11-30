package splithttp_test

// fork: XHTTP over REALITY, raycontrol's form A (FORK.md, 8).

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	gotls "crypto/tls"
	"io"
	gonet "net"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	. "github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// startREALITYTarget runs the TLS 1.3 server whose handshake REALITY
// borrows, and returns its address.
func startREALITYTarget(t *testing.T) string {
	ct, _ := cert.MustGenerate(nil, cert.CommonName("localhost"), cert.DNSNames("localhost"))
	certPEM, keyPEM := ct.ToPEM()
	keyPair, err := gotls.X509KeyPair(certPEM, keyPEM)
	common.Must(err)
	config := &gotls.Config{Certificates: []gotls.Certificate{keyPair}, MinVersion: gotls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				// Closed after its handshake: REALITY's probe of its records
				// then ends at once, and its first handshake need not wait.
				gotls.Server(conn, config).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func Test_ListenXHAndDial_REALITY(t *testing.T) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	common.Must(err)
	shortID := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	for _, mode := range []string{"auto", "stream-one"} {
		t.Run(mode, func(t *testing.T) {
			realityServer := &reality.Config{
				Dest:        startREALITYTarget(t),
				Type:        "tcp",
				ServerNames: []string{"localhost"},
				PrivateKey:  privateKey.Bytes(),
				ShortIds:    [][]byte{shortID},
			}
			// As the listener does, and waited for: else REALITY's first
			// handshake to the target sleeps 5 s for it.
			goreality.DetectPostHandshakeRecordsLens(realityServer.GetREALITYConfig())
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				if v, _ := goreality.GlobalPostHandshakeRecordsLens.Load(realityServer.Dest + " localhost 2"); v != nil {
					if _, ok := v.([]int); ok {
						break
					}
				}
			}
			listenPort := tcp.PickPort()
			listen, err := ListenXH(context.Background(), net.LocalHostIP, listenPort, &internet.MemoryStreamConfig{
				ProtocolName:     "splithttp",
				ProtocolSettings: &Config{Path: "/sh", Mode: mode},
				SecurityType:     "reality",
				SecuritySettings: realityServer,
			}, func(conn stat.Connection) {
				go func(c stat.Connection) {
					defer c.Close()
					var b [1024]byte
					c.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, err := c.Read(b[:])
					if err != nil {
						return
					}
					common.Must2(c.Write(append([]byte("Response to "), b[:n]...)))
				}(conn)
			})
			common.Must(err)
			defer listen.Close()

			// The client picks stream-one over REALITY in auto.
			streamSettings := &internet.MemoryStreamConfig{
				ProtocolName:     "splithttp",
				ProtocolSettings: &Config{Path: "sh"},
				SecurityType:     "reality",
				SecuritySettings: &reality.Config{
					ServerName:  "localhost",
					Fingerprint: "chrome",
					PublicKey:   privateKey.PublicKey().Bytes(),
					ShortId:     shortID,
				},
			}
			for _, msg := range []string{"Test connection 1", "Test connection 2"} {
				conn, err := Dial(context.Background(), net.TCPDestination(net.LocalHostIP, listenPort), streamSettings)
				common.Must(err)
				_, err = conn.Write([]byte(msg))
				common.Must(err)
				b, err := io.ReadAll(conn)
				if err != nil {
					t.Fatal(err)
				}
				if string(b) != "Response to "+msg {
					t.Error("response: ", string(b))
				}
				common.Must(conn.Close())
			}
		})
	}
}
