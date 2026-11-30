package splithttp

// fork: serverIdleTimeout closes a connection that has no stream (FORK.md, 8).

import (
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestServerIdleTimeout(t *testing.T) {
	for _, idle := range []int32{0, 1} {
		config := &Config{Path: "/sh", Mode: "stream-one", ServerIdleTimeout: idle}
		conns, dial := listenH2C(t, config)
		go func() {
			for c := range conns {
				c.(stat.Connection).Close()
			}
		}()
		cc := dial()
		// A stream, so that the connection is up and has been busy.
		resp, pw := roundTrip(t, cc, config)
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.Status)
		}
		pw.Close()
		resp.Body.Close()

		start := time.Now()
		for !cc.State().Closed && time.Since(start) < 3*time.Second {
			time.Sleep(10 * time.Millisecond)
		}
		closed := cc.State().Closed
		switch {
		case idle == 0 && closed:
			t.Error("without serverIdleTimeout, the connection closed after ", time.Since(start))
		case idle > 0 && !closed:
			t.Error("with serverIdleTimeout ", idle, ", the connection open after ", time.Since(start))
		case idle > 0:
			t.Log("with serverIdleTimeout ", idle, ", closed after ", time.Since(start))
		}
	}
}
