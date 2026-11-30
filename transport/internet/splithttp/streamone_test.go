package splithttp

// fork: a server in stream-one refuses the requests of other modes before their session (FORK.md, 8).

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

// newTestHandler is the request handler ListenXH makes for config, its
// connections given to addConn.
func newTestHandler(config *Config, addConn func(stat.Connection)) *requestHandler {
	buckets, err := newPreAuthBuckets(config)
	if err != nil {
		panic(err)
	}
	return &requestHandler{
		config:    config,
		host:      config.Host,
		path:      config.GetNormalizedPath(),
		ln:        &Listener{config: config, addConn: addConn},
		sessionMu: &sync.Mutex{},
		buckets:   buckets,
	}
}

// newTestRequest is a request as the client of config makes it: its padding,
// and sessionId and seq where config puts them.
func newTestRequest(ctx context.Context, config *Config, method, sessionId, seq string, body io.Reader) *http.Request {
	req := httptest.NewRequestWithContext(ctx, method, "https://example.com"+config.GetNormalizedPath(), body)
	config.FillStreamRequest(req, sessionId, "")
	config.ApplyMetaToRequest(req, "", seq)
	return req
}

func countSessions(h *requestHandler) int {
	n := 0
	h.sessions.Range(func(any, any) bool { n++; return true })
	return n
}

func TestStreamOneRefusesOtherModes(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one"}
	var got int
	h := newTestHandler(config, func(c stat.Connection) { got++; c.Close() })

	// Without the check, the third waited for an upload nobody would send:
	// the context ends it.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	before := runtime.NumGoroutine()
	for _, r := range []struct{ method, session, seq string }{
		{"POST", "s1", ""},  // stream-up
		{"POST", "s2", "0"}, // packet-up
		{"GET", "s3", "0"},  // packet-up
		{"GET", "s4", ""},   // stream-down
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newTestRequest(ctx, config, r.method, r.session, r.seq, strings.NewReader("x")))
		if w.Code != http.StatusBadRequest {
			t.Error(r.method, " with session ", r.session, " seq ", r.seq, ": status ", w.Code)
		}
	}
	if n := countSessions(h); n != 0 {
		t.Error(n, " sessions made")
	}
	// Each session made two goroutines, one of them asleep for 30 s.
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Error(after-before, " goroutines more")
	}
	if got != 0 {
		t.Error(got, " connections given to the inbound")
	}

	// A request of stream-one is taken.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newTestRequest(ctx, config, "POST", "", "", strings.NewReader("x")))
	if w.Code != http.StatusOK || got != 1 {
		t.Error("stream-one: status ", w.Code, ", ", got, " connections")
	}
}
