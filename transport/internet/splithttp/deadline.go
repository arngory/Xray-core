package splithttp

// fork: the deadlines of a stream-one connection on the server are its stream's (FORK.md, 8).

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// streamDeadlines sets the deadlines of the stream of a ServeHTTP, until that
// returns: a ResponseWriter may not be used after, and h2's would panic.
type streamDeadlines struct {
	mu sync.Mutex
	rc *http.ResponseController // nil once ServeHTTP returned
}

func newStreamDeadlines(w http.ResponseWriter) *streamDeadlines {
	return &streamDeadlines{rc: http.NewResponseController(w)}
}

func (d *streamDeadlines) set(t time.Time, read, write bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.rc == nil {
		return io.ErrClosedPipe
	}
	var err error
	if read {
		err = d.rc.SetReadDeadline(t)
	}
	if write && err == nil {
		err = d.rc.SetWriteDeadline(t)
	}
	if errors.Is(err, http.ErrNotSupported) { // as before, a writer without deadlines
		return nil
	}
	return err
}

// end is called before ServeHTTP returns.
func (d *streamDeadlines) end() {
	d.mu.Lock()
	d.rc = nil
	d.mu.Unlock()
}

// abortWrite ends a write in flight: for h2, it resets the stream.
func (d *streamDeadlines) abortWrite() {
	d.set(time.Unix(1, 0), false, true)
}
