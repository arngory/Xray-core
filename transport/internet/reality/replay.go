package reality

// fork: a ClientHello that REALITY accepted is not accepted again: a replay of it goes to the target, as a hello that
// fails authentication does (FORK.md, 7).

import (
	"context"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const (
	// replayBucketCap is the most hellos a bucket holds; one past it starts the bucket again.
	replayBucketCap = 32768
	// replayLogEvery is the least time between two log lines of a cache.
	replayLogEvery = time.Minute
)

// replayKey is ClientHello.random[:16]. The AEAD that authenticates a hello takes its key from random[:20], its nonce
// from random[20:] and the whole handshake message as associated data, so a hello that differs from an accepted one
// in any byte of the message fails authentication; record fragmentation is not in the message and changes nothing.
type replayKey [16]byte

// replayCache remembers the hellos one listener accepted, in buckets by the authenticated ClientTime: bucket k holds
// the hellos with k·W <= ClientTime < (k+1)·W, W the window (maxTimeDiff). A hello passes the time check while
// |now − ClientTime| <= W, so no hello of bucket k passes it once now > (k+2)·W, and the bucket goes then.
type replayCache struct {
	window time.Duration
	now    func() time.Time
	logf   func(restarts uint64)

	mu       sync.Mutex
	buckets  map[int64]map[replayKey]struct{}
	restarts uint64 // buckets started again since the last log line
	logged   time.Time
	// counts, for the tests
	hits, restartsTotal uint64
}

func newReplayCache(window time.Duration, now func() time.Time) *replayCache {
	return &replayCache{
		window:  window,
		now:     now,
		logf:    logReplayRestarts,
		buckets: make(map[int64]map[replayKey]struct{}),
	}
}

func logReplayRestarts(restarts uint64) {
	errors.LogWarning(context.Background(), "REALITY: the replay cache of a listener started ", restarts,
		" full buckets again (", replayBucketCap, " hellos each) since the last such line")
}

// firstSeen reports whether no hello with this random was accepted before in clientTime's bucket, and remembers it.
// The caller has authenticated the hello and checked clientTime against the window.
func (c *replayCache) firstSeen(random []byte, clientTime time.Time) bool {
	if c.window <= 0 || len(random) < len(replayKey{}) {
		return true
	}
	key := replayKey(random)
	k := floorDiv(clientTime.UnixNano(), int64(c.window))

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for b := range c.buckets {
		if c.expired(b, now) {
			delete(c.buckets, b)
		}
	}
	if c.expired(k, now) { // no replay of it can pass the time check any more
		return true
	}
	bucket := c.buckets[k]
	if bucket == nil {
		bucket = make(map[replayKey]struct{})
		c.buckets[k] = bucket
	}
	if _, seen := bucket[key]; seen {
		c.hits++
		return false
	}
	if len(bucket) >= replayBucketCap {
		// Full: start it again rather than refuse, which would let one user deny every other the node.
		bucket = make(map[replayKey]struct{})
		c.buckets[k] = bucket
		c.restarts++
		c.restartsTotal++
		if now.Sub(c.logged) >= replayLogEvery {
			c.logf(c.restarts)
			c.restarts = 0
			c.logged = now
		}
	}
	bucket[key] = struct{}{}
	return true
}

// expired: now > (k+2)·W.
func (c *replayCache) expired(k int64, now time.Time) bool {
	w := int64(c.window)
	q := floorDiv(now.UnixNano(), w)
	return q-k > 2 || (q-k == 2 && now.UnixNano()-q*w > 0)
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}
