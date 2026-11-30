package encryption

// fork: the sessions of tickets and their 0-RTT keys have a budget (FORK.md, 9). The numbers are raycontrol's
// starting ones (xhttp-a-v1 §9), to be set by measurement.

import "time"

const (
	// maxSessionKeys is how many 0-RTT keys one session holds; past it, a 0-RTT handshake on its ticket gets the
	// answer to an expired ticket, and the client makes a new session with 1-RTT.
	maxSessionKeys = 1024
	// sessionBudget is how many entries an instance holds, a session one and each of its keys one; past it, the
	// oldest sessions go, with their keys.
	sessionBudget = 65536
	// reapAfter is how long past the longest life of a ticket its session is kept.
	reapAfter = 2 * 60
)

// timeNow is the clock of the tickets; tests set it.
var timeNow = time.Now

// testHookAddKey runs in addKey before the key is stored: after the session was found, before it is changed.
var testHookAddKey func(*ServerSession)

// addSession adds the session of a new ticket, and evicts the oldest past the budget.
func (i *ServerInstance) addSession(ticket [16]byte, pfsKey []byte) {
	s := &ServerSession{PfsKey: pfsKey, issued: timeNow().Unix()}
	i.RWLock.Lock()
	defer i.RWLock.Unlock()
	i.Tickets = append(i.Tickets, ticket)
	i.Sessions[ticket] = s
	i.entries.Add(1)
	i.evictLocked()
}

// addKey stores the 0-RTT key of a handshake in s, found in Sessions. It returns s and whether the key was there
// already, or nil if s cannot take it: it was evicted or reaped after it was found, or holds maxSessionKeys. A key
// refused is not kept.
func (i *ServerInstance) addKey(s *ServerSession, key [32]byte) (*ServerSession, bool) {
	if testHookAddKey != nil {
		testHookAddKey(s)
	}
	if _, loaded := s.NfsKeys.LoadOrStore(key, true); loaded {
		return s, true
	}
	// Under the read lock, evictLocked cannot run: a key it did not see in s.keys is not counted in entries.
	i.RWLock.RLock()
	if s.evicted {
		i.RWLock.RUnlock()
		return nil, false
	}
	if s.keys.Add(1) > maxSessionKeys {
		s.keys.Add(-1)
		i.RWLock.RUnlock()
		s.NfsKeys.Delete(key)
		return nil, false
	}
	over := i.entries.Add(1) > sessionBudget
	i.RWLock.RUnlock()
	if over {
		i.RWLock.Lock()
		i.evictLocked()
		i.RWLock.Unlock()
	}
	return s, false
}

// dropFirstLocked takes the oldest ticket off Tickets and its session, if any, out of Sessions and the budget.
func (i *ServerInstance) dropFirstLocked() {
	ticket := i.Tickets[0]
	i.Tickets = i.Tickets[1:]
	if s := i.Sessions[ticket]; s != nil {
		delete(i.Sessions, ticket)
		s.evicted = true
		i.entries.Add(-1 - s.keys.Load())
	}
}

// evictLocked drops the oldest sessions until the budget holds. Each drop frees one entry at least, so a session
// added costs one drop on average.
func (i *ServerInstance) evictLocked() {
	for i.entries.Load() > sessionBudget && len(i.Tickets) > 0 {
		i.dropFirstLocked()
	}
}

// reapLocked drops the sessions whose ticket is older than the longest life of a ticket and reapAfter. Tickets is
// in the order they were issued; a ticket whose session is gone already is skipped.
func (i *ServerInstance) reapLocked(now time.Time) {
	cutoff := now.Unix() - max(i.SecondsFrom, i.SecondsTo) - reapAfter
	for len(i.Tickets) > 0 {
		if s := i.Sessions[i.Tickets[0]]; s != nil && s.issued > cutoff {
			return
		}
		i.dropFirstLocked()
	}
}
