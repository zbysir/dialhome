package connect

import "time"

// Replacing a session whose path died, whatever the reason: a phone out of coverage, a NAT or relay that forgot it,
// another network, a process frozen for a while.
//
// Nothing ever says a path is dead. All there is to go by is an answer that doesn't come, and on a bad network it may
// just be late. So one rule for all of them, made cheap to get wrong: a session in use that hears nothing at all for
// quietAfter is suspected, and another is made beside it. Whichever answers first stays. Before, each way of dying had
// its own check that ended the session outright, so each had to wait long enough to be sure, and one without a check
// hung until ICE failed, 33 s later.
//
// What keeps a bad network from drowning in new sessions:
//   - Anything coming in is a sign of life. A line that is slow but moving is never suspected.
//   - Only when what we send seems to get nowhere for unreachedAfter is that not enough (reach).
//   - One spare per device, shared by everything that waits, however many streams.
//   - The time between two spares doubles up to paceMax. Only a steady path, a network change or waking resets it.
//   - No streams and nobody waiting: nothing is made.
//   - A spare is a handshake; what the streams carried isn't sent again unless it takes over.
const (
	// quietAfter: ICE keepalives cross every 2 s both ways, so this is two in a row gone missing.
	quietAfter = 4500 * time.Millisecond
	// doubtGrace: in doubt (doubtSessions), how long to wait for a sign of life. The next keepalive is up to 2 s away.
	doubtGrace = 2500 * time.Millisecond
	// unreachedAfter: things still come in, but nothing shows that the other side hears us. Its own checks and
	// retransmissions keep coming until its ICE fails, 33 s later. Five checks in a row unanswered.
	unreachedAfter = 10 * time.Second
	// reachedBytes: QUIC sends on only as we acknowledge, so this much coming in means our packets arrive.
	reachedBytes = 16 << 10
	paceMin      = time.Second
	paceMax      = 15 * time.Second
	// steadyAfter: a path that was fine for this long starts from paceMin again.
	steadyAfter = 30 * time.Second
)

type pace struct {
	next time.Time     // no spare before this
	wait time.Duration // from the end of one to the next
}

func (c *Client) resetPaces() {
	c.mu.Lock()
	clear(c.paces)
	c.mu.Unlock()
}

// quiet: nothing came in on this session for too long.
func (s *session) quiet() bool {
	s.mu.Lock()
	a, doubt, reached := s.agent, s.doubt, s.reached
	s.mu.Unlock()
	if a == nil {
		return true
	}
	last, unwatched := lastHeard(a), reached.IsZero()
	if !doubt.IsZero() && !last.After(doubt) {
		last = doubt.Add(doubtGrace - quietAfter)
	}
	if !doubt.IsZero() && !reached.After(doubt) {
		reached = doubt.Add(doubtGrace - unreachedAfter)
	}
	return time.Since(last) > quietAfter || !unwatched && time.Since(reached) > unreachedAfter
}

// reach notes when what we send was last known to arrive.
type reach struct {
	answer time.Time
	rtt    time.Duration
	bytes  uint64
}

func (r *reach) look(s *session) {
	st, answer := s.qc.ConnectionStats(), lastAnswer(s.agent)
	// An answered check, an acknowledgement (each gives a new round-trip time), or more than was already on its way. On
	// a slow line that is busy the answers come too late for ICE to count them, and there the last one tells
	if answer.After(r.answer) || st.LatestRTT != r.rtt || st.BytesReceived-r.bytes > reachedBytes {
		*r = reach{answer, st.LatestRTT, st.BytesReceived}
		s.mu.Lock()
		s.reached = time.Now()
		s.mu.Unlock()
	}
}

// watch looks after an established session until it ends.
func (c *Client) watch(s *session) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	fine := time.Now()
	var r reach
	r.look(s)
	for {
		select {
		case <-s.qc.Context().Done():
			s.close()
			return
		case <-t.C:
		}
		c.checkWake()
		r.look(s)
		if !s.quiet() {
			if time.Since(fine) > steadyAfter {
				c.mu.Lock()
				delete(c.paces, s.peer)
				c.mu.Unlock()
			}
			continue
		}
		fine = time.Now()
		if s.streams.Load() > 0 || s.waiting.Load() > 0 {
			c.race(s)
		}
	}
}

// race makes another session beside old, which has gone quiet, and keeps whichever answers first.
func (c *Client) race(old *session) {
	c.mu.Lock()
	p := c.paces[old.peer]
	if p == nil {
		p = &pace{wait: paceMin}
		c.paces[old.peer] = p
	}
	if c.toDevice[old.peer] != old || c.spare[old.peer] != nil || time.Now().Before(p.next) {
		c.mu.Unlock()
		return
	}
	n := c.newOutgoing(old.peer)
	c.spare[old.peer] = n
	c.mu.Unlock()
	c.cfg.Logf("connect: session to %s went quiet; making another beside it", old.peer)
	c.probeWS() // the offer goes through the control plane, whose connection may have died with the path
	go c.establish(n)
	go func() {
		defer func() {
			c.mu.Lock()
			p.next = time.Now().Add(p.wait)
			p.wait = min(2*p.wait, paceMax)
			c.mu.Unlock()
		}()
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-n.ready:
				if n.err != nil {
					c.cfg.Logf("connect: no other session to %s: %v", old.peer, n.err)
					return
				}
				c.mu.Lock()
				if c.spare[old.peer] == n { // else it took over already, when old ended
					c.toDevice[old.peer] = n
					delete(c.spare, old.peer)
				}
				c.mu.Unlock()
				c.cfg.Logf("connect: session to %s replaced", old.peer)
				old.close()
				return
			case <-t.C:
				if !old.isClosed() && !old.quiet() {
					c.cfg.Logf("connect: session to %s answers again", old.peer)
					n.close()
					return
				}
			}
		}
	}()
}
