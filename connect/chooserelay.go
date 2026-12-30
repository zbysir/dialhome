package connect

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
	"github.com/quic-go/quic-go"
)

// Which relay a relayed session goes through, when the host has two (the control plane's and the person's own,
// ownturn.go). The dialing side picks, by downloading a little over each: only it sees the whole way, host to relay to
// here. The host used to pick by its own speed to each relay, which says nothing about the other half. ICE itself goes
// by latency, which says nothing either: 2026-12-29 the near relay (88 ms) carried 50 KB/s, the far one (181 ms) 5 MB/s.
//
// It happens inside the running session: the host offers candidates on both relays, and the dialer moves the session
// from one to the other (ICE renomination), so no stream is cut. Only the dialer has to know how; a dialer too old to
// ask (offer.Choose) gets the person's own relay alone, and the control plane's too once it tries relays only.
const (
	// RelayServer, RelayCloudflare, RelayTURN are what [Client.Relay] says.
	RelayServer     = "server" // the control plane's
	RelayCloudflare = "cloudflare"
	RelayTURN       = "turn" // the person's own server

	probeBytes = 384 << 10
	probeMax   = 1 << 20
	// The start says little about the speed (QUIC is still finding it): counted from probeWarm bytes or probeWarmTime on.
	probeWarm     = 96 << 10
	probeWarmTime = time.Second
	probeTime     = 2500 * time.Millisecond
	// fastEnough: don't spend a phone's data on finding something better.
	fastEnough = 2 << 20
	// chosenFor: lines change within the hour. A new session within it goes straight to the last winner.
	chosenFor = 30 * time.Minute
	// relaysWait: ICE stops checking other ways once it picked one, and a relay it never checked can't be moved to. So
	// the host's relays are given to it together, or after this long those that are there. Counted from the answer, and
	// a relay isn't picked in the first relayAcceptWait anyway, so only a relay that is down costs time.
	relaysWait = 2 * time.Second
	// A long session is only measured again if it carried this much meanwhile.
	usedBytes = 1 << 20
)

type chosenRelay struct {
	relay string
	at    time.Time
}

// relayNet notes which TURN server gave out which relay address, by reading the answers: pion doesn't say.
type relayNet struct {
	transport.Net
	mu     sync.Mutex
	hosts  map[string]string // resolved address -> host:port as configured
	relays map[string]string // relay address -> host:port
	tls    map[string]string // host:port -> server name, those over TLS
	held   map[string]bool   // IPs of the other side's relays that ICE is not to know of yet (session.release)
	run    func()            // for known to call (onLoop)
}

func newRelayNet(n transport.Net, servers []*stun.URI) (*relayNet, error) {
	if n == nil {
		var err error
		if n, err = stdnet.NewNet(); err != nil {
			return nil, err
		}
	}
	r := &relayNet{Net: n, hosts: map[string]string{}, relays: map[string]string{}, tls: map[string]string{}, held: map[string]bool{}}
	for _, u := range servers {
		if u.Scheme == stun.SchemeTypeTURNS {
			r.tls[uriAddr(u)] = u.Host
		}
	}
	return r, nil
}

// known is ICE's filter of remote addresses. The host's check may arrive from a relay that is held back, and would make
// that one the only relay ICE knows.
func (n *relayNet) known(ip net.IP) bool {
	if ip.Equal(nowhere) {
		n.mu.Lock()
		f := n.run
		n.run = nil
		n.mu.Unlock()
		if f != nil {
			f()
		}
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return !n.held[ip.String()]
}

// nowhere is an address that is nobody's (RFC 5737).
var nowhere = net.IPv4(192, 0, 2, 1)

// onLoop runs f on the agent's own goroutine. pion's RenominateCandidate touches what belongs to that goroutine but,
// unlike its other calls, doesn't go there itself (v4.4.10, found by the race detector); the filter is asked there.
func (n *relayNet) onLoop(a *ice.Agent, f func()) {
	x, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: nowhere.String(), Port: 9, Component: 1})
	if err != nil {
		return
	}
	done := make(chan struct{})
	n.mu.Lock()
	n.run = func() { f(); close(done) }
	n.mu.Unlock()
	if a.AddRemoteCandidate(x) != nil {
		return
	}
	select {
	case <-done:
	case <-time.After(time.Second): // closed, or stuck writing
	}
}

// hold adds ip to those held back; ip "" lets all of them through.
func (n *relayNet) hold(ip string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if ip == "" {
		clear(n.held)
	} else {
		n.held[ip] = true
	}
}

func uriAddr(u *stun.URI) string { return net.JoinHostPort(u.Host, strconv.Itoa(u.Port)) }

// Dial makes the connections to TURN servers over TCP and TLS: pion asks its proxy dialer for them, and expects the TLS
// done already.
func (n *relayNet) Dial(network, address string) (net.Conn, error) {
	a, err := n.Net.ResolveTCPAddr(network, address)
	if err != nil {
		return nil, err
	}
	var c net.Conn
	if c, err = n.Net.DialTCP(network, nil, a); err != nil {
		return nil, err
	}
	if name := n.tls[address]; name != "" {
		t := tls.Client(c, &tls.Config{ServerName: name})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := t.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		c = t
	}
	return &turnStream{Conn: c, n: n, host: address}, nil
}

func (n *relayNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	a, err := n.Net.ResolveUDPAddr(network, address)
	if err == nil {
		n.mu.Lock()
		n.hosts[a.String()] = address
		n.mu.Unlock()
	}
	return a, err
}

func (n *relayNet) ListenPacket(network, address string) (net.PacketConn, error) {
	c, err := n.Net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	return &turnPackets{PacketConn: c, n: n}, nil
}

// answer looks at what host sent, and says whether it was the relay address.
func (n *relayNet) answer(b []byte, host string) bool {
	m := &stun.Message{Raw: append([]byte(nil), b...)}
	if !stun.IsMessage(b) || m.Decode() != nil || m.Type != stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse) {
		return false
	}
	var a stun.XORMappedAddress
	if a.GetFromAs(m, stun.AttrXORRelayedAddress) != nil {
		return false
	}
	n.mu.Lock()
	n.relays[net.JoinHostPort(a.IP.String(), strconv.Itoa(a.Port))] = host
	n.mu.Unlock()
	return true
}

type turnPackets struct {
	net.PacketConn
	n    *relayNet
	done atomic.Bool
}

func (c *turnPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	k, a, err := c.PacketConn.ReadFrom(b)
	if err == nil && !c.done.Load() {
		c.n.mu.Lock()
		host := c.n.hosts[a.String()]
		c.n.mu.Unlock()
		if host != "" && c.n.answer(b[:k], host) {
			c.done.Store(true)
		}
	}
	return k, a, err
}

type turnStream struct {
	net.Conn
	n    *relayNet
	host string
	buf  []byte
	done bool
}

func (c *turnStream) Read(b []byte) (int, error) {
	k, err := c.Conn.Read(b)
	if !c.done {
		c.buf = append(c.buf, b[:k]...)
		for !c.done && len(c.buf) >= 20 {
			size := 20 + int(binary.BigEndian.Uint16(c.buf[2:]))
			if len(c.buf) < size {
				break
			}
			c.done = c.buf[0]>>6 != 0 || c.n.answer(c.buf[:size], c.host) // 01: data already
			c.buf = c.buf[size:]
		}
		if c.done {
			c.buf = nil
		}
	}
	return k, err
}

func candAddr(c ice.Candidate) string { return net.JoinHostPort(c.Address(), strconv.Itoa(c.Port())) }

// relayOf names the relay a local candidate is on, "" if it isn't a relay's.
func (c *Client) relayOf(n *relayNet, cand ice.Candidate) string {
	if cand.Type() != ice.CandidateTypeRelay || n == nil {
		return ""
	}
	n.mu.Lock()
	host := n.relays[candAddr(cand)]
	n.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.own.servers {
		for _, u := range s.URLs {
			if p, err := stun.ParseURI(u); err == nil && uriAddr(p) == host {
				return c.own.name
			}
		}
	}
	return RelayServer
}

// relayVia is the relay the session goes through now: the host's, else the dialer's own; "" = none, or not known.
func (c *Client) relayVia(s *session) string {
	s.mu.Lock()
	a, n := s.agent, s.net
	s.mu.Unlock()
	if a == nil {
		return ""
	}
	p, err := a.GetSelectedCandidatePair()
	if err != nil || p == nil {
		return ""
	}
	local := c.relayOf(n, p.Local)
	s.mu.Lock()
	remote, known := s.via[candAddr(p.Remote)]
	s.mu.Unlock()
	if s.incoming && local != "" || !known && p.Remote.Type() != ice.CandidateTypeRelay {
		return local
	}
	return remote
}

// Relay names the relay the session to device goes through now, RelayServer and so on; "" when it goes direct, there
// is none, or the other side is too old to say.
func (c *Client) Relay(device string) string {
	c.mu.Lock()
	s := c.toDevice[device]
	c.mu.Unlock()
	if s == nil {
		return ""
	}
	return c.relayVia(s)
}

// expectRelays: the host answered, and will send candidates on n relays.
func (s *session) expectRelays(a *ice.Agent, n int) {
	s.mu.Lock()
	s.relays = n
	s.mu.Unlock()
	s.release(n < 2)
	if n >= 2 {
		time.AfterFunc(relaysWait, func() {
			s.mu.Lock()
			same := s.agent == a
			s.mu.Unlock()
			if same {
				s.release(true)
			}
		})
	}
}

// release hands the held candidates to ICE once every relay the host has is there, or now.
func (s *session) release(now bool) {
	s.mu.Lock()
	if !s.hold || s.agent == nil {
		s.mu.Unlock()
		return
	}
	seen := map[string]bool{}
	for _, r := range s.via {
		seen[r] = true
	}
	if !now && (s.relays == 0 || len(seen) < s.relays) {
		s.mu.Unlock()
		return
	}
	a, held := s.agent, s.held
	s.hold, s.held = false, nil
	s.net.hold("")
	s.mu.Unlock() // ICE asks known, on its own goroutine
	for _, x := range held {
		_ = a.AddRemoteCandidate(x)
	}
}

// relayCount is on how many relays this device asks for an address.
func (c *Client) relayCount(all bool) (n int) {
	for _, s := range c.iceServers(all) {
		if s.Username != "" {
			n++
		}
	}
	return n
}

// otherRelays are the relays the host is on besides cur.
func (s *session) otherRelays(cur string) (out []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{cur: true, "": true}
	for _, r := range s.via {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// moveTo moves the session onto the host's relay. One that doesn't answer leaves it where it was.
func (c *Client) moveTo(ctx context.Context, s *session, relay string) bool {
	locals, err := s.agent.GetLocalCandidates()
	if err != nil {
		return false
	}
	remotes, err := s.agent.GetRemoteCandidates()
	if err != nil {
		return false
	}
	byID := map[string]ice.Candidate{}
	for _, x := range append(locals, remotes...) {
		byID[x.ID()] = x
	}
	type pair struct {
		l, r ice.Candidate
		ok   bool
		rtt  float64
	}
	var pairs []pair
	for _, st := range s.agent.GetCandidatePairsStats() {
		l, r := byID[st.LocalCandidateID], byID[st.RemoteCandidateID]
		if l == nil || r == nil {
			continue
		}
		s.mu.Lock()
		via := s.via[candAddr(r)]
		s.mu.Unlock()
		if via == relay {
			pairs = append(pairs, pair{l, r, st.State == ice.CandidatePairStateSucceeded, st.CurrentRoundTripTime})
		}
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		if pairs[i].ok != pairs[j].ok {
			return pairs[i].ok
		}
		return pairs[i].rtt < pairs[j].rtt
	})
	for _, p := range pairs[:min(len(pairs), 3)] {
		s.net.onLoop(s.agent, func() { _ = s.agent.RenominateCandidate(p.l, p.r) })
		for end := time.Now().Add(time.Second); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(10 * time.Millisecond) {
			if c.relayVia(s) == relay {
				return true
			}
		}
	}
	return false
}

// A probe: the dialer opens a one-way stream with {id, how much}, the host answers on another with {id, the relay it
// sends through, that many bytes}. One-way streams, as the others are all the application's.

var errOtherRelay = errors.New("the host still sends through the other relay")

// probe measures what comes in through relay, in bytes a second; the session has to be on it already.
func (c *Client) probe(ctx context.Context, s *session, relay string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := s.qc.OpenUniStreamSync(ctx)
	if err != nil {
		return 0, err
	}
	id := s.probed.Add(1)
	if _, err = out.Write(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), probeBytes)); err != nil {
		return 0, err
	}
	out.Close()
	var in *quic.ReceiveStream
	head := make([]byte, 5)
	for {
		if in, err = s.qc.AcceptUniStream(ctx); err != nil {
			return 0, err
		}
		_ = in.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err = io.ReadFull(in, head); err != nil {
			return 0, err
		}
		if binary.BigEndian.Uint32(head) == id {
			break
		}
		in.CancelRead(0) // the answer to one we gave up on
	}
	defer in.CancelRead(0)
	name := make([]byte, head[4])
	if _, err = io.ReadFull(in, name); err != nil {
		return 0, err
	}
	if string(name) != relay {
		return 0, errOtherRelay
	}
	// Everything that comes in counts, not only the probe: whatever the person is loading shares the line with it.
	recv := func() int64 { return int64(s.qc.ConnectionStats().BytesReceived) }
	begin, t0 := recv(), time.Now()
	from, t1 := begin, t0
	warm := false
	_ = in.SetReadDeadline(t0.Add(probeTime))
	for b := make([]byte, 16<<10); err == nil; {
		_, err = in.Read(b)
		if now := recv(); !warm && (now-begin >= probeWarm || time.Since(t0) >= probeWarmTime) {
			warm, from, t1 = true, now, time.Now()
		}
	}
	if ctx.Err() != nil || s.qc.Context().Err() != nil {
		return 0, errors.New("ended while measuring")
	}
	return int64(float64(recv()-from) / max(time.Since(t1), time.Millisecond).Seconds()), nil
}

// answerProbes is the host's side.
func (c *Client) answerProbes(s *session) {
	for {
		in, err := s.qc.AcceptUniStream(c.ctx)
		if err != nil {
			return
		}
		var q [8]byte
		_ = in.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(in, q[:]); err != nil {
			in.CancelRead(0)
			continue
		}
		ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
		out, err := s.qc.OpenUniStreamSync(ctx)
		cancel()
		if err != nil {
			return
		}
		_ = out.SetWriteDeadline(time.Now().Add(10 * time.Second))
		via := c.relayVia(s)
		if _, err = out.Write(append(append(q[:4:4], byte(len(via))), via...)); err == nil {
			zeros := make([]byte, 16<<10)
			for left := int(min(binary.BigEndian.Uint32(q[4:]), probeMax)); left > 0 && err == nil; left -= len(zeros) {
				_, err = out.Write(zeros[:min(left, len(zeros))])
			}
		}
		if err != nil {
			out.CancelWrite(0) // the dialer has seen enough
		}
		out.Close()
	}
}

// probeOn moves to relay and measures it.
func (c *Client) probeOn(ctx context.Context, s *session, relay string) (int64, bool) {
	for range 3 {
		if !c.moveTo(ctx, s, relay) {
			return 0, false
		}
		// The host may have refused the first nomination: it hadn't checked that way itself yet
		n, err := c.probe(ctx, s, relay)
		if !errors.Is(err, errOtherRelay) {
			return n, err == nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return 0, false
}

// chooseRelay keeps a session this device dialed on the faster of the host's relays.
func (c *Client) chooseRelay(s *session) {
	ctx, cancel := context.WithCancel(s.qc.Context())
	defer cancel()
	c.mu.Lock()
	last := c.chosen[s.peer]
	c.mu.Unlock()
	if last.relay != "" && time.Since(last.at) < chosenFor {
		if cur := c.relayVia(s); cur != "" && cur != last.relay && c.moveTo(ctx, s, last.relay) {
			c.pathChanged(s)
		}
	} else {
		c.measureRelays(ctx, s)
		last.at = time.Now()
	}
	used := s.qc.ConnectionStats().BytesReceived
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if now := s.qc.ConnectionStats().BytesReceived; time.Since(last.at) > chosenFor && now-used > usedBytes {
			c.measureRelays(ctx, s)
			last.at, used = time.Now(), s.qc.ConnectionStats().BytesReceived
		}
	}
}

func (c *Client) measureRelays(ctx context.Context, s *session) {
	best := c.relayVia(s)
	others := s.otherRelays(best)
	if best == "" || len(others) == 0 {
		return // direct, or nothing to choose from
	}
	rate, err := c.probe(ctx, s, best)
	if err != nil {
		c.cfg.Logf("connect: measuring relay %s to %s: %v", best, s.peer, err)
		if !errors.Is(err, errOtherRelay) {
			return
		}
	}
	all := true
	for _, r := range others {
		if rate >= fastEnough {
			break
		}
		n, ok := c.probeOn(ctx, s, r)
		if ctx.Err() != nil {
			return
		}
		c.cfg.Logf("connect: to %s through relay %s: %d KB/s, through %s: %d KB/s (answered: %v)", s.peer, best, rate>>10, r, n>>10, ok)
		all = all && ok
		if ok && n > rate+rate/4 { // not for a difference that is only noise
			best, rate = r, n
		} else if !c.moveTo(ctx, s, best) {
			c.cfg.Logf("connect: couldn't go back to relay %s", best)
			best = c.relayVia(s)
		}
	}
	if all { // one that didn't answer may the next time
		c.mu.Lock()
		c.chosen[s.peer] = chosenRelay{best, time.Now()}
		c.mu.Unlock()
	}
	c.pathChanged(s)
}

func (c *Client) pathChanged(s *session) {
	if c.cfg.OnPath != nil {
		c.cfg.OnPath(s.peer)
	}
}
