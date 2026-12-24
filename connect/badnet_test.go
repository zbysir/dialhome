package connect

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

// badNet is a phone's network that can be made bad: its UDP (the sessions) and TCP (the control plane).
type badNet struct {
	*stdnet.Net
	noUDP, noTCP atomic.Bool
	noOut        atomic.Int64 // sockets made up to this one still receive, but send nothing
	forgotten    atomic.Int64 // UDP sockets made up to this one get nothing through any more (a NAT forgot them)
	made         atomic.Int64
	noNew        atomic.Int64 // when set, sockets made after this one get nothing through
	loss         atomic.Int64 // percent, each way
	delay        atomic.Int64 // ms, there and back together
	rate         atomic.Int64 // bytes a second coming in
}

func newBadNet(t *testing.T) *badNet {
	n, err := stdnet.NewNet()
	if err != nil {
		t.Fatal(err)
	}
	return &badNet{Net: n}
}

func (n *badNet) ListenUDP(network string, a *net.UDPAddr) (transport.UDPConn, error) {
	c, err := n.Net.ListenUDP(network, a)
	if err != nil {
		return nil, err
	}
	return &badUDP{UDPConn: c, n: n, id: n.made.Add(1)}, nil
}

func (n *badNet) ListenPacket(network, addr string) (net.PacketConn, error) {
	a, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		return nil, err
	}
	return n.ListenUDP(network, a)
}

type badUDP struct {
	transport.UDPConn
	n  *badNet
	id int64
}

func (c *badUDP) drops() bool {
	if n := c.n.noNew.Load(); n > 0 && c.id > n {
		return true
	}
	return c.n.noUDP.Load() || c.id <= c.n.forgotten.Load() || rand.Int64N(100) < c.n.loss.Load()
}

func (c *badUDP) in(k int) bool {
	if r := c.n.rate.Load(); r > 0 {
		time.Sleep(time.Duration(k) * time.Second / time.Duration(r))
	}
	return !c.drops()
}

func (c *badUDP) out(b []byte, send func([]byte) (int, error)) (int, error) {
	if c.drops() || c.id <= c.n.noOut.Load() {
		return len(b), nil
	}
	if d := c.n.delay.Load(); d > 0 {
		b := append([]byte(nil), b...)
		time.AfterFunc(time.Duration(d)*time.Millisecond, func() { send(b) })
		return len(b), nil
	}
	return send(b)
}

func (c *badUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		k, a, err := c.UDPConn.ReadFrom(b)
		if err != nil || c.in(k) {
			return k, a, err
		}
	}
}

func (c *badUDP) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	for {
		k, a, err := c.UDPConn.ReadFromUDP(b)
		if err != nil || c.in(k) {
			return k, a, err
		}
	}
}

func (c *badUDP) WriteTo(b []byte, a net.Addr) (int, error) {
	return c.out(b, func(b []byte) (int, error) { return c.UDPConn.WriteTo(b, a) })
}

func (c *badUDP) WriteToUDP(b []byte, a *net.UDPAddr) (int, error) {
	return c.out(b, func(b []byte) (int, error) { return c.UDPConn.WriteToUDP(b, a) })
}

// badTCP holds everything back while TCP is away, and lets it through after: what retransmission amounts to.
type badTCP struct {
	net.Conn
	n    *badNet
	out  chan []byte
	once sync.Once
	gone chan struct{}
}

func (n *badNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	for n.noTCP.Load() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	b := &badTCP{Conn: c, n: n, out: make(chan []byte, 1000), gone: make(chan struct{})}
	go func() {
		for {
			select {
			case p := <-b.out:
				if !b.pass() {
					return
				}
				c.Write(p)
			case <-b.gone:
				return
			}
		}
	}()
	return b, nil
}

func (c *badTCP) pass() bool {
	for c.n.noTCP.Load() {
		select {
		case <-c.gone:
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	return true
}

func (c *badTCP) Read(b []byte) (int, error) {
	k, err := c.Conn.Read(b)
	if !c.pass() {
		return 0, net.ErrClosed
	}
	return k, err
}

func (c *badTCP) Write(b []byte) (int, error) {
	select {
	case c.out <- append([]byte(nil), b...):
		return len(b), nil
	case <-c.gone:
		return 0, net.ErrClosed
	}
}

func (c *badTCP) Close() error {
	c.once.Do(func() { close(c.gone) })
	return c.Conn.Close()
}

// phone on a bad network with a page open: it keeps a stream going, a beat every 200 ms, and when nothing came back
// for 10 s or the stream ends opens another, as the App's page does.
type badPhone struct {
	*Client
	net                             *badNet
	host                            string
	mu                              sync.Mutex
	quiet, replaced, again, retries int
	streams                         int // the page had to open
	beat                            time.Time
	longest                         time.Duration
}

func (p *badPhone) logf(t *testing.T) func(string, ...any) {
	t0 := time.Now()
	return func(f string, a ...any) {
		l := fmt.Sprintf(f, a...)
		t.Logf("%6.1f %s", time.Since(t0).Seconds(), l)
		p.mu.Lock()
		defer p.mu.Unlock()
		for s, n := range map[string]*int{"went quiet": &p.quiet, "replaced": &p.replaced, "answers again": &p.again, "trying again": &p.retries} {
			if strings.Contains(l, s) {
				*n++
			}
		}
	}
}

func startBadPhone(t *testing.T) *badPhone {
	if testing.Short() {
		t.Skip("takes a while")
	}
	t.Parallel()
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	host := start(t, login(t, srv.URL, "mac", KindHost), true)
	go func() {
		ln := host.Listener()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	p := &badPhone{net: newBadNet(t), host: host.Identity().Device}
	c, err := Start(Config{Dir: login(t, srv.URL, "phone", KindApp), Logf: p.logf(t), net: p.net,
		Dialer: &websocket.Dialer{HandshakeTimeout: 15 * time.Second, NetDialContext: p.net.dial}})
	if err != nil {
		t.Fatal(err)
	}
	p.Client = c
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); c.Close() })
	if err := c.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	go p.page(ctx)
	waitFor(t, "the page", func() bool { return !p.lastBeat().IsZero() })
	time.Sleep(time.Second)
	return p
}

func (p *badPhone) lastBeat() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.beat
}

func (p *badPhone) page(ctx context.Context) {
	for ; ctx.Err() == nil; time.Sleep(300 * time.Millisecond) {
		dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		s, err := p.Dial(dctx, p.host)
		cancel()
		if err != nil {
			continue
		}
		p.mu.Lock()
		p.streams++
		p.mu.Unlock()
		for ctx.Err() == nil {
			s.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := s.Write([]byte("beat")); err != nil {
				break
			}
			if _, err := io.ReadFull(s, make([]byte, 4)); err != nil {
				break
			}
			p.mu.Lock()
			if !p.beat.IsZero() {
				p.longest = max(p.longest, time.Since(p.beat))
			}
			p.beat = time.Now()
			p.mu.Unlock()
			time.Sleep(200 * time.Millisecond)
		}
		s.Close()
	}
}

// back waits for the page to work again and returns how long that took from now.
func (p *badPhone) back(t *testing.T, limit time.Duration) time.Duration {
	t.Helper()
	t0 := time.Now()
	for !p.lastBeat().After(t0) {
		if time.Since(t0) > limit {
			t.Fatalf("not back after %v", limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Since(t0)
}

func (p *badPhone) report(t *testing.T, maxMade, maxReplaced int) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	t.Logf("RESULT went quiet %d (answered again %d, replaced %d), further attempts %d, streams the page opened %d, longest pause %.1f s",
		p.quiet, p.again, p.replaced, p.retries, p.streams, p.longest.Seconds())
	if p.quiet > maxMade || p.replaced > maxReplaced {
		t.Errorf("made %d spares (at most %d), replaced %d (at most %d)", p.quiet, maxMade, p.replaced, maxReplaced)
	}
}

// The path dies while in use (a NAT or the relay forgot it), and the network is fine.
func TestBadNetPathForgotten(t *testing.T) {
	p := startBadPhone(t)
	p.net.forgotten.Store(p.net.made.Load())
	time.Sleep(20 * time.Millisecond)
	d := p.back(t, 20*time.Second)
	t.Logf("RESULT back after %v", d)
	if d > 8*time.Second {
		t.Errorf("took %v", d)
	}
	p.report(t, 1, 1)
}

// Only what the phone sends gets lost: the computer's own checks keep coming in.
func TestBadNetOneWay(t *testing.T) {
	p := startBadPhone(t)
	p.net.noOut.Store(p.net.made.Load())
	time.Sleep(300 * time.Millisecond)
	d := p.back(t, 60*time.Second)
	t.Logf("RESULT back after %v", d)
	if d > unreachedAfter+5*time.Second {
		t.Errorf("took %v", d)
	}
	p.report(t, 1, 1)
}

// No network at all for a while: what was open goes on if it was short, and it is back soon either way.
func TestBadNetOutage(t *testing.T) {
	for _, out := range []time.Duration{3 * time.Second, 10 * time.Second, 45 * time.Second, 75 * time.Second} {
		t.Run(out.String(), func(t *testing.T) {
			p := startBadPhone(t)
			p.net.noUDP.Store(true)
			p.net.noTCP.Store(true)
			time.Sleep(out)
			p.net.noUDP.Store(false)
			p.net.noTCP.Store(false)
			d := p.back(t, 30*time.Second)
			t.Logf("RESULT back after %v", d)
			if d > 6*time.Second {
				t.Errorf("took %v", d)
			}
			p.report(t, 8, 1)
		})
	}
}

// The worst for storms: signalling works and no session can be made, for over a minute.
func TestBadNetOnlyUDPGone(t *testing.T) {
	p := startBadPhone(t)
	p.net.noUDP.Store(true)
	time.Sleep(75 * time.Second)
	p.net.noUDP.Store(false)
	t.Logf("RESULT back after %v", p.back(t, 30*time.Second))
	p.report(t, 5, 1)
	if p.retries > 20 {
		t.Errorf("%d further attempts in 75 s", p.retries)
	}
}

// Gone for 3 s in every 8: the session stays, nothing is torn down.
func TestBadNetBlips(t *testing.T) {
	p := startBadPhone(t)
	for range 6 {
		p.net.noUDP.Store(true)
		time.Sleep(3 * time.Second)
		p.net.noUDP.Store(false)
		time.Sleep(5 * time.Second)
	}
	p.back(t, 5*time.Second)
	p.report(t, 6, 0)
}

// The old session answers again before the new one is made: it stays, with what is open on it.
func TestBadNetOldAnswersFirst(t *testing.T) {
	p := startBadPhone(t)
	p.net.noNew.Store(p.net.made.Load())
	p.net.noUDP.Store(true)
	time.Sleep(5200 * time.Millisecond) // past quietAfter, short enough for the page not to give up
	p.net.noUDP.Store(false)
	p.back(t, 5*time.Second)
	time.Sleep(6 * time.Second)
	p.report(t, 1, 0)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.quiet != 1 || p.again != 1 || p.streams != 1 {
		t.Errorf("quiet %d, answered again %d, streams %d", p.quiet, p.again, p.streams)
	}
	p.Client.mu.Lock()
	defer p.Client.mu.Unlock()
	if len(p.spare) != 0 || len(p.sessions) != 1 {
		t.Errorf("left behind: %d spares, %d sessions", len(p.spare), len(p.sessions))
	}
}

func TestBadNetLossAndDelay(t *testing.T) {
	for _, loss := range []int64{10, 30} {
		t.Run(fmt.Sprint(loss), func(t *testing.T) {
			p := startBadPhone(t)
			p.net.loss.Store(loss)
			p.net.delay.Store(400)
			time.Sleep(60 * time.Second)
			p.back(t, 20*time.Second)
			p.report(t, 2, 0)
		})
	}
}

// A slow line carrying something big is not a dead one.
func TestBadNetSlowButMoving(t *testing.T) {
	p := startBadPhone(t)
	p.net.rate.Store(40_000)
	s, err := p.Dial(context.Background(), p.host)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const size = 1_200_000
	go s.Write(make([]byte, size))
	t0 := time.Now()
	s.SetReadDeadline(t0.Add(80 * time.Second))
	if n, err := io.ReadFull(s, make([]byte, size)); err != nil {
		t.Fatalf("%d of %d: %v", n, size, err)
	}
	t.Logf("RESULT %d bytes in %v", size, time.Since(t0))
	p.report(t, 0, 0)
}
