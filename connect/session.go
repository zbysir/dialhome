package connect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/quic-go/quic-go"
)

// ICE 交换用的邮箱消息种类。
const (
	kindOffer = "ice-offer" // 请求 {sid, ufrag, pwd} → 响应 {ufrag, pwd}
	kindCand  = "ice-cand"  // 单向 {sid, c}；c 为 "" 表示收集完了
)

const (
	iceTimeout        = 30 * time.Second // host 这边：从收到 offer 到 QUIC 连接可用（拨出方看 attempts）
	maxSessions       = 64               // host 上连进来的会话
	quicIdle          = 60 * time.Second
	quicKeep          = 15 * time.Second
	failedICE         = 25 * time.Second
	disconnected      = 8 * time.Second
	stunGatherTimeout = 2 * time.Second        // 缩短不可达 / fake-IP STUN 的收集超时（pion 默认 5s）
	checkInterval     = 80 * time.Millisecond  // 建链探测节奏（pion 默认 200ms）
	srflxAcceptWait   = 200 * time.Millisecond // STUN 打洞回包后等待直连的最小时间（pion 默认 500ms）
	prflxAcceptWait   = 300 * time.Millisecond // 对端探测先于信令到达时的等待时间（pion 默认 1000ms）
	// 只走中转的那一轮也等一下：一选定就不再检查别的候选对，慢一步的那台中转就换不过去了（chooserelay.go）
	relayOnlyWait   = 500 * time.Millisecond
	relayAcceptWait = 1200 * time.Millisecond // 给直连候选 1.2s 优先机会，之后立刻接受 TURN（pion 默认 2s）
)

type offer struct {
	SID   string `json:"sid"`
	Ufrag string `json:"ufrag"`
	Pwd   string `json:"pwd"`
	// Relay 为 true 表示拨出方本轮只走 TURN 中继（跳过所有本地 IP 候选），兼容不认此字段的老版本 host。
	Relay bool `json:"relay,omitempty"`
	// Choose: the dialer can pick between the host's relays (chooserelay.go), so offer them all.
	Choose bool `json:"choose,omitempty"`
}

type answer struct {
	Ufrag string `json:"ufrag"`
	Pwd   string `json:"pwd"`
	// Probe: the host answers probes (chooserelay.go).
	Probe bool `json:"probe,omitempty"`
	// Relays: how many relays the host asks for an address on.
	Relays int `json:"relays,omitempty"`
}

type candMsg struct {
	SID string `json:"sid"`
	C   string `json:"c"`
	// Via names the relay a relay candidate is on.
	Via string `json:"via,omitempty"`
}

// session 是这台设备和另一台之间的一条 ICE + QUIC 连接。
type session struct {
	id    string
	peer  string
	agent *ice.Agent
	tr    *quic.Transport
	qc    *quic.Conn
	ready chan struct{} // qc 设好或会话失败时关闭
	// incoming：对方拨进来的（计入 maxSessions）
	incoming bool
	err      error
	once     sync.Once
	onDone   func()
	mu       sync.Mutex // tr / qc 由建会话的 goroutine 设置，close 来读
	closed   bool
	doubt    time.Time     // signs of life before this don't count (doubtSessions)
	quit     chan struct{} // closed by close
	reached  time.Time     // when the other side was last known to hear us (watch)
	// open streams and callers waiting for a path: whether anybody needs this session (race.go)
	streams, waiting atomic.Int32
	// chooserelay.go
	net    *relayNet
	via    map[string]string // the other side's relay candidates: address -> which relay
	probes bool              // the host answers probes
	probed atomic.Uint32
	held   []ice.Candidate // the host's relay candidates, while hold
	hold   bool
	relays int
}

// set 在 transport / 连接建好时记下来；这期间会话已经关了就返回 false（调用方再把刚建好的关掉）。
func (s *session) set(tr *quic.Transport, qc *quic.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if tr != nil {
		s.tr = tr
	}
	if qc != nil {
		s.qc = qc
	}
	return true
}

func (s *session) close() {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.quit != nil {
			close(s.quit)
		}
		qc, tr, a := s.qc, s.tr, s.agent
		s.mu.Unlock()
		if qc != nil {
			qc.CloseWithError(0, "")
		}
		if tr != nil {
			tr.Close()
		}
		if a != nil {
			a.Close()
		}
		if s.onDone != nil {
			s.onDone()
		}
	})
}

func (c *Client) hasTURN() bool {
	for _, s := range c.iceServers(true) {
		if s.Username == "" {
			continue
		}
		for _, u := range s.URLs {
			if strings.HasPrefix(u, "turn:") || strings.HasPrefix(u, "turns:") {
				return true
			}
		}
	}
	return false
}

func (c *Client) newAgent(nets []ice.NetworkType, relayOnly, allRelays bool) (*ice.Agent, *relayNet, error) {
	servers := c.iceServers(relayOnly || allRelays)
	relay := relayOnly || c.cfg.ForceRelay
	var urls []*stun.URI
	for _, s := range servers {
		for _, u := range s.URLs {
			uri, err := stun.ParseURI(u)
			if err != nil {
				continue
			}
			if relay && uri.Scheme != stun.SchemeTypeTURN && uri.Scheme != stun.SchemeTypeTURNS {
				continue
			}
			uri.Username, uri.Password = s.Username, s.Credential
			urls = append(urls, uri)
		}
	}
	rn, err := newRelayNet(c.cfg.net, urls)
	if err != nil {
		return nil, nil, err
	}
	opts := []ice.AgentOption{
		ice.WithUrls(urls),
		ice.WithNetworkTypes(nets),
		ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled),
		ice.WithFailedTimeout(failedICE),
		ice.WithDisconnectedTimeout(disconnected),
		ice.WithKeepaliveInterval(2 * time.Second),
		ice.WithCheckInterval(checkInterval),
		ice.WithSTUNGatherTimeout(stunGatherTimeout),
		ice.WithNet(rn),
		ice.WithProxyDialer(rn),
		ice.WithRemoteIPFilter(rn.known),
		ice.WithLoggerFactory(iceLogs{logging.NewDefaultLoggerFactory(), c.cfg.Logf}),
		ice.WithRenomination(ice.DefaultNominationValueGenerator()), // chooserelay.go
	}
	if relay {
		// 纯 TURN 模式：不设 IPFilter / InterfaceFilter，让 pion 直接绑 0.0.0.0:0（走系统默认路由），
		// 无论本机有多少个虚拟/VPN/多网 IP 都只占 1 套 UDP+TCP allocation。
		opts = append(opts, ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeRelay}),
			ice.WithRelayAcceptanceMinWait(relayOnlyWait))
	} else {
		opts = append(opts,
			ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypeServerReflexive, ice.CandidateTypeRelay}),
			ice.WithSrflxAcceptanceMinWait(srflxAcceptWait),
			ice.WithPrflxAcceptanceMinWait(prflxAcceptWait),
			ice.WithRelayAcceptanceMinWait(relayAcceptWait),
			// 链路本地 IPv6（fe80::）过不了路由器，而且在有虚拟机网桥的 Mac 上，同一个 fe80 地址会出现在好几个网卡上：
			// 用它的候选对被选中后几秒就断（测试里大约五次有一次连不上）。全局地址和私有地址已经覆盖了所有真实的路径。
			// 198.18.0.0/15（RFC 2544）是代理 TUN 用来分配假 IP 的网段：外部设备连不到它，放进候选只会干扰选路并让 STUN/TURN 占用翻倍。
			ice.WithIPFilter(func(ip net.IP) bool { return !ip.IsLinkLocalUnicast() && !isFakeIP(ip) }),
			// 虚拟机和容器的网桥（OrbStack、Docker Desktop、Parallels、UTM）只通到本机里的客户机。
			ice.WithInterfaceFilter(func(name string) bool {
				return !strings.HasPrefix(name, "bridge") && !strings.HasPrefix(name, "vmenet") && !strings.HasPrefix(name, "docker") &&
					!strings.HasPrefix(name, "veth") && !strings.HasPrefix(name, "vnic")
			}))
	}
	a, err := ice.NewAgentWithOptions(opts...)
	return a, rn, err
}

// trickle 边收集边把这边的候选地址发给对方。
func (c *Client) trickle(a *ice.Agent, rn *relayNet, peer, sid string) error {
	return a.OnCandidate(func(cand ice.Candidate) {
		m := candMsg{SID: sid}
		if cand != nil {
			m.C, m.Via = cand.Marshal(), c.relayOf(rn, cand)
		}
		_ = c.notify(peer, kindCand, m)
	})
}

func (c *Client) onCandidate(from string, d json.RawMessage) {
	var m candMsg
	if json.Unmarshal(d, &m) != nil {
		return
	}
	c.mu.Lock()
	s := c.sessions[m.SID]
	c.mu.Unlock()
	if s == nil || s.peer != from || m.C == "" {
		return
	}
	cand, err := ice.UnmarshalCandidate(m.C)
	if err != nil {
		return
	}
	s.mu.Lock()
	a := s.agent
	if m.Via != "" {
		if s.via == nil {
			s.via = map[string]string{}
		}
		s.via[candAddr(cand)] = m.Via
	}
	// The host's other addresses on the same IP wait too: ICE would refuse them
	if s.hold && a != nil && (m.Via != "" || !s.net.known(net.ParseIP(cand.Address()))) {
		s.net.hold(cand.Address())
		s.held = append(s.held, cand)
		a = nil
	}
	s.mu.Unlock()
	s.release(false)
	if a != nil {
		_ = a.AddRemoteCandidate(cand)
	}
}

// Dial 打开一条到账号里另一台设备的字节流，还没有会话就先建一个。
// 这条流没有认证：要在里面跑应用自己钉住的 TLS。
func (c *Client) Dial(ctx context.Context, device string) (net.Conn, error) {
	s, err := c.sessionTo(ctx, device)
	if err != nil {
		return nil, err
	}
	st, err := s.qc.OpenStreamSync(ctx)
	if err != nil {
		s.close() // 会话已经死了：下次 Dial 再建新的
		s, err = c.sessionTo(ctx, device)
		if err != nil {
			return nil, err
		}
		if st, err = s.qc.OpenStreamSync(ctx); err != nil {
			return nil, err
		}
	}
	s.streams.Add(1)
	return &streamConn{Stream: st, qc: s.qc, done: sync.OnceFunc(func() { s.streams.Add(-1) })}, nil
}

// Reach 建好到某台设备的会话（已经有就直接返回），不开流。手机 App 先用它确认这条路通了，
// 再把本机代理的连接交过来：代理那头连上本机端口总是成功的，判断不了对方在不在。
func (c *Client) Reach(ctx context.Context, device string) error {
	_, err := c.sessionTo(ctx, device)
	return err
}

// Path 说明到某台设备的会话现在怎么走："direct"、"relay"（经 TURN），没有会话时是 ""。
func (c *Client) Path(device string) string {
	c.mu.Lock()
	s := c.toDevice[device]
	c.mu.Unlock()
	if s == nil {
		return ""
	}
	s.mu.Lock()
	up, a := s.qc != nil && !s.closed, s.agent
	s.mu.Unlock()
	if !up {
		return ""
	}
	p, err := a.GetSelectedCandidatePair()
	if err != nil || p == nil {
		return ""
	}
	// c.relayVia: a relay's address can also have been learnt from a packet, which doesn't say it is a relay
	if p.Local.Type() == ice.CandidateTypeRelay || p.Remote.Type() == ice.CandidateTypeRelay || c.relayVia(s) != "" {
		return "relay"
	}
	return "direct"
}

// sessionTo returns a session to device that is being answered, making one if there is none. One that has gone quiet
// is waited for, while race.go makes another: whichever answers first is returned.
func (c *Client) sessionTo(ctx context.Context, device string) (*session, error) {
	c.checkWake()
	c.mu.Lock()
	s := c.toDevice[device]
	if n := c.spare[device]; s == nil && n != nil {
		c.toDevice[device], s = n, n
		delete(c.spare, device)
	}
	if s == nil {
		s = c.newOutgoing(device)
		c.toDevice[device] = s
		c.mu.Unlock()
		go c.establish(s)
	} else {
		c.mu.Unlock()
	}
	select {
	case <-s.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	s.waiting.Add(1)
	defer s.waiting.Add(-1)
	for {
		select {
		case <-s.qc.Context().Done():
			s.close()
			return c.sessionTo(ctx, device)
		default:
		}
		if !s.quiet() {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// newOutgoing: call with c.mu held.
func (c *Client) newOutgoing(device string) *session {
	s := &session{id: randToken(12), peer: device, ready: make(chan struct{}), quit: make(chan struct{})}
	c.sessions[s.id] = s
	s.onDone = func() {
		c.mu.Lock()
		if c.spare[device] == s {
			delete(c.spare, device)
		}
		if c.toDevice[device] == s {
			delete(c.toDevice, device)
			// The one being made beside it takes over: a second one would only compete with it
			if n := c.spare[device]; n != nil {
				c.toDevice[device] = n
				delete(c.spare, device)
			}
		}
		delete(c.sessions, s.id)
		c.mu.Unlock()
	}
	return s
}

// lastHeard is when the last packet came in on the session's path.
func lastHeard(a *ice.Agent) (t time.Time) {
	// The nominated pair's stats, read live each time (GetSelectedCandidatePair hands out a copy whose candidates
	// have new ids, so it can't be matched against the stats)
	for _, st := range a.GetCandidatePairsStats() {
		if !st.Nominated {
			continue
		}
		for _, x := range []time.Time{st.LastResponseTimestamp, st.LastRequestReceivedTimestamp, st.LastPacketReceivedTimestamp} {
			if x.After(t) {
				t = x
			}
		}
	}
	return t
}

// lastAnswer is when the other device last answered one of our checks: they arrive there, and the answers here.
func lastAnswer(a *ice.Agent) (t time.Time) {
	for _, st := range a.GetCandidatePairsStats() {
		if st.Nominated && st.LastResponseTimestamp.After(t) {
			t = st.LastResponseTimestamp
		}
	}
	return t
}

// attempts：一次拨号按顺序怎么试。pion 的 controlling agent 会提名回应了检查的最好那一对，之后一直提名它，
// 不会换别的；如果这一对紧接着就不通了（Mac 自己的 IPv6 隐私地址、代理 TUN 和虚拟机网桥的地址都碰到过：
// 测试里大约五个会话有一个建不起来），会话就建不起来。换一个新的 agent 从头来，通常能挑到能用的一对，
// 所以一次拨号是试几次短的，而不是一次长的。
//
// The first attempt has IPv4 and IPv6 together, TURN included. An IPv4-only first attempt kept a phone on a mobile
// network off the direct path: its IPv4 sits behind carrier NAT, that attempt came up on TURN (which always works
// there), and the IPv6 attempts that could have reached the computer's global IPv6 never ran; a session doesn't move
// off TURN once up. TURN in the same attempt costs a direct path nothing: pion waits 2 s before it nominates a relay
// pair (RelayAcceptanceMinWait), and a direct pair on either family answers well within that. (v0.2.4 tried a
// direct-only attempt first instead: 5 s lost before TURN wherever nothing direct gets through, measured on a phone
// on 5G against a computer on an office network, 9.2 s to the first byte.) If the pair it picks dies right away (the
// IPv6 privacy addresses above), the IPv4-only attempts after it are the old way.
type attempt struct {
	nets      []ice.NetworkType
	timeout   time.Duration
	relayOnly bool
}

var attempts = []attempt{
	// 第 1 轮：IPv4+IPv6 全候选（直连优先，1.2s 后接受 TURN）；4.5s 不通说明大概率被坏 IPv6/多网卡候选锁死，尽快切换。
	{[]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}, 4500 * time.Millisecond, false},
	// 第 2 轮：仅 IPv4（避开双卡 IMS / 单向 IPv6 / 临时隐私 IPv6）。
	{[]ice.NetworkType{ice.NetworkTypeUDP4}, 3500 * time.Millisecond, false},
	// 第 3 轮：纯 TURN 兜底（跳过所有本地 IP / 非对称路由 / 代理与虚拟网卡，0ms 提名等待，通常 1s 内打通）。
	{[]ice.NetworkType{ice.NetworkTypeUDP4}, 6 * time.Second, true},
	// 第 4 轮：最后兜底（无 TURN 配置或高延迟网络）。
	{[]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}, 8 * time.Second, false},
}

func (c *Client) establish(s *session) {
	var err error
	for i := 0; i < len(attempts); i++ {
		at := attempts[i]
		if at.relayOnly && !c.hasTURN() {
			continue
		}
		if err = c.waitUp(); err != nil {
			break
		}
		ctx, cancel := c.untilWoken(c.ctx)
		go func() {
			select {
			case <-s.quit: // no longer needed (race.go)
				cancel()
			case <-ctx.Done():
			}
		}()
		err = c.dialSession(ctx, s, at)
		cut := ctx.Err() != nil
		cancel()
		if err == nil || c.ctx.Err() != nil || s.isClosed() {
			break
		}
		if cut {
			i = -1 // the attempt was cut by a sleep, which says nothing about the network: from the first one again
		} else if errors.Is(err, errSignal) {
			i-- // nor does this
		}
		c.cfg.Logf("connect: session to %s: %v; trying again", s.peer, err)
	}
	if err == nil && s.isClosed() {
		err = errors.New("closed")
	}
	if err != nil {
		s.err = err
		close(s.ready)
		s.close()
		c.mu.Lock()
		delete(c.sessions, s.id) // dialSession may have put it back after a close from outside
		c.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.reached = time.Now()
	s.mu.Unlock()
	close(s.ready)
	c.pathChanged(s)
	if s.probes {
		go c.chooseRelay(s)
	}
	c.watch(s)
}

// errSignal: the control plane's connection was replaced while an offer was out, and took the answer with it.
var errSignal = errors.New("the connection to the Connect server was replaced meanwhile")

func (s *session) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// dialSession 试一次：新的 agent、新的会话 id（对方当成新会话），失败了就异步拆掉以免阻塞下一轮。
func (c *Client) dialSession(ctx context.Context, s *session, at attempt) (err error) {
	ctx, cancel := context.WithTimeout(ctx, at.timeout)
	defer cancel()
	relay := at.relayOnly || c.cfg.ForceRelay
	a, rn, err := c.newAgent(at.nets, at.relayOnly, false)
	if err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.sessions, s.id)
	s.id = randToken(12)
	c.sessions[s.id] = s
	c.mu.Unlock()
	s.mu.Lock()
	s.agent, s.net, s.via, s.held, s.hold, s.relays = a, rn, nil, nil, true, 0
	s.mu.Unlock()
	var tr *quic.Transport
	defer func() {
		if err != nil {
			s.mu.Lock()
			if s.agent == a {
				s.agent = nil
			}
			s.tr = nil
			s.mu.Unlock()
			// pion 的 a.Close() 会同步等候选收集结束（<-gatherCandidateDone），放到后台关闭不拖慢下一次尝试。
			go func(tr *quic.Transport, a *ice.Agent) {
				if tr != nil {
					tr.Close()
				}
				a.Close()
			}(tr, a)
		}
	}()
	if err := c.trickle(a, rn, s.peer, s.id); err != nil {
		return err
	}
	ufrag, pwd, err := a.GetLocalUserCredentials()
	if err != nil {
		return err
	}
	// 先发 offer，它在路上时开始收集候选：邮箱保序，所以我们的候选到达时对方已经建好会话了。
	c.mu.Lock()
	replaced := c.newWS
	c.mu.Unlock()
	wait, err := c.start(s.peer, kindOffer, offer{SID: s.id, Ufrag: ufrag, Pwd: pwd, Relay: relay, Choose: true})
	if err != nil {
		return err
	}
	if err := a.GatherCandidates(); err != nil {
		return err
	}
	var ans answer
	actx, acancel := context.WithCancel(ctx)
	defer acancel()
	go func() {
		select {
		case <-replaced:
			acancel()
		case <-actx.Done():
		}
	}()
	if err := wait(actx, &ans); err != nil {
		if ctx.Err() == nil && actx.Err() != nil {
			return errSignal
		}
		if errors.Is(err, context.DeadlineExceeded) {
			// 对方没回 offer：也可能是自己这条控制面 WebSocket 半开假死了，立刻探测一次。
			c.probeWS()
		}
		return fmt.Errorf("the other device didn't answer: %w", err)
	}
	s.probes = ans.Probe
	s.expectRelays(a, ans.Relays)
	conn, err := a.Dial(ctx, ans.Ufrag, ans.Pwd)
	if err != nil {
		return fmt.Errorf("no path to the other device: %w", err)
	}
	tr = &quic.Transport{Conn: &icePacketConn{conn}}
	if !s.set(tr, nil) {
		return errors.New("closed")
	}
	qc, err := tr.Dial(ctx, conn.RemoteAddr(), &tls.Config{
		// 故意不校验：见包注释。每条流里应用自己的 TLS 是钉住的。
		InsecureSkipVerify: true,
		NextProtos:         []string{ALPN},
		MinVersion:         tls.VersionTLS13,
	}, quicConfig())
	if err != nil {
		return err
	}
	if !s.set(nil, qc) {
		qc.CloseWithError(0, "")
		return errors.New("closed")
	}
	return nil
}

func quicConfig() *quic.Config {
	return &quic.Config{MaxIdleTimeout: quicIdle, KeepAlivePeriod: quicKeep, MaxIncomingStreams: 1000,
		HandshakeIdleTimeout: 10 * time.Second}
}

// onOffer：另一台设备要和这台（host）建会话。在读循环里跑，这样读到那台设备的候选之前会话就已经在了。
func (c *Client) onOffer(from string, e envelope) {
	var o offer
	if json.Unmarshal(e.D, &o) != nil || o.SID == "" {
		return
	}
	if !c.cfg.Serve {
		c.respond(from, e, nil, errors.New("this device doesn't accept connections"))
		return
	}
	var stale []*session
	c.mu.Lock()
	n := 0
	for _, s := range c.sessions {
		if s.incoming {
			// 对方重试换了新的 offer：同一 peer 还在等 ICE/QUIC 建链的旧会话已经作废，
			// 立刻移出表并异步关闭释放 ICE agent 和 TURN allocation，既不阻塞读循环，也不等 30s iceTimeout。
			s.mu.Lock()
			pending := s.peer == from && s.qc == nil
			s.mu.Unlock()
			if pending {
				delete(c.sessions, s.id)
				stale = append(stale, s)
				continue
			}
			n++
		}
	}
	if n >= maxSessions || c.sessions[o.SID] != nil {
		c.mu.Unlock()
		c.respond(from, e, nil, errors.New("busy"))
		return
	}
	c.mu.Unlock()
	for _, s := range stale {
		go s.close()
	}
	// 对方要求纯 TURN 兜底且这边也有 TURN：同步用纯 TURN UDP4，避开本机任何坏 IP 和多网卡重复分配；
	// 否则两种地址族都开，候选对只在同一族里配，由拨出方决定本次用哪些网络。
	relayOnly := o.Relay && c.hasTURN()
	nets := []ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}
	if relayOnly || c.cfg.ForceRelay {
		nets = []ice.NetworkType{ice.NetworkTypeUDP4}
	}
	a, rn, err := c.newAgent(nets, relayOnly, o.Choose) // 自己会拿 c.mu
	if err != nil {
		c.respond(from, e, nil, err)
		return
	}
	s := &session{id: o.SID, peer: from, agent: a, net: rn, ready: make(chan struct{}), incoming: true}
	s.onDone = func() {
		c.mu.Lock()
		delete(c.sessions, s.id)
		c.mu.Unlock()
	}
	c.mu.Lock()
	c.sessions[o.SID] = s
	c.mu.Unlock()
	if err := c.trickle(a, rn, from, o.SID); err != nil {
		s.close()
		c.respond(from, e, nil, err)
		return
	}
	ufrag, pwd, err := a.GetLocalUserCredentials()
	if err != nil {
		s.close()
		c.respond(from, e, nil, err)
		return
	}
	c.respond(from, e, answer{Ufrag: ufrag, Pwd: pwd, Probe: true, Relays: c.relayCount(relayOnly || o.Choose)}, nil)
	if err := a.GatherCandidates(); err != nil {
		s.close()
		return
	}
	go c.serveSession(s, o)
}

func (c *Client) serveSession(s *session, o offer) {
	defer s.close()
	ctx, cancel := context.WithTimeout(c.ctx, iceTimeout)
	conn, err := s.agent.Accept(ctx, o.Ufrag, o.Pwd)
	if err != nil {
		cancel()
		c.cfg.Logf("connect: session from %s: %v", s.peer, err)
		return
	}
	tr := &quic.Transport{Conn: &icePacketConn{conn}}
	if !s.set(tr, nil) {
		cancel()
		tr.Close()
		return
	}
	ln, err := tr.Listen(serverTLS(), quicConfig())
	if err != nil {
		cancel()
		return
	}
	qc, err := ln.Accept(ctx)
	cancel()
	if err != nil {
		return
	}
	if !s.set(nil, qc) {
		qc.CloseWithError(0, "")
		return
	}
	go c.answerProbes(s)
	for {
		st, err := qc.AcceptStream(c.ctx)
		if err != nil {
			return
		}
		select {
		case c.accept <- &streamConn{Stream: st, qc: qc}:
		case <-c.ctx.Done():
			st.CancelRead(0)
			st.Close()
			return
		}
	}
}

// Listener 交出其他设备打开到这台的流（Config.Serve）。和 relay.Start 的 listener 一样，出来的是原始字节：
// 自己在上面终结 TLS。
//
// 关掉它只停这个 listener 的 Accept（http.Server.Close 会等这个），不关 Client。
func (c *Client) Listener() net.Listener { return &listener{c: c, done: make(chan struct{})} }

type listener struct {
	c    *Client
	done chan struct{}
	once sync.Once
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.c.accept:
		return conn, nil
	case <-l.c.ctx.Done():
		return nil, net.ErrClosed
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *listener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *listener) Addr() net.Addr { return connectAddr("connect") }

type connectAddr string

func (a connectAddr) Network() string { return "connect" }
func (a connectAddr) String() string  { return string(a) }

// streamConn 把一条 QUIC 流包成 net.Conn。
type streamConn struct {
	*quic.Stream
	qc   *quic.Conn
	done func() // dialed streams: no longer open
}

func (s *streamConn) LocalAddr() net.Addr  { return s.qc.LocalAddr() }
func (s *streamConn) RemoteAddr() net.Addr { return s.qc.RemoteAddr() }

// Close 两个方向都关（QUIC 流的 Close 只结束写的一侧，对方再写就写给了一个已经不在的读者）。
func (s *streamConn) Close() error {
	if s.done != nil {
		s.done()
	}
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

// icePacketConn 把 ICE 连接（一条选中的路径，底下可能会换）装成 quic-go 要的报文 socket。
// 所有包都发给「对方」、也都来自「对方」。
type icePacketConn struct{ c *ice.Conn }

func (p *icePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.c.Read(b)
	return n, p.c.RemoteAddr(), err
}
func (p *icePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return p.c.Write(b) }
func (p *icePacketConn) Close() error                              { return p.c.Close() }

// SetReadBuffer / SetWriteBuffer：socket 是 pion 的，在 ICE agent 下面，轮不到我们定大小。有这两个方法，
// quic-go 才不会每个会话都打一条 "is not a *net.UDPConn" 的日志。
func (p *icePacketConn) SetReadBuffer(int) error            { return nil }
func (p *icePacketConn) SetWriteBuffer(int) error           { return nil }
func (p *icePacketConn) LocalAddr() net.Addr                { return p.c.LocalAddr() }
func (p *icePacketConn) SetDeadline(t time.Time) error      { return p.c.SetDeadline(t) }
func (p *icePacketConn) SetReadDeadline(t time.Time) error  { return p.c.SetReadDeadline(t) }
func (p *icePacketConn) SetWriteDeadline(t time.Time) error { return p.c.SetWriteDeadline(t) }

var (
	serverTLSOnce sync.Once
	serverTLSConf *tls.Config
)

// isFakeIP 判断是不是 RFC 2544（198.18.0.0/15），代理 TUN 常用它做 fake-IP 网卡地址。
func isFakeIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1]&0xfe) == 18
}

// serverTLS：QUIC 要一张证书；临时自签的就行，反正没人校验（见包注释）。
func serverTLS() *tls.Config {
	serverTLSOnce.Do(func() {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		serverTLSConf = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}},
			NextProtos: []string{ALPN}, MinVersion: tls.VersionTLS13}
	})
	return serverTLSConf
}
