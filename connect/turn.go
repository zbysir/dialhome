package connect

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v4"
)

const (
	// DefaultMaxAllocPerAccount 是每个账号（或老格式下的每台设备）同时能占用的 TURN allocation 上限。
	// 多网卡设备同时开 UDP/TCP TURN 时，单次会话两端合计可能占 4–8 个；给 48 个既够多台设备并发和重试，也能挡住单人打爆中继端口池。
	DefaultMaxAllocPerAccount = 48
	// DefaultMaxAllocTotal 是这台 TURN 实例全局同时活跃的 allocation 上限。
	DefaultMaxAllocTotal = 500
	// DefaultTURNRateBytesPerSec 是单条 allocation 的转发速率上限（默认 5 MB/s = 40 Mbps）。
	// 超过时丢弃 UDP 包，让跑在上面的 QUIC 拥塞控制自动降速。
	DefaultTURNRateBytesPerSec = 5 << 20
	// DefaultTURNMaxBytesPerAlloc 是单条 allocation 累计转发的字节上限（默认 500 MB，读写合计），
	// 防止被拿去长时间挂机刷大流量。
	DefaultTURNMaxBytesPerAlloc = 500 << 20
	// turnIdle: an allocation nothing went through for this long is taken back. One in use carries ICE keepalives
	// every 2 s, and a session is given up after goneAfter (33 s) without them, so nothing alive is ever this quiet.
	// An App that is killed can't give its allocations back, and they used to count for the 10 minutes they are
	// granted for: a phone App started 8 times within that found the quota full (486), and no way to its computer
	// but a direct one until some ran out.
	turnIdle = time.Minute
)

// TURNConfig 在一个 UDP 端口上跑 STUN + TURN（同一端口号上也开 TCP，给封了 UDP 的网络用）。
type TURNConfig struct {
	Listen   string // 比如 ":3478"
	PublicIP net.IP // 对外宣告的中继地址（VPS 的公网 IP）；nil = 只做 STUN，不中继
	Secret   []byte // 和 Server.TURNSecret 共用
	Realm    string
	// MinPort / MaxPort：分配中继用的 UDP 端口范围（防火墙要放开）。0 = 49152–65535。
	MinPort, MaxPort uint16
	// MaxAllocPerAccount / MaxAllocTotal：并发 allocation 上限；0 用默认值，< 0 不限制。
	MaxAllocPerAccount int
	MaxAllocTotal      int
	// RateBytesPerSec / MaxBytesPerAlloc：单条 allocation 的带宽限速和累计流量上限；0 用默认值，< 0 不限制。
	RateBytesPerSec  int64
	MaxBytesPerAlloc int64
	// allowPrivate：测试里在本机两台设备之间中继。
	allowPrivate bool
	idle         time.Duration // tests; 0 = turnIdle
}

// StartTURN 启动连接器的 STUN / TURN 服务。它中继的是 QUIC，流里跑的是设备自己钉住的 TLS，
// 所以它只知道地址和字节数。
func StartTURN(c TURNConfig) (*turn.Server, error) {
	if c.MinPort == 0 {
		c.MinPort, c.MaxPort = 49152, 65535
	}
	maxPerAcct := c.MaxAllocPerAccount
	if maxPerAcct == 0 {
		maxPerAcct = DefaultMaxAllocPerAccount
	}
	maxTotal := c.MaxAllocTotal
	if maxTotal == 0 {
		maxTotal = DefaultMaxAllocTotal
	}
	rate := c.RateBytesPerSec
	if rate == 0 {
		rate = DefaultTURNRateBytesPerSec
	}
	maxBytes := c.MaxBytesPerAlloc
	if maxBytes == 0 {
		maxBytes = DefaultTURNMaxBytesPerAlloc
	}
	idle := c.idle
	if idle == 0 {
		idle = turnIdle
	}
	udp, err := net.ListenPacket("udp", c.Listen)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", c.Listen)
	if err != nil {
		udp.Close()
		return nil, err
	}
	gen := func() turn.RelayAddressGenerator {
		base := &turn.RelayAddressGeneratorPortRange{RelayAddress: c.PublicIP, Address: "0.0.0.0", MinPort: c.MinPort, MaxPort: c.MaxPort}
		return &limitedGenerator{RelayAddressGenerator: base, rate: rate, maxBytes: maxBytes, idle: idle}
	}
	perm := publicPeerOnly
	if c.allowPrivate {
		perm = func(net.Addr, net.IP) bool { return true }
	}
	lf := logging.NewDefaultLoggerFactory()
	auth := turn.LongTermTURNRESTAuthHandler(string(c.Secret), lf.NewLogger("turn"))
	if c.PublicIP == nil {
		// STUN binding 请求不要认证，照样应答；所有 allocation 都拒掉。
		auth = func(string, string, net.Addr) ([]byte, bool) { return nil, false }
		c.PublicIP = net.IPv4zero
	}
	tracker := newAllocTracker(maxPerAcct, maxTotal)
	return turn.NewServer(turn.ServerConfig{
		Realm:        c.Realm,
		AuthHandler:  auth,
		QuotaHandler: tracker.allow,
		EventHandler: turn.EventHandler{
			OnAllocationCreated: tracker.onCreate,
			OnAllocationDeleted: tracker.onDelete,
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: udp, RelayAddressGenerator: gen(), PermissionHandler: perm,
		}},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener: tcp, RelayAddressGenerator: gen(), PermissionHandler: perm,
		}},
		LoggerFactory: lf,
	})
}

// allocKey 从 TURN REST 用户名里取出计数用的键：
// 新格式 "<expiry>:<account>:<device>" 按账号计数（防止一个账号挂 100 台设备绕过上限）；
// 老格式 "<expiry>:<device>" 退回按设备计数。
func allocKey(username string) string {
	_, rest, ok := strings.Cut(username, ":")
	if !ok || rest == "" {
		return username
	}
	if acct, _, ok := strings.Cut(rest, ":"); ok && acct != "" {
		return acct
	}
	return rest
}

type allocTracker struct {
	maxPerAcct int
	maxTotal   int
	mu         sync.Mutex
	total      int
	perAcct    map[string]int
	active     map[string]string // tuple → acctKey，防重复删减
}

func newAllocTracker(maxPerAcct, maxTotal int) *allocTracker {
	return &allocTracker{
		maxPerAcct: maxPerAcct,
		maxTotal:   maxTotal,
		perAcct:    map[string]int{},
		active:     map[string]string{},
	}
}

func allocTuple(src, dst net.Addr, proto string) string {
	var s, d string
	if src != nil {
		s = src.String()
	}
	if dst != nil {
		d = dst.String()
	}
	return proto + "|" + s + "|" + d
}

func (t *allocTracker) allow(username, _ string, _ net.Addr) bool {
	if t.maxPerAcct < 0 && t.maxTotal < 0 {
		return true
	}
	key := allocKey(username)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.maxTotal > 0 && t.total >= t.maxTotal {
		return false
	}
	if t.maxPerAcct > 0 && t.perAcct[key] >= t.maxPerAcct {
		return false
	}
	return true
}

func (t *allocTracker) onCreate(src, dst net.Addr, proto, username, _ string, _ net.Addr, _ int) {
	tuple := allocTuple(src, dst, proto)
	key := allocKey(username)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.active[tuple]; exists {
		return
	}
	t.active[tuple] = key
	t.total++
	t.perAcct[key]++
}

func (t *allocTracker) onDelete(src, dst net.Addr, proto, _, _ string) {
	tuple := allocTuple(src, dst, proto)
	t.mu.Lock()
	defer t.mu.Unlock()
	key, exists := t.active[tuple]
	if !exists {
		return
	}
	delete(t.active, tuple)
	if t.total > 0 {
		t.total--
	}
	if n := t.perAcct[key] - 1; n <= 0 {
		delete(t.perAcct, key)
	} else {
		t.perAcct[key] = n
	}
}

// limitedGenerator 给每条中继 UDP 连接套上限速和流量配额，以及闲置回收（turnIdle）。
type limitedGenerator struct {
	turn.RelayAddressGenerator
	rate     int64
	maxBytes int64
	idle     time.Duration
}

func (g *limitedGenerator) AllocatePacketConn(network string, requestedPort int) (net.PacketConn, net.Addr, error) {
	conn, addr, err := g.RelayAddressGenerator.AllocatePacketConn(network, requestedPort)
	if err != nil {
		return nil, nil, err
	}
	lc := newLimitedPacketConn(conn, g.rate, g.maxBytes)
	lc.idle = g.idle
	return lc, addr, nil
}

var errTURNQuotaExceeded = errors.New("turn: allocation byte quota exceeded")

type limitedPacketConn struct {
	net.PacketConn
	rate     int64
	maxBytes int64
	burst    float64
	idle     time.Duration // 0 = never taken back

	used   atomic.Int64 // when a packet last went through, unix ns
	mu     sync.Mutex
	total  int64
	tokens float64
	last   time.Time
}

func newLimitedPacketConn(c net.PacketConn, rate, maxBytes int64) *limitedPacketConn {
	var burst float64
	if rate > 0 {
		burst = float64(rate) / 4
		if burst < 256<<10 {
			burst = 256 << 10
		}
	}
	return &limitedPacketConn{
		PacketConn: c,
		rate:       rate,
		maxBytes:   maxBytes,
		burst:      burst,
		tokens:     burst,
		last:       time.Now(),
	}
}

// allow 检查这一帧是否放行。overQuota 为 true 表示累计流量超限，应该断开这条 allocation；
// ok 为 false 且 overQuota 为 false 表示瞬时超速，丢掉这一帧让 QUIC 拥塞控制自动降速。
func (c *limitedPacketConn) allow(n int) (ok, overQuota bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.maxBytes > 0 {
		if c.total+int64(n) > c.maxBytes {
			return false, true
		}
		c.total += int64(n)
	}
	if c.rate > 0 {
		now := time.Now()
		if dt := now.Sub(c.last).Seconds(); dt > 0 {
			c.tokens += dt * float64(c.rate)
			if c.tokens > c.burst {
				c.tokens = c.burst
			}
			c.last = now
		}
		if c.tokens < float64(n) {
			return false, false
		}
		c.tokens -= float64(n)
	}
	return true, false
}

func (c *limitedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.used.Store(time.Now().UnixNano())
	ok, over := c.allow(len(p))
	if over {
		_ = c.PacketConn.Close()
		return 0, errTURNQuotaExceeded
	}
	if !ok {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

// ReadFrom failing is what ends an allocation: pion reads each one's relay socket all the time, and deletes the
// allocation when that fails.
func (c *limitedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.used.CompareAndSwap(0, time.Now().UnixNano())
	for {
		if c.idle > 0 {
			_ = c.PacketConn.SetReadDeadline(time.Unix(0, c.used.Load()).Add(c.idle))
		}
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			if c.idle > 0 && errors.Is(err, os.ErrDeadlineExceeded) && time.Since(time.Unix(0, c.used.Load())) < c.idle {
				continue // written to meanwhile
			}
			_ = c.PacketConn.Close()
			return n, addr, err
		}
		c.used.Store(time.Now().UnixNano())
		ok, over := c.allow(n)
		if over {
			_ = c.PacketConn.Close()
			return 0, nil, errTURNQuotaExceeded
		}
		if !ok {
			continue
		}
		return n, addr, nil
	}
}

// publicPeerOnly：TURN 中继客户端说发哪就发哪，不加限制就成了钻进 VPS 自己的 loopback 和内网的口子
// （包括 169.254.169.254 上的云元数据）。设备只需要用它去够对方的公网地址（server-reflexive）或中继地址，
// 别的一律拒掉。
func publicPeerOnly(_ net.Addr, peer net.IP) bool {
	return !(peer.IsLoopback() || peer.IsPrivate() || peer.IsLinkLocalUnicast() || peer.IsLinkLocalMulticast() ||
		peer.IsUnspecified() || peer.IsMulticast() || isCGNAT(peer))
}

func isCGNAT(ip net.IP) bool { // 100.64.0.0/10，也是 Tailscale 用的段
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64
}
