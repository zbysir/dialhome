package connect

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

// OwnTURN 是用户自己的 TURN，加在控制面给的那些旁边：控制面那台的线路断了，或者不想用它转，都还有一条路。
// 二选一：Cloudflare Realtime TURN 的钥匙，或者一台自建的（coturn 之类）的地址和固定账号。
//
// 只要一头配就够：这台设备在上面开的中转地址是个公网 UDP 地址，对方照直连那样往它发就行，不用知道凭据
// （所以手机 App 不用配，旧版的也能用）。凭据从不离开这台设备，控制面也看不到。
//
// 救不了控制面本身连不上：那时候两台设备互相叫不到。
type OwnTURN struct {
	CloudflareKeyID, CloudflareToken string

	URL                string // "turn:host[:port][?transport=udp|tcp]"、"turns:…"，也可以只写 "host[:port]"
	Username, Password string

	cloudflareAPI, cloudflareURL string // 测试用
}

const (
	cloudflareAPI = "https://rtc.live.cloudflare.com"
	// cloudflareURL 用域名：Cloudflare 说它的 IP 会变。只用 TCP，有两个原因：开着 Clash 之类 fake-ip 代理的电脑
	// 会把域名解析成 198.18.x，TCP 照样能穿过代理，UDP 不行；ICE 总是先选 UDP 的中转，给了 UDP 就会永远绕去
	// Cloudflare（国内 181 ms），不走近的那台（88 ms，2026-12-29 实测）。
	cloudflareURL = "turn:turn.cloudflare.com:3478?transport=tcp"
	// cloudflareTTL：最长能给 48 小时。过一半就换，它的接口断上半天也不耽误。
	cloudflareTTL = 24 * time.Hour
	ownTURNRetry  = time.Minute
)

// ErrCloudflareKey：Cloudflare 不认这把钥匙。
var ErrCloudflareKey = errors.New("Cloudflare doesn't accept this key id and token")

// Check 看填的东西像不像样，不碰网络。
func (o OwnTURN) Check() error {
	cf, own := o.CloudflareKeyID != "" || o.CloudflareToken != "", o.URL != "" || o.Username != "" || o.Password != ""
	switch {
	case cf && own:
		return errors.New("either a Cloudflare key or a TURN server, not both")
	case cf:
		if o.CloudflareKeyID == "" || o.CloudflareToken == "" {
			return errors.New("the Cloudflare key needs both its id and its token")
		}
		return nil
	case !own:
		return errors.New("no relay given")
	}
	if o.Username == "" || o.Password == "" {
		return errors.New("the TURN server needs a user name and a password")
	}
	_, err := o.urls()
	return err
}

// urls 把用户填的地址变成 pion 认的。没说走 UDP 还是 TCP 就两样都给，哪样通用哪样。
func (o OwnTURN) urls() ([]string, error) {
	u := strings.TrimSpace(o.URL)
	if !strings.HasPrefix(u, "turn:") && !strings.HasPrefix(u, "turns:") {
		if strings.Contains(u, "://") {
			return nil, fmt.Errorf("bad TURN address %q: want turn:host:port", o.URL)
		}
		u = "turn:" + u
	}
	p, err := stun.ParseURI(u)
	if err != nil {
		return nil, fmt.Errorf("bad TURN address %q: %w", o.URL, err)
	}
	if strings.Contains(u, "?") {
		return []string{u}, nil
	}
	if p.Scheme == stun.SchemeTypeTURNS {
		return []string{u + "?transport=tcp"}, nil // 不带的话 pion 当成 DTLS，自建的几乎都是 TLS
	}
	return []string{u + "?transport=udp", u + "?transport=tcp"}, nil
}

// servers 拿到可以交给 ICE 的地址和凭据；until 是凭据什么时候过期，零值 = 不过期。
func (o OwnTURN) servers(ctx context.Context) (out []ICEServer, until time.Time, err error) {
	if err := o.Check(); err != nil {
		return nil, until, err
	}
	if o.CloudflareKeyID == "" {
		urls, err := o.urls()
		return []ICEServer{{URLs: urls, Username: o.Username, Credential: o.Password}}, until, err
	}
	api, turnURL := cloudflareAPI, cloudflareURL
	if o.cloudflareAPI != "" {
		api, turnURL = o.cloudflareAPI, o.cloudflareURL
	}
	body, _ := json.Marshal(map[string]int{"ttl": int(cloudflareTTL / time.Second)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		api+"/v1/turn/keys/"+url.PathEscape(o.CloudflareKeyID)+"/credentials/generate-ice-servers", bytes.NewReader(body))
	if err != nil {
		return nil, until, err
	}
	req.Header.Set("Authorization", "Bearer "+o.CloudflareToken)
	req.Header.Set("Content-Type", "application/json")
	until = time.Now().Add(cloudflareTTL)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, until, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return nil, until, err
	}
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusNotFound:
		return nil, until, fmt.Errorf("%w (HTTP %d)", ErrCloudflareKey, res.StatusCode)
	case res.StatusCode/100 != 2:
		return nil, until, fmt.Errorf("Cloudflare: HTTP %d", res.StatusCode)
	}
	var got struct {
		ICEServers []ICEServer `json:"iceServers"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return nil, until, fmt.Errorf("Cloudflare: %w", err)
	}
	for _, s := range got.ICEServers {
		if s.Username != "" && s.Credential != "" {
			return []ICEServer{{URLs: []string{turnURL}, Username: s.Username, Credential: s.Credential}}, until, nil
		}
	}
	return nil, until, errors.New("Cloudflare: no TURN credentials in its answer")
}

// ownState 是 Client 上当前生效的那份，受 c.mu 保护。
type ownState struct {
	servers []ICEServer
	until   time.Time
	err     string
	name    string // RelayCloudflare or RelayTURN
	stop    context.CancelFunc
}

// SetOwnTURN 换上（nil = 不用）用户自己的 TURN，对之后建的会话生效，已经通着的不动。
func (c *Client) SetOwnTURN(o *OwnTURN) {
	ctx, cancel := context.WithCancel(c.ctx)
	c.mu.Lock()
	if c.own.stop != nil {
		c.own.stop()
	}
	c.own = ownState{stop: cancel, name: RelayTURN}
	if o != nil && o.CloudflareKeyID != "" {
		c.own.name = RelayCloudflare
	}
	c.mu.Unlock()
	if o == nil {
		return
	}
	go c.keepOwnTURN(ctx, *o)
}

// keepOwnTURN 在后台备好凭据：建会话时不能再等 Cloudflare 一个来回。
func (c *Client) keepOwnTURN(ctx context.Context, o OwnTURN) {
	for {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		servers, until, err := o.servers(rctx)
		cancel()
		c.mu.Lock()
		if ctx.Err() != nil { // 已经换成别的了
			c.mu.Unlock()
			return
		}
		if err == nil {
			c.own.servers, c.own.until, c.own.err = servers, until, ""
		} else {
			c.own.err = err.Error() // 手里那份没过期就接着用
		}
		c.mu.Unlock()
		next := time.Now().Add(ownTURNRetry)
		if err != nil {
			c.cfg.Logf("connect: own TURN: %v", err)
		} else if until.IsZero() {
			return
		} else {
			next = time.Now().Add(time.Until(until) / 2)
		}
		// 按墙上时间等，不用一个长 timer：电脑合盖睡着时 timer 不走，醒来手里的早过期了
		next = next.Round(0)
		for time.Now().Round(0).Before(next) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(ownTURNRetry, 5*time.Second)):
			}
		}
	}
}

// OwnTURNError 说明用户自己的 TURN 现在为什么用不上，"" = 没配或者没问题。
func (c *Client) OwnTURNError() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.own.err
}

// iceServers 是建会话用的服务器：控制面给的 + 用户自己的。两台 TURN 都有、又不是 all 时只给用户自己的那台：对方是不会
// 自己挑的旧版（offer.Choose），两台都给它，它只会按延迟选。只走中转的那一轮总是 all：自己那台断了还能连上。
func (c *Client) iceServers(all bool) []ICEServer {
	c.mu.Lock()
	defer c.mu.Unlock()
	own := c.own.servers
	if !c.own.until.IsZero() && !time.Now().Before(c.own.until) {
		own = nil
	}
	var out []ICEServer
	for _, s := range c.ice {
		if all || len(own) == 0 || s.Username == "" {
			out = append(out, s)
		}
	}
	return append(out, own...)
}

// TURNTest 是 OwnTURN.Test 的结果。
type TURNTest struct {
	Relay string // 分到的中转地址
	// Receives：从外面发到中转地址的包真的转回来了。false 多半是自建那台没放开中转用的 UDP 端口；
	// 也可能只是这台电脑自己发不出 UDP，所以不当成失败。
	Receives bool
	Took     time.Duration // 连上并分到中转地址用了多久
}

// Test 真的在上面开一个中转，再从外面往里发一个包。stunAddr（host:port）用来问这台设备的公网地址（TURN 只放行问过的 IP）。
func (o OwnTURN) Test(ctx context.Context, stunAddr string) (TURNTest, error) {
	servers, _, err := o.servers(ctx)
	if err != nil {
		return TURNTest{}, err
	}
	var last error
	for _, s := range servers {
		for _, u := range s.URLs {
			r, err := testTURN(ctx, u, s.Username, s.Credential, stunAddr)
			if err == nil {
				return r, nil
			}
			last = err
		}
	}
	return TURNTest{}, last
}

// turnConn 是一台 TURN 上开好的一个中转。
type turnConn struct {
	client *turn.Client
	relay  net.PacketConn
	under  net.PacketConn
	once   sync.Once
}

func (t *turnConn) Close() {
	t.once.Do(func() {
		// 先断底下的：线路很慢时，好好告别也要排队
		t.under.Close()
		t.relay.Close()
		t.client.Close()
	})
}

func openTURN(ctx context.Context, rawURL, user, pass string) (*turnConn, error) {
	u, err := stun.ParseURI(rawURL)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(u.Host, fmt.Sprint(u.Port))
	cfg := &turn.ClientConfig{Username: user, Password: pass, LoggerFactory: logging.NewDefaultLoggerFactory()}
	var d net.Dialer
	switch {
	case u.Proto == stun.ProtoTypeUDP && u.Scheme == stun.SchemeTypeTURN:
		if cfg.Conn, err = net.ListenPacket("udp4", ""); err != nil {
			return nil, err
		}
		cfg.TURNServerAddr = addr
	case u.Proto == stun.ProtoTypeTCP:
		conn, err := d.DialContext(ctx, "tcp4", addr)
		if err != nil {
			return nil, err
		}
		if u.Scheme == stun.SchemeTypeTURNS {
			tc := tls.Client(conn, &tls.Config{ServerName: u.Host})
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			conn = tc
		}
		cfg.Conn = turn.NewSTUNConn(conn)
	default:
		return nil, errors.New("TURN over DTLS can't be tested; use ?transport=tcp")
	}
	cl, err := turn.NewClient(cfg)
	if err != nil {
		cfg.Conn.Close()
		return nil, err
	}
	fail := func(err error) (*turnConn, error) {
		cl.Close()
		cfg.Conn.Close()
		return nil, err
	}
	if err := cl.Listen(); err != nil {
		return fail(err)
	}
	relay, err := cl.AllocateWithContext(ctx)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", addr, err))
	}
	return &turnConn{client: cl, relay: relay, under: cfg.Conn}, nil
}

func testTURN(ctx context.Context, rawURL, user, pass, stunAddr string) (TURNTest, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	t0 := time.Now()
	tc, err := openTURN(ctx, rawURL, user, pass)
	if err != nil {
		return TURNTest{}, err
	}
	defer tc.Close()
	r := TURNTest{Relay: tc.relay.LocalAddr().String(), Took: time.Since(t0)}
	r.Receives = relayReceives(ctx, tc.client, tc.relay, stunAddr)
	return r, nil
}

// relayReceives 从一个普通 UDP 口往中转地址发包，看它转不转得回来：对方设备就是这么用它的。
func relayReceives(ctx context.Context, cl *turn.Client, relay net.PacketConn, stunAddr string) bool {
	out, err := net.ListenPacket("udp4", "")
	if err != nil {
		return false
	}
	defer out.Close()
	me, err := publicAddr(ctx, out, stunAddr)
	if err != nil || cl.CreatePermission(me) != nil {
		return false
	}
	want := []byte("dialhome relay test " + randToken(8))
	got := make(chan struct{})
	go func() {
		b := make([]byte, 1500)
		for {
			n, _, err := relay.ReadFrom(b)
			if err != nil {
				return
			}
			if bytes.Equal(b[:n], want) {
				close(got)
				return
			}
		}
	}()
	for range 6 {
		_, _ = out.WriteTo(want, relay.LocalAddr())
		select {
		case <-got:
			return true
		case <-ctx.Done():
			return false
		case <-time.After(400 * time.Millisecond):
		}
	}
	return false
}

// publicAddr 问 STUN 服务器：从这个口发出去的包，外面看到的是哪个地址。
func publicAddr(ctx context.Context, conn net.PacketConn, stunAddr string) (net.Addr, error) {
	to, err := net.ResolveUDPAddr("udp4", stunAddr)
	if err != nil {
		return nil, err
	}
	defer conn.SetReadDeadline(time.Time{})
	b := make([]byte, 1500)
	for range 3 {
		req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
		if _, err := conn.WriteTo(req.Raw, to); err != nil {
			return nil, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		n, _, err := conn.ReadFrom(b)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		res := &stun.Message{Raw: append([]byte(nil), b[:n]...)}
		var a stun.XORMappedAddress
		if res.Decode() == nil && res.TransactionID == req.TransactionID && a.GetFrom(res) == nil {
			return &net.UDPAddr{IP: a.IP, Port: a.Port}, nil
		}
	}
	return nil, errors.New("no answer from the STUN server")
}
