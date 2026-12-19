package connect

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	loginTTL  = 10 * time.Minute // 从 /connect/login 到 Google 回调
	codeTTL   = 2 * time.Minute  // 从 loopback 跳转到 /connect/register
	turnTTL   = 2 * time.Hour    // TURN 凭据有效期（在线设备每半个 TTL 经 hello 刷新，老客户端照样认）
	authWait  = 10 * time.Second // 设备要在这个时间内回应 challenge
	maxFrame  = 64 << 10
	pingEvery = 25 * time.Second
	// rateBurst / rateEvery：每条连接上 "send" 消息的限速。ICE trickle 一次连接也就几十条。
	rateBurst = 200
	rateEvery = 20 * time.Millisecond
	// defaultLoginRatePerMin：每个 IP 每分钟允许的 /connect/login + /connect/register 请求数。
	defaultLoginRatePerMin = 20
)

// Google 是 OIDC 提供方。只有 Google：登录只用 Google 是定好了的。端点做成字段，测试才能指向假的。
type Google struct {
	ClientID, ClientSecret string
	AuthURL, TokenURL      string // 空 = 用 Google 的
}

func (g Google) authURL() string {
	if g.AuthURL != "" {
		return g.AuthURL
	}
	return "https://accounts.google.com/o/oauth2/v2/auth"
}

func (g Google) tokenURL() string {
	if g.TokenURL != "" {
		return g.TokenURL
	}
	return "https://oauth2.googleapis.com/token"
}

// Server 是控制面。把 Handler() 挂在控制面域名下（路径都以 /connect/ 开头）。
type Server struct {
	Domain string // 控制面自己的域名；Google 的 redirect URI 是 https://<Domain>/connect/callback
	Store  *Store
	Google Google
	// ICE：发给设备的 STUN / TURN 地址（turn: 地址会带上用 TURNSecret 签的、每台设备各自的凭据）。
	ICEURLs    []string
	TURNSecret []byte
	// BaseURL 覆盖 https://<Domain>：Connect 用单独的域名时（DIALHOME_CONNECT_DOMAIN），或者测试。
	BaseURL string
	HTTP    *http.Client
	// AllowEmails：可选白名单（完整邮箱或 "@domain"）；空 = 开放注册。
	AllowEmails []string
	// DenyEmails：可选黑名单（完整邮箱或 "@domain"），优先级高于 AllowEmails。
	DenyEmails []string
	// LoginRatePerMin：每个 IP 每分钟的 /connect/login + /connect/register 上限；0 用默认 20，< 0 关闭。
	LoginRatePerMin int
	// TURNTTL 覆盖默认的 2 小时（测试用）。
	TURNTTL time.Duration

	once    sync.Once
	mu      sync.Mutex
	logins  map[string]*pendingLogin // oauth state → 等待中的登录
	codes   map[string]*pendingCode  // 一次性 code → 等待中的注册
	conns   map[string]*wsConn       // 设备 id → 它当前的连接
	limiter *ipLimiter
	upgrade websocket.Upgrader
}

type pendingLogin struct {
	port      int
	challenge string
	state     string // 客户端的 state，原样回传给它
	nonce     string
	created   time.Time
}

type pendingCode struct {
	sub, email, challenge string
	created               time.Time
}

func (s *Server) init() {
	s.once.Do(func() {
		s.logins = map[string]*pendingLogin{}
		s.codes = map[string]*pendingCode{}
		s.conns = map[string]*wsConn{}
		s.upgrade = websocket.Upgrader{
			ReadBufferSize: 4096, WriteBufferSize: 4096,
			// 设备不是浏览器；浏览器里的页面没理由开这个 socket（签名那关反正也过不去，这里只是让错误早点出来）。
			CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
		}
		if s.HTTP == nil {
			s.HTTP = &http.Client{Timeout: 15 * time.Second}
		}
		rate := s.LoginRatePerMin
		if rate == 0 {
			rate = defaultLoginRatePerMin
		}
		if rate > 0 {
			s.limiter = newIPLimiter(rate, time.Minute)
		}
	})
}

func (s *Server) turnDuration() time.Duration {
	if s.TURNTTL > 0 {
		return s.TURNTTL
	}
	return turnTTL
}

// emailMatches 判断邮箱是否命中一条规则（完整邮箱，或 "@example.com" 形式的域名后缀）。
func emailMatches(email string, rules []string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	for _, r := range rules {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		if strings.HasPrefix(r, "@") {
			if strings.HasSuffix(email, r) {
				return true
			}
		} else if email == r {
			return true
		}
	}
	return false
}

// accountAllowed 判断账号是否允许使用 Connect（黑名单 / Store 封禁 / 白名单）。
func (s *Server) accountAllowed(sub, email string) bool {
	if emailMatches(email, s.DenyEmails) {
		return false
	}
	if len(s.AllowEmails) > 0 && !emailMatches(email, s.AllowEmails) {
		return false
	}
	if sub != "" {
		if acct, ok := s.Store.Account(sub); ok && acct.Banned {
			return false
		}
	}
	return true
}

// clientIP 取请求的来源 IP：只有来源本身是内网/回环（同机或 overlay 网络里的 Traefik / nginx）时
// 才信任 X-Forwarded-For / X-Real-IP，公网直连时忽略伪造头。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
				return strings.TrimSpace(first)
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	return host
}

type ipBucket struct {
	count int
	reset time.Time
}

type ipLimiter struct {
	limit  int
	window time.Duration
	mu     sync.Mutex
	seen   map[string]*ipBucket
	lastGC time.Time
}

func newIPLimiter(limit int, window time.Duration) *ipLimiter {
	return &ipLimiter{limit: limit, window: window, seen: map[string]*ipBucket{}, lastGC: time.Now()}
}

func (l *ipLimiter) allow(ip string) bool {
	if l == nil {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastGC) > l.window || len(l.seen) > 10000 {
		for k, b := range l.seen {
			if now.After(b.reset) {
				delete(l.seen, k)
			}
		}
		l.lastGC = now
	}
	b := l.seen[ip]
	if b == nil || now.After(b.reset) {
		l.seen[ip] = &ipBucket{count: 1, reset: now.Add(l.window)}
		return true
	}
	if b.count >= l.limit {
		return false
	}
	b.count++
	return true
}

func (s *Server) base() string {
	if s.BaseURL != "" {
		return strings.TrimRight(s.BaseURL, "/")
	}
	return "https://" + s.Domain
}

// Handler 处理 /connect/*。
func (s *Server) Handler() http.Handler {
	s.init()
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+LoginPath, s.login)
	mux.HandleFunc("GET "+CallbackPath, s.callback)
	mux.HandleFunc("POST "+RegisterPath, s.register)
	mux.HandleFunc("GET "+WSPath, s.ws)
	return mux
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) gc() {
	now := time.Now()
	for k, p := range s.logins {
		if now.Sub(p.created) > loginTTL {
			delete(s.logins, k)
		}
	}
	for k, p := range s.codes {
		if now.Sub(p.created) > codeTTL {
			delete(s.codes, k)
		}
	}
}

// login：本机上的客户端监听 127.0.0.1:<port>，在浏览器里打开这个地址。PKCE 把它将拿到的 code 绑在只有它
// 持有的 verifier 上，所以路上被看到的 code（浏览器历史、本机的恶意页面）拿去也没用。
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow(clientIP(r)) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	q := r.URL.Query()
	port, err := strconv.Atoi(q.Get("port"))
	challenge, state := q.Get("challenge"), q.Get("state")
	if err != nil || port < 1024 || port > 65535 || len(challenge) != 43 || len(state) > 128 {
		http.Error(w, "bad login request", http.StatusBadRequest)
		return
	}
	if s.Google.ClientID == "" {
		http.Error(w, "sign-in is not configured on this server", http.StatusServiceUnavailable)
		return
	}
	st, nonce := randToken(24), randToken(24)
	s.mu.Lock()
	s.gc()
	if len(s.logins) > 10000 {
		s.mu.Unlock()
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	s.logins[st] = &pendingLogin{port: port, challenge: challenge, state: state, nonce: nonce, created: time.Now()}
	s.mu.Unlock()
	// cookie 把回调和发起登录的那个浏览器绑在一起。名字按 state 区分：同一个浏览器里同时发起两次登录
	// （两台设备、或者点了两次）时，固定名字的 cookie 会被后一次覆盖，先发起的那次回来就对不上（2026-12-07 实测）。
	http.SetCookie(w, &http.Cookie{Name: loginCookie(st), Value: st, Path: "/connect/", MaxAge: int(loginTTL.Seconds()),
		HttpOnly: true, Secure: strings.HasPrefix(s.base(), "https://"), SameSite: http.SameSiteLaxMode})
	v := url.Values{
		"client_id":     {s.Google.ClientID},
		"redirect_uri":  {s.base() + CallbackPath},
		"response_type": {"code"},
		"scope":         {"openid email"},
		"state":         {st},
		"nonce":         {nonce},
		"prompt":        {"select_account"},
	}
	http.Redirect(w, r, s.Google.authURL()+"?"+v.Encode(), http.StatusFound)
}

// loginCookie 是一次登录的 cookie 名。
func loginCookie(state string) string {
	h := sha256.Sum256([]byte(state))
	return "connect_login_" + hex.EncodeToString(h[:8])
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st := q.Get("state")
	ck, _ := r.Cookie(loginCookie(st))
	s.mu.Lock()
	p := s.logins[st]
	delete(s.logins, st)
	s.mu.Unlock()
	if p == nil || ck == nil || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(st)) != 1 || time.Since(p.created) > loginTTL {
		http.Error(w, "this sign-in expired; start again from the app", http.StatusBadRequest)
		return
	}
	if e := q.Get("error"); e != "" {
		http.Error(w, "Google sign-in was cancelled: "+e, http.StatusBadRequest)
		return
	}
	sub, email, err := s.exchange(r.Context(), q.Get("code"), p.nonce)
	if err != nil {
		log.Printf("connect: google sign-in: %v", err)
		http.Error(w, "Google sign-in failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	if !s.accountAllowed(sub, email) {
		http.Error(w, "this account is not allowed on this server", http.StatusForbidden)
		return
	}
	if _, err := s.Store.UpsertAccount(sub, email); err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	code := randToken(24)
	s.mu.Lock()
	s.gc()
	if len(s.codes) > 10000 {
		s.mu.Unlock()
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	s.codes[code] = &pendingCode{sub: sub, email: email, challenge: p.challenge, created: time.Now()}
	s.mu.Unlock()
	http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/callback?%s", p.port,
		url.Values{"code": {code}, "state": {p.state}}.Encode()), http.StatusFound)
}

// exchange 拿 Google 的 code 去它的 token 端点换 ID token 并读出来。token 是走 TLS 直接从 Google 拿的，
// 用我们的 client secret 认证过，所以不用验签（OIDC Core 3.1.3.7 第 6 步）；claims 还是要查。
func (s *Server) exchange(ctx context.Context, code, nonce string) (sub, email string, err error) {
	if code == "" {
		return "", "", errors.New("no code")
	}
	form := url.Values{
		"code":          {code},
		"client_id":     {s.Google.ClientID},
		"client_secret": {s.Google.ClientSecret},
		"redirect_uri":  {s.base() + CallbackPath},
		"grant_type":    {"authorization_code"},
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.Google.tokenURL(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var tr struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK || tr.IDToken == "" {
		return "", "", fmt.Errorf("token endpoint: %d %s", resp.StatusCode, tr.Error)
	}
	parts := strings.Split(tr.IDToken, ".")
	if len(parts) != 3 {
		return "", "", errors.New("malformed id token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", err
	}
	var c struct {
		Iss           string          `json:"iss"`
		Aud           json.RawMessage `json:"aud"`
		Sub           string          `json:"sub"`
		Email         string          `json:"email"`
		EmailVerified json.RawMessage `json:"email_verified"`
		Exp           int64           `json:"exp"`
		Nonce         string          `json:"nonce"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", "", err
	}
	if c.Iss != "accounts.google.com" && c.Iss != "https://accounts.google.com" && s.Google.TokenURL == "" {
		return "", "", errors.New("wrong issuer")
	}
	var aud string
	if json.Unmarshal(c.Aud, &aud) != nil || aud != s.Google.ClientID {
		return "", "", errors.New("wrong audience")
	}
	if time.Now().Unix() > c.Exp {
		return "", "", errors.New("expired id token")
	}
	if c.Nonce != nonce {
		return "", "", errors.New("nonce mismatch")
	}
	// Google 发的是 bool；老 token 里是字符串 "true"。
	if v := strings.Trim(string(c.EmailVerified), `"`); v != "true" {
		return "", "", errors.New("email not verified")
	}
	if c.Sub == "" {
		return "", "", errors.New("no subject")
	}
	return c.Sub, strings.ToLower(c.Email), nil
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow(clientIP(r)) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	var req registerReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	p := s.codes[req.Code]
	delete(s.codes, req.Code)
	s.mu.Unlock()
	sum := sha256.Sum256([]byte(req.Verifier))
	if p == nil || time.Since(p.created) > codeTTL ||
		subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(p.challenge)) != 1 {
		http.Error(w, "sign-in code expired or invalid", http.StatusUnauthorized)
		return
	}
	if !s.accountAllowed(p.sub, p.email) {
		http.Error(w, "this account is not allowed on this server", http.StatusForbidden)
		return
	}
	switch req.Kind {
	case KindHost, KindConsole, KindApp:
	default:
		http.Error(w, "bad kind", http.StatusBadRequest)
		return
	}
	d, err := s.Store.Register(p.sub, req.Device, ed25519.PublicKey(req.Pub), cleanName(req.Name), req.Kind)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.broadcast(p.sub)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(registerResp{Device: d.ID, Email: p.email})
}

// --- 设备的 WebSocket：设备列表 + 邮箱 ---

type wsConn struct {
	c       *websocket.Conn
	device  Device
	out     chan msg
	done    chan struct{}
	closeMu sync.Once
}

func (c *wsConn) close() {
	c.closeMu.Do(func() { close(c.done); c.c.Close() })
}

func (c *wsConn) send(m msg) {
	select {
	case c.out <- m:
	case <-c.done:
	default:
		// 设备不读自己的 socket，就别想在这儿占着内存：断掉，它会重连。
		c.close()
	}
}

func (s *Server) ws(w http.ResponseWriter, r *http.Request) {
	c, err := s.upgrade.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	c.SetReadLimit(maxFrame)
	nonce := randToken(24)
	_ = c.SetWriteDeadline(time.Now().Add(authWait))
	if err := c.WriteJSON(msg{T: "challenge", Nonce: nonce}); err != nil {
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(authWait))
	var a msg
	if err := c.ReadJSON(&a); err != nil || a.T != "auth" {
		c.Close()
		return
	}
	d, ok := s.Store.Device(a.Device)
	if !ok || !verifyWS(d.Pub, nonce, a.Sig) {
		_ = c.WriteJSON(msg{T: "error", Error: "unknown device or bad signature; sign in again"})
		c.Close()
		return
	}
	acct, ok := s.Store.Account(d.Account)
	if !ok {
		c.Close()
		return
	}
	if !s.accountAllowed(acct.Sub, acct.Email) {
		_ = c.WriteJSON(msg{T: "error", Error: "this account is not allowed on this server"})
		c.Close()
		return
	}
	conn := &wsConn{c: c, device: d, out: make(chan msg, 256), done: make(chan struct{})}
	s.mu.Lock()
	old := s.conns[d.ID]
	s.conns[d.ID] = conn
	s.mu.Unlock()
	if old != nil {
		old.close() // 同一台设备又连上来了（换了网络）：新连接为准
	}
	s.Store.Seen(d.ID)
	go s.writer(conn)
	conn.send(msg{T: "hello", Device: d.ID, Email: acct.Email, ICE: s.iceFor(d.Account, d.ID)})
	s.broadcast(d.Account)
	s.reader(conn)
	conn.close()
	s.mu.Lock()
	if s.conns[d.ID] == conn {
		delete(s.conns, d.ID)
	}
	s.mu.Unlock()
	s.Store.Seen(d.ID)
	s.broadcast(d.Account)
}

func (s *Server) writer(c *wsConn) {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	refreshEvery := s.turnDuration() / 2
	if refreshEvery < time.Second {
		refreshEvery = time.Second
	}
	refresh := time.NewTicker(refreshEvery)
	defer refresh.Stop()
	for {
		select {
		case m := <-c.out:
			_ = c.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.c.WriteJSON(m); err != nil {
				c.close()
				return
			}
		case <-t.C:
			_ = c.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.c.WriteMessage(websocket.PingMessage, nil); err != nil {
				c.close()
				return
			}
		case <-refresh.C:
			// 每半个 TURN TTL 推送一次新的 hello，让一直在线的设备无缝拿到新鲜 TURN 凭据；
			// 如果账号在这期间被封禁，也在这里及时踢掉。
			acct, ok := s.Store.Account(c.device.Account)
			if !ok || !s.accountAllowed(acct.Sub, acct.Email) {
				_ = c.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_ = c.c.WriteJSON(msg{T: "error", Error: "this account is not allowed on this server"})
				c.close()
				return
			}
			_ = c.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.c.WriteJSON(msg{T: "hello", Device: c.device.ID, Email: acct.Email, ICE: s.iceFor(c.device.Account, c.device.ID)}); err != nil {
				c.close()
				return
			}
		case <-c.done:
			return
		}
	}
}

func (s *Server) reader(c *wsConn) {
	c.c.SetPongHandler(func(string) error { return c.c.SetReadDeadline(time.Now().Add(3 * pingEvery)) })
	tokens, last := rateBurst, time.Now()
	for {
		_ = c.c.SetReadDeadline(time.Now().Add(3 * pingEvery))
		var m msg
		if err := c.c.ReadJSON(&m); err != nil {
			return
		}
		// 这期间设备可能已经被（别的设备）删掉了，或账号被封禁：马上停止服务它。
		if _, ok := s.Store.Device(c.device.ID); !ok {
			c.send(msg{T: "error", Error: "this device was removed from the account"})
			return
		}
		if acct, ok := s.Store.Account(c.device.Account); !ok || !s.accountAllowed(acct.Sub, acct.Email) {
			c.send(msg{T: "error", Error: "this account is not allowed on this server"})
			return
		}
		switch m.T {
		case "send":
			now := time.Now()
			tokens += int(now.Sub(last) / rateEvery)
			if tokens > rateBurst {
				tokens = rateBurst
			}
			last = now
			if tokens <= 0 {
				c.send(msg{T: "error", Ref: m.Ref, Error: "slow down"})
				continue
			}
			tokens--
			s.forward(c, m)
		case "remove":
			if ok, _ := s.Store.Remove(c.device.Account, m.ID); ok {
				s.mu.Lock()
				t := s.conns[m.ID]
				s.mu.Unlock()
				if t != nil {
					t.send(msg{T: "error", Error: "this device was removed from the account"})
					go func() { time.Sleep(200 * time.Millisecond); t.close() }()
				}
				s.broadcast(c.device.Account)
			}
		case "rename":
			_ = s.Store.Rename(c.device.ID, cleanName(m.Name))
			s.broadcast(c.device.Account)
		}
	}
}

// forward 把一段不透明的 body 转给同一账号的另一台设备。服务端从不读它：里面是 ICE 凭据和候选地址
// （中间人可以调包，但什么也得不到：里面那层 TLS 是钉住的）和 PAKE 消息（离线也推不出配对码的任何信息）。
func (s *Server) forward(c *wsConn, m msg) {
	s.mu.Lock()
	t := s.conns[m.To]
	s.mu.Unlock()
	if t == nil || t.device.Account != c.device.Account || m.To == c.device.ID {
		c.send(msg{T: "error", Ref: m.Ref, Error: "offline"})
		return
	}
	t.send(msg{T: "recv", From: c.device.ID, Body: m.Body, Ref: m.Ref})
}

// broadcast 把账号的设备列表发给它每台在线的设备。
func (s *Server) broadcast(account string) {
	ds := s.Store.Devices(account)
	s.mu.Lock()
	online := map[string]*wsConn{}
	for id, c := range s.conns {
		if c.device.Account == account {
			online[id] = c
		}
	}
	s.mu.Unlock()
	list := make([]DeviceInfo, 0, len(ds))
	for _, d := range ds {
		_, on := online[d.ID]
		list = append(list, DeviceInfo{ID: d.ID, Name: d.Name, Kind: d.Kind, Online: on, Created: d.Created, LastSeen: d.LastSeen})
	}
	for id, c := range online {
		mine := make([]DeviceInfo, len(list))
		copy(mine, list)
		for i := range mine {
			mine[i].Self = mine[i].ID == id
		}
		c.send(msg{T: "devices", Devices: mine})
	}
}

// iceFor：给这台设备的 STUN / TURN 服务器，带上 TURN 凭据（TURN REST API 的做法：用户名
// "<expiry>:<account>:<device>"，密码 HMAC-SHA1(secret, username)；turn.go 按同样的规则校验并按账号计配额）。
func (s *Server) iceFor(account, device string) []ICEServer {
	var stun, turn []string
	for _, u := range s.ICEURLs {
		if strings.HasPrefix(u, "turn:") || strings.HasPrefix(u, "turns:") {
			turn = append(turn, u)
		} else {
			stun = append(stun, u)
		}
	}
	var out []ICEServer
	if len(stun) > 0 {
		out = append(out, ICEServer{URLs: stun})
	}
	if len(turn) > 0 && len(s.TURNSecret) > 0 {
		user := fmt.Sprintf("%d:%s:%s", time.Now().Add(s.turnDuration()).Unix(), account, device)
		out = append(out, ICEServer{URLs: turn, Username: user, Credential: turnPassword(s.TURNSecret, user)})
	}
	return out
}

func turnPassword(secret []byte, user string) string {
	h := hmac.New(sha1.New, secret)
	h.Write([]byte(user))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Online 报告设备当前有没有连接（管理页用）。
func (s *Server) Online(id string) bool {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[id] != nil
}
