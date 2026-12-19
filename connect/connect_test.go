package connect

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGoogle 是个 OIDC 提供方，谁来要都以给定的 subject 登录。
type fakeGoogle struct {
	mu     sync.Mutex
	sub    string
	nonces map[string]string // code → nonce
	srv    *httptest.Server
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	g := &fakeGoogle{sub: "user-1", nonces: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := randToken(8)
		g.mu.Lock()
		g.nonces[code] = q.Get("nonce")
		g.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		g.mu.Lock()
		nonce, ok := g.nonces[r.Form.Get("code")]
		delete(g.nonces, r.Form.Get("code"))
		sub := g.sub
		g.mu.Unlock()
		if !ok || r.Form.Get("client_secret") != "secret" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims, _ := json.Marshal(map[string]any{"iss": "https://accounts.google.com", "aud": "cid", "sub": sub,
			"email": sub + "@example.com", "email_verified": true, "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce})
		tok := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": tok})
	})
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	return g
}

// serverDir：设备断开时服务端会写 LastSeen，测试里这发生在 cleanup 阶段，那时 t.TempDir 自己的 cleanup
// 已经要求目录是空的了。
func serverDir(t *testing.T) string {
	d, err := os.MkdirTemp("", "connect-server")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { time.AfterFunc(time.Second, func() { os.RemoveAll(d) }) })
	return d
}

func newServer(t *testing.T, g *fakeGoogle) *httptest.Server {
	s := &Server{Store: &Store{Dir: serverDir(t)},
		Google: Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token"}}
	h := httptest.NewServer(s.Handler())
	s.BaseURL = h.URL
	t.Cleanup(h.Close)
	return h
}

// browser 像真人的浏览器那样跟着登录的跳转走（cookie 也带上）。
func browser(t *testing.T) func(string) error {
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar}
	return func(u string) error {
		resp, err := hc.Get(u)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("%d %s", resp.StatusCode, b)
		}
		return nil
	}
}

func login(t *testing.T, srv, name, kind string) string {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := Login(ctx, LoginConfig{Server: srv, Dir: dir, Name: name, Kind: kind}, browser(t))
	if err != nil {
		t.Fatalf("login %s: %v", name, err)
	}
	if id.Email != "user-1@example.com" || id.Device == "" {
		t.Fatalf("identity: %+v", id)
	}
	return dir
}

func start(t *testing.T, dir string, serve bool) *Client {
	t.Helper()
	c, err := Start(Config{Dir: dir, Serve: serve, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	return c
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestLoginDevicesMailboxAndStreams(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	hostDir := login(t, srv.URL, "mac", KindHost)
	consoleDir := login(t, srv.URL, "laptop", KindConsole)
	host := start(t, hostDir, true)
	console := start(t, consoleDir, false)

	hostID := host.Identity().Device
	waitFor(t, "the console to see the host online", func() bool {
		for _, d := range console.Devices() {
			if d.ID == hostID && d.Online && d.Kind == KindHost && d.Name == "mac" {
				return true
			}
		}
		return false
	})

	// 邮箱请求 / 响应。
	host.Handle("ping", func(_ context.Context, from string, d json.RawMessage) (any, error) {
		if from != console.Identity().Device {
			return nil, errors.New("wrong sender")
		}
		var s string
		_ = json.Unmarshal(d, &s)
		return s + " pong", nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var got string
	if err := console.Request(ctx, hostID, "ping", "hi", &got); err != nil || got != "hi pong" {
		t.Fatalf("request: %q %v", got, err)
	}
	if err := console.Request(ctx, hostID, "nope", nil, nil); err == nil {
		t.Fatal("unknown kind should fail")
	}

	// 走 ICE + QUIC 的流：host 的 listener 上跑一个 echo 服务。
	go func() {
		ln := host.Listener()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if _, err := c.Write([]byte("echo " + line)); err != nil {
						return
					}
				}
			}()
		}
	}()
	for i := 0; i < 3; i++ { // 一个会话上开几条流
		s, err := console.Dial(ctx, hostID)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		fmt.Fprintf(s, "hello %d\n", i)
		line, err := bufio.NewReader(s).ReadString('\n')
		if err != nil || line != fmt.Sprintf("echo hello %d\n", i) {
			t.Fatalf("stream %d: %q %v", i, line, err)
		}
		s.Close()
	}
	if p := console.Path(hostID); p != "direct" {
		t.Fatalf("path = %q, want direct (both on this machine)", p)
	}

	// console 不接受会话。
	if _, err := host.Dial(ctx, console.Identity().Device); err == nil {
		t.Fatal("dialling a console should fail")
	}

	// 把 host 从账号里删掉：它会收到通知并停下。
	if err := console.Remove(hostID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the host to notice it was removed", func() bool { return !host.Status().Connected })
	waitFor(t, "the host to leave the list", func() bool {
		for _, d := range console.Devices() {
			if d.ID == hostID {
				return false
			}
		}
		return true
	})
}

func TestOtherAccountCantReach(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	hostDir := login(t, srv.URL, "mac", KindHost)
	g.mu.Lock()
	g.sub = "user-2"
	g.mu.Unlock()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := Login(ctx, LoginConfig{Server: srv.URL, Dir: dir, Name: "intruder", Kind: KindConsole}, browser(t)); err != nil {
		t.Fatal(err)
	}
	host := start(t, hostDir, true)
	other := start(t, dir, false)
	waitFor(t, "the device list", func() bool { return len(other.Devices()) > 0 })
	time.Sleep(100 * time.Millisecond)
	if n := len(other.Devices()); n != 1 {
		t.Fatalf("other account sees %d devices", n)
	}
	if _, err := other.Dial(ctx, host.Identity().Device); err == nil {
		t.Fatal("a device of another account reached the host")
	}
}

func TestLoginCodeNeedsVerifier(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	// 在 code 发往 loopback 客户端的路上把它偷走，拿它去注册试试。
	jar, _ := cookiejar.New(nil)
	var code string
	hc := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host != "" && r.URL.Path == "/callback" {
			code = r.URL.Query().Get("code")
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := hc.Get(srv.URL + LoginPath + "?port=40000&state=x&challenge=" + randToken(32)[:43])
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if code == "" {
		t.Fatal("no code")
	}
	body := fmt.Sprintf(`{"code":%q,"verifier":"guess","pub":"%s","name":"x","kind":"console"}`, code,
		base64.StdEncoding.EncodeToString(make([]byte, 32)))
	r, err := http.Post(srv.URL+RegisterPath, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("register with a stolen code: %d", r.StatusCode)
	}
}

func TestThroughTURN(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	ts, err := StartTURN(TURNConfig{Listen: addr, PublicIP: net.ParseIP("127.0.0.1"), Secret: []byte("s3"),
		Realm: "test", allowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()
	g := newFakeGoogle(t)
	s := &Server{Store: &Store{Dir: serverDir(t)}, ICEURLs: []string{"turn:" + addr + "?transport=udp"}, TURNSecret: []byte("s3"),
		Google: Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token"}}
	h := httptest.NewServer(s.Handler())
	s.BaseURL = h.URL
	defer h.Close()
	hostDir, consoleDir := login(t, h.URL, "mac", KindHost), login(t, h.URL, "laptop", KindConsole)
	mk := func(dir string, serve bool) *Client {
		c, err := Start(Config{Dir: dir, Serve: serve, ForceRelay: true, Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := c.Ready(ctx); err != nil {
			t.Fatal(err)
		}
		return c
	}
	host, console := mk(hostDir, true), mk(consoleDir, false)
	go func() {
		c, err := host.Listener().Accept()
		if err == nil {
			io.Copy(c, c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := console.Dial(ctx, host.Identity().Device)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 1<<20) // 1 MB 经中继过去再回来
	for i := range payload {
		payload[i] = byte(i)
	}
	go c.Write(payload)
	back := make([]byte, len(payload))
	if _, err := io.ReadFull(c, back); err != nil {
		t.Fatal(err)
	}
	for i := range back {
		if back[i] != payload[i] {
			t.Fatalf("byte %d differs", i)
		}
	}
	if p := console.Path(host.Identity().Device); p != "relay" {
		t.Fatalf("path = %q, want relay", p)
	}
	if ts.AllocationCount() == 0 {
		t.Fatal("no TURN allocation")
	}
}

// 同一个浏览器里同时发起两次登录（两台设备一起登）：两次都要能回到各自的 loopback。
func TestTwoLoginsInOneBrowser(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	jar, _ := cookiejar.New(nil)
	var google []string
	var codes []string
	hc := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Path == "/auth" && len(google) < 2 && r.URL.Query().Get("stop") == "" {
			google = append(google, r.URL.String())
			return http.ErrUseLastResponse
		}
		if r.URL.Path == "/callback" && r.URL.Host != "" && !strings.Contains(r.URL.Path, "/connect/") {
			codes = append(codes, r.URL.Query().Get("code"))
			return http.ErrUseLastResponse
		}
		return nil
	}}
	for _, port := range []string{"40001", "40002"} {
		resp, err := hc.Get(srv.URL + LoginPath + "?port=" + port + "&state=x&challenge=" + randToken(32)[:43])
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if len(google) != 2 {
		t.Fatalf("expected two trips to Google, got %d", len(google))
	}
	// 先发起的那次后回来
	for _, u := range []string{google[0], google[1]} {
		resp, err := hc.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			t.Fatalf("callback failed: %d", resp.StatusCode)
		}
	}
	if len(codes) != 2 || codes[0] == "" || codes[1] == "" {
		t.Fatalf("both logins should reach their loopback: %v", codes)
	}
}

func TestAllocTrackerAndKey(t *testing.T) {
	if got := allocKey("1700000:sub1:dev1"); got != "sub1" {
		t.Fatalf("allocKey(new) = %q, want sub1", got)
	}
	if got := allocKey("1700000:dev1"); got != "dev1" {
		t.Fatalf("allocKey(old) = %q, want dev1", got)
	}
	tr := newAllocTracker(2, 3)
	a1 := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1001}
	a2 := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1002}
	a3 := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1003}
	b1 := &net.UDPAddr{IP: net.IPv4(5, 6, 7, 8), Port: 2001}
	b2 := &net.UDPAddr{IP: net.IPv4(5, 6, 7, 8), Port: 2002}
	dst := &net.UDPAddr{IP: net.IPv4(9, 9, 9, 9), Port: 3478}

	if !tr.allow("100:acctA:dev1", "r", a1) {
		t.Fatal("1st for acctA should be allowed")
	}
	tr.onCreate(a1, dst, "udp", "100:acctA:dev1", "r", dst, 0)
	if !tr.allow("100:acctA:dev2", "r", a2) {
		t.Fatal("2nd for acctA (another device) should be allowed")
	}
	tr.onCreate(a2, dst, "udp", "100:acctA:dev2", "r", dst, 0)
	if tr.allow("100:acctA:dev3", "r", a3) {
		t.Fatal("3rd for acctA should hit per-account limit")
	}
	if !tr.allow("100:acctB:dev1", "r", b1) {
		t.Fatal("1st for acctB should be allowed")
	}
	tr.onCreate(b1, dst, "udp", "100:acctB:dev1", "r", dst, 0)
	if tr.allow("100:acctB:dev2", "r", b2) {
		t.Fatal("4th total should hit global limit")
	}
	// 删除一条后释放配额，重复删除不扣成负数
	tr.onDelete(a1, dst, "udp", "100:acctA:dev1", "r")
	tr.onDelete(a1, dst, "udp", "100:acctA:dev1", "r")
	if !tr.allow("100:acctA:dev3", "r", a3) {
		t.Fatal("acctA should have slot again after delete")
	}
}

func TestLimitedPacketConnQuota(t *testing.T) {
	c1, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// 上限 100 字节，不限速
	lc := newLimitedPacketConn(c1, -1, 100)
	if _, err := lc.WriteTo(make([]byte, 60), c2.LocalAddr()); err != nil {
		t.Fatalf("first write should succeed: %v", err)
	}
	if _, err := lc.WriteTo(make([]byte, 60), c2.LocalAddr()); !errors.Is(err, errTURNQuotaExceeded) {
		t.Fatalf("second write should exceed quota, got: %v", err)
	}
}

func TestLoginRateLimit(t *testing.T) {
	g := newFakeGoogle(t)
	s := &Server{
		Store:           &Store{Dir: serverDir(t)},
		LoginRatePerMin: 2,
		Google:          Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token"},
	}
	h := httptest.NewServer(s.Handler())
	s.BaseURL = h.URL
	defer h.Close()

	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	hit := func(ip string) int {
		req, _ := http.NewRequest(http.MethodGet, h.URL+LoginPath+"?port=40001&state=x&challenge="+randToken(32)[:43], nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := hit("203.0.113.1"); got != http.StatusFound {
		t.Fatalf("1st = %d, want 302", got)
	}
	if got := hit("203.0.113.1"); got != http.StatusFound {
		t.Fatalf("2nd = %d, want 302", got)
	}
	if got := hit("203.0.113.1"); got != http.StatusTooManyRequests {
		t.Fatalf("3rd = %d, want 429", got)
	}
	if got := hit("203.0.113.2"); got != http.StatusFound {
		t.Fatalf("other IP = %d, want 302", got)
	}
}

func TestAccountAllowDenyAndBan(t *testing.T) {
	g := newFakeGoogle(t)
	dir := serverDir(t)
	s := &Server{
		Store:       &Store{Dir: dir},
		AllowEmails: []string{"alice@example.com", "bad@example.com"},
		DenyEmails:  []string{"bad@example.com"},
		Google:      Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token"},
	}
	h := httptest.NewServer(s.Handler())
	s.BaseURL = h.URL
	defer h.Close()

	tryLogin := func(sub string) (string, error) {
		g.mu.Lock()
		g.sub = sub
		g.mu.Unlock()
		d := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := Login(ctx, LoginConfig{Server: h.URL, Dir: d, Name: "dev", Kind: KindHost}, func(u string) error {
			jar, _ := cookiejar.New(nil)
			hc := &http.Client{Jar: jar}
			resp, err := hc.Get(u)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode >= 400 {
				return fmt.Errorf("status %d", resp.StatusCode)
			}
			return nil
		})
		return d, err
	}

	if _, err := tryLogin("other"); err == nil {
		t.Fatal("non-allowlisted email should be rejected")
	}
	if _, err := tryLogin("bad"); err == nil {
		t.Fatal("denylisted email should be rejected")
	}
	devDir, err := tryLogin("alice")
	if err != nil {
		t.Fatalf("allowlisted email should succeed: %v", err)
	}

	// 模拟另一个进程（dialhome connect ban）直接改盘封禁账号
	cliStore := &Store{Dir: dir}
	if _, ok, err := cliStore.SetBanned("alice@example.com", true); err != nil || !ok {
		t.Fatalf("SetBanned failed: ok=%v err=%v", ok, err)
	}
	// 被封后再次登录应被拒
	if _, err := tryLogin("alice"); err == nil {
		t.Fatal("banned account should be rejected on login")
	}
	// 已注册设备连 WS 也应被拒（不上线）
	c, err := Start(Config{Dir: devDir, Serve: false, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := c.Ready(ctx); err == nil {
		t.Fatal("banned account should not become ready on ws")
	}
}
