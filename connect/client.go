package connect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const keyPEMType = "GERDR CONNECT KEY"

// Identity 是这台设备的登录信息：哪个服务器、在上面是哪个设备 id、账号的 email。私钥就放在旁边
// （connect.key），从不离开这台设备。
type Identity struct {
	Server string `json:"server"`
	Device string `json:"device"`
	Email  string `json:"email"`
	Name   string `json:"name,omitempty"`
	Kind   string `json:"kind,omitempty"`
}

func identityPath(dir string) string { return filepath.Join(dir, "connect.json") }
func keyPath(dir string) string      { return filepath.Join(dir, "connect.key") }

// LoadIdentity 读保存的登录信息；这台设备没登录时 ok 为 false。
func LoadIdentity(dir string) (Identity, bool) {
	b, err := os.ReadFile(identityPath(dir))
	if err != nil {
		return Identity{}, false
	}
	var id Identity
	if json.Unmarshal(b, &id) != nil || id.Device == "" || id.Server == "" {
		return Identity{}, false
	}
	if _, err := loadKey(dir, false); err != nil {
		return Identity{}, false
	}
	return id, true
}

func saveIdentity(dir string, id Identity) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(id, "", "  ")
	tmp := identityPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, identityPath(dir))
}

// Logout 忘掉登录信息。钥匙留着，再登录时设备 id 不变（其他设备和它的配对也就还在）。
// 要把设备从账号里删掉用 Client.Remove。
func Logout(dir string) error {
	err := os.Remove(identityPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func loadKey(dir string, create bool) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(keyPath(dir))
	if errors.Is(err, os.ErrNotExist) && create {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath(dir), pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: der}), 0o600); err != nil {
			return nil, err
		}
		return priv, nil
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != keyPEMType {
		return nil, errors.New("connect.key: not a key file")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("connect.key: not an Ed25519 key")
	}
	return priv, nil
}

// LoginConfig 是 Login 要的东西。
type LoginConfig struct {
	Server string // https://connect.example.com
	Dir    string
	Name   string // 账号里其他设备看到的这台设备的名字
	Kind   string // KindHost / KindConsole / KindApp
	HTTP   *http.Client
}

// Login 让这台设备登录：监听一个 loopback 端口，让浏览器在控制面上走一遍 Google 登录（地址交给 open 去打开），
// 再用浏览器带回来的一次性 code 注册自己的公钥，靠只有这个进程持有的 PKCE verifier 证明 code 是自己的。
func Login(ctx context.Context, c LoginConfig, open func(url string) error) (Identity, error) {
	server := strings.TrimRight(c.Server, "/")
	if u, err := url.Parse(server); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Identity{}, fmt.Errorf("bad server address %q", c.Server)
	}
	priv, err := loadKey(c.Dir, true)
	if err != nil {
		return Identity{}, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Identity{}, err
	}
	defer ln.Close()
	verifier, state := randToken(32), randToken(16)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	got := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" || r.URL.Query().Get("state") != state || r.URL.Query().Get("code") == "" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, signedInPage)
		select {
		case got <- r.URL.Query().Get("code"):
		default:
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	loginURL := fmt.Sprintf("%s%s?%s", server, LoginPath, url.Values{
		"port": {fmt.Sprint(port)}, "challenge": {challenge}, "state": {state}}.Encode())
	if err := open(loginURL); err != nil {
		return Identity{}, err
	}
	var code string
	select {
	case code = <-got:
	case <-ctx.Done():
		return Identity{}, ctx.Err()
	}
	prev, _ := LoadIdentity(c.Dir)
	req := registerReq{Code: code, Verifier: verifier, Pub: priv.Public().(ed25519.PublicKey), Name: c.Name, Kind: c.Kind}
	if prev.Server == server {
		req.Device = prev.Device
	}
	body, _ := json.Marshal(req)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	hreq, _ := http.NewRequestWithContext(ctx, http.MethodPost, server+RegisterPath, bytes.NewReader(body))
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(hreq)
	if err != nil {
		return Identity{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		return Identity{}, fmt.Errorf("register: %s", strings.TrimSpace(string(b)))
	}
	var rr registerResp
	if err := json.NewDecoder(resp.Body).Decode(&rr); err != nil {
		return Identity{}, err
	}
	id := Identity{Server: server, Device: rr.Device, Email: rr.Email, Name: c.Name, Kind: c.Kind}
	return id, saveIdentity(c.Dir, id)
}

const signedInPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Signed in</title><body style="font:16px system-ui;padding:3em;text-align:center">
<p>Signed in. You can close this tab.</p><p>登录好了，可以关掉这个页面。</p>`

// --- 运行中的客户端 ---

// Config 是 Start 要的东西。
type Config struct {
	Dir  string
	Logf func(format string, args ...any)
	// Serve：接受别人连进来（host）。只往外拨的设备关掉。
	Serve bool
	// ForceRelay：只用 TURN 中继候选（调试中继；测试）。
	ForceRelay bool
	// Dialer：测试用。
	Dialer *websocket.Dialer
}

// Status 是设置页上显示的东西。
type Status struct {
	Server    string       `json:"server"`
	Device    string       `json:"device"`
	Email     string       `json:"email"`
	Connected bool         `json:"connected"`
	Error     string       `json:"error,omitempty"`
	Devices   []DeviceInfo `json:"devices"`
}

// Handler 回应账号里另一台设备发来的邮箱请求。
type Handler func(ctx context.Context, from string, data json.RawMessage) (any, error)

// Client 是一台已登录设备到控制面的连接，以及它和其他设备之间的会话。
type Client struct {
	cfg  Config
	id   Identity
	priv ed25519.PrivateKey

	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	ws        *websocket.Conn
	wmu       sync.Mutex // gorilla 要求：同一时间只能有一个写者
	connected bool
	lastErr   string
	removed   bool
	devices   []DeviceInfo
	ice       []ICEServer
	pending   map[string]chan envelope
	handlers  map[string]Handler
	onChange  []func()
	sessions  map[string]*session // 按会话 id（两个方向都有）
	toDevice  map[string]*session // 拨出方：到每台设备的当前会话
	accept    chan net.Conn
	ready     chan struct{} // 收到第一个 hello 时关闭
	readyOnce sync.Once
}

// envelope 是两台设备之间邮箱消息的 body。
type envelope struct {
	K    string          `json:"k"`              // 种类
	ID   string          `json:"id,omitempty"`   // 请求 id（响应原样带回）
	Resp bool            `json:"resp,omitempty"` // 这是一条响应
	D    json.RawMessage `json:"d,omitempty"`
	Err  string          `json:"err,omitempty"`
}

// ErrNotSignedIn：在没有保存登录信息的设备上调了 Start。
var ErrNotSignedIn = errors.New("not signed in to Connect")

// Start 在后台连控制面，断了就一直重连，直到 Close。
func Start(cfg Config) (*Client, error) {
	id, ok := LoadIdentity(cfg.Dir)
	if !ok {
		return nil, ErrNotSignedIn
	}
	priv, err := loadKey(cfg.Dir, false)
	if err != nil {
		return nil, err
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		cfg: cfg, id: id, priv: priv, ctx: ctx, cancel: cancel,
		pending: map[string]chan envelope{}, handlers: map[string]Handler{},
		sessions: map[string]*session{}, toDevice: map[string]*session{},
		accept: make(chan net.Conn, 16), ready: make(chan struct{}),
	}
	go c.loop()
	return c, nil
}

// Close 断开连接并结束所有会话。
func (c *Client) Close() error {
	c.cancel()
	c.mu.Lock()
	if c.ws != nil {
		c.ws.Close()
	}
	ss := make([]*session, 0, len(c.sessions))
	for _, s := range c.sessions {
		ss = append(ss, s)
	}
	c.mu.Unlock()
	for _, s := range ss {
		s.close()
	}
	return nil
}

func (c *Client) Identity() Identity { return c.id }

// Ready 等第一次连上（或者 ctx 结束）。
func (c *Client) Ready(ctx context.Context) error {
	select {
	case <-c.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	ds := make([]DeviceInfo, len(c.devices))
	copy(ds, c.devices)
	return Status{Server: c.id.Server, Device: c.id.Device, Email: c.id.Email, Connected: c.connected, Error: c.lastErr, Devices: ds}
}

// Devices 返回账号的设备，以控制面最近一次告诉我们的为准。
func (c *Client) Devices() []DeviceInfo { return c.Status().Devices }

// 设备列表或连接状态变了时调用 OnChange（在单独的 goroutine 里）。
func (c *Client) OnChange(f func()) {
	c.mu.Lock()
	c.onChange = append(c.onChange, f)
	c.mu.Unlock()
}

func (c *Client) changed() {
	c.mu.Lock()
	fs := append([]func(){}, c.onChange...)
	c.mu.Unlock()
	for _, f := range fs {
		go f()
	}
}

// Handle 注册某一种邮箱请求（比如配对）的处理函数。控制面只在同一账号的设备之间转发；
// 放不放行还是 handler 自己决定。
func (c *Client) Handle(kind string, h Handler) {
	c.mu.Lock()
	c.handlers[kind] = h
	c.mu.Unlock()
}

// Remove 把一台设备从账号里删掉（也可以是自己：那就是彻底退出登录）。
func (c *Client) Remove(id string) error { return c.write(msg{T: "remove", ID: id}) }

// Rename 给这台设备改名。
func (c *Client) Rename(name string) error { return c.write(msg{T: "rename", Name: name}) }

func (c *Client) loop() {
	back := time.Second
	for c.ctx.Err() == nil {
		start := time.Now()
		err := c.run()
		c.mu.Lock()
		c.connected = false
		if err != nil && c.ctx.Err() == nil {
			c.lastErr = err.Error()
		}
		removed := c.removed
		c.mu.Unlock()
		c.changed()
		if removed {
			c.cfg.Logf("connect: this device was removed from the account; sign in again to use Connect")
			return
		}
		if time.Since(start) > time.Minute {
			back = time.Second
		}
		select {
		case <-time.After(back):
		case <-c.ctx.Done():
			return
		}
		if back < 30*time.Second {
			back *= 2
		}
	}
}

func wsURL(server string) string {
	if strings.HasPrefix(server, "https://") {
		return "wss://" + strings.TrimPrefix(server, "https://") + WSPath
	}
	return "ws://" + strings.TrimPrefix(server, "http://") + WSPath
}

func (c *Client) run() error {
	d := c.cfg.Dialer
	if d == nil {
		d = &websocket.Dialer{HandshakeTimeout: 15 * time.Second, Proxy: http.ProxyFromEnvironment}
	}
	ws, _, err := d.DialContext(c.ctx, wsURL(c.id.Server), nil)
	if err != nil {
		return err
	}
	defer ws.Close()
	ws.SetReadLimit(maxFrame)
	var ch msg
	_ = ws.SetReadDeadline(time.Now().Add(authWait))
	if err := ws.ReadJSON(&ch); err != nil || ch.T != "challenge" {
		return fmt.Errorf("no challenge: %v", err)
	}
	if err := ws.WriteJSON(msg{T: "auth", Device: c.id.Device, Sig: ed25519.Sign(c.priv, wsSigned(ch.Nonce))}); err != nil {
		return err
	}
	c.mu.Lock()
	c.ws = ws
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.ws == ws {
			c.ws = nil
		}
		c.mu.Unlock()
	}()
	ws.SetPingHandler(func(p string) error {
		_ = ws.SetReadDeadline(time.Now().Add(3 * pingEvery))
		c.wmu.Lock()
		defer c.wmu.Unlock()
		return ws.WriteControl(websocket.PongMessage, []byte(p), time.Now().Add(5*time.Second))
	})
	for {
		_ = ws.SetReadDeadline(time.Now().Add(3 * pingEvery))
		var m msg
		if err := ws.ReadJSON(&m); err != nil {
			return err
		}
		switch m.T {
		case "hello":
			c.mu.Lock()
			c.connected, c.lastErr, c.ice = true, "", m.ICE
			if m.Email != "" {
				c.id.Email = m.Email
			}
			c.mu.Unlock()
			c.readyOnce.Do(func() { close(c.ready) })
			c.changed()
		case "devices":
			c.mu.Lock()
			c.devices = m.Devices
			c.mu.Unlock()
			c.changed()
		case "recv":
			c.recv(m.From, m.Body)
		case "error":
			if m.Ref != "" {
				c.fail(m.Ref, m.Error)
				continue
			}
			if strings.Contains(m.Error, "removed") || strings.Contains(m.Error, "sign in again") {
				c.mu.Lock()
				c.removed = true
				c.mu.Unlock()
				return errors.New(m.Error)
			}
			c.cfg.Logf("connect: server: %s", m.Error)
		}
	}
}

func (c *Client) write(m msg) error {
	c.mu.Lock()
	ws := c.ws
	c.mu.Unlock()
	if ws == nil {
		return errors.New("not connected to the Connect server")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return ws.WriteJSON(m)
}

func (c *Client) post(to string, e envelope) error {
	b, _ := json.Marshal(e)
	return c.write(msg{T: "send", To: to, Body: b, Ref: e.ID})
}

func (c *Client) fail(ref, why string) {
	c.mu.Lock()
	ch := c.pending[ref]
	delete(c.pending, ref)
	c.mu.Unlock()
	if ch != nil {
		ch <- envelope{Err: why}
	}
}

// Request 给另一台设备发邮箱请求并等它回复。
func (c *Client) Request(ctx context.Context, to, kind string, data any, out any) error {
	wait, err := c.start(to, kind, data)
	if err != nil {
		return err
	}
	return wait(ctx, out)
}

// start 发出请求，返回等回复的函数（调用方中间可以先干点别的）。
func (c *Client) start(to, kind string, data any) (func(ctx context.Context, out any) error, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	id := randToken(12)
	ch := make(chan envelope, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	drop := func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}
	if err := c.post(to, envelope{K: kind, ID: id, D: b}); err != nil {
		drop()
		return nil, err
	}
	return func(ctx context.Context, out any) error {
		defer drop()
		select {
		case e := <-ch:
			if e.Err != "" {
				return errors.New(e.Err)
			}
			if out != nil {
				return json.Unmarshal(e.D, out)
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, nil
}

// notify 发一条单向的邮箱消息。
func (c *Client) notify(to, kind string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return c.post(to, envelope{K: kind, D: b})
}

func (c *Client) recv(from string, body json.RawMessage) {
	var e envelope
	if json.Unmarshal(body, &e) != nil {
		return
	}
	if e.Resp {
		c.mu.Lock()
		ch := c.pending[e.ID]
		delete(c.pending, e.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- e
		}
		return
	}
	// ICE 消息就在读循环里按顺序处理：候选地址不能跑到创建它所属会话的那条 offer 前面。
	switch e.K {
	case kindOffer:
		c.onOffer(from, e)
		return
	case kindCand:
		c.onCandidate(from, e.D)
		return
	}
	c.mu.Lock()
	h := c.handlers[e.K]
	c.mu.Unlock()
	if e.ID == "" {
		return
	}
	if h == nil {
		_ = c.post(from, envelope{K: e.K, ID: e.ID, Resp: true, Err: "not supported here"})
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(c.ctx, time.Minute)
		defer cancel()
		res, err := h(ctx, from, e.D)
		r := envelope{K: e.K, ID: e.ID, Resp: true}
		if err != nil {
			r.Err = err.Error()
		} else {
			r.D, _ = json.Marshal(res)
		}
		_ = c.post(from, r)
	}()
}

func (c *Client) respond(to string, req envelope, data any, err error) {
	r := envelope{K: req.K, ID: req.ID, Resp: true}
	if err != nil {
		r.Err = err.Error()
	} else {
		r.D, _ = json.Marshal(data)
	}
	_ = c.post(to, r)
}
