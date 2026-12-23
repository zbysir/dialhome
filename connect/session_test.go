package connect

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/ice/v4"
)

func TestIsFakeIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"198.18.0.1", true},
		{"198.18.2.189", true},
		{"198.19.255.254", true},
		{"198.17.255.254", false},
		{"198.20.0.1", false},
		{"10.49.68.171", false},
		{"100.64.0.1", false},
		{"2409:8962:e8f:127b::1", false},
	}
	for _, tc := range cases {
		if got := isFakeIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("isFakeIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

// 同一台设备重试发来新的 offer 时，host 上还没建好连接的旧 incoming 会话要立刻关掉，不能挂满 30s 占着 TURN 配额。
func TestNewOfferClosesPendingIncomingSession(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	host := start(t, login(t, srv.URL, "mac", KindHost), true)
	console := start(t, login(t, srv.URL, "phone", KindApp), false)
	hostID := host.Identity().Device
	waitFor(t, "host online", func() bool {
		for _, d := range console.Devices() {
			if d.ID == hostID && d.Online {
				return true
			}
		}
		return false
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 发第一个不会完成 ICE 的 offer
	var ans1 answer
	if err := console.Request(ctx, hostID, kindOffer, offer{SID: "sid-old", Ufrag: "u1", Pwd: "p1"}, &ans1); err != nil {
		t.Fatalf("first offer: %v", err)
	}
	waitFor(t, "old session present", func() bool {
		host.mu.Lock()
		defer host.mu.Unlock()
		return host.sessions["sid-old"] != nil
	})

	// 同一设备发第二个 offer，旧的未就绪会话应立刻被关闭移除
	var ans2 answer
	if err := console.Request(ctx, hostID, kindOffer, offer{SID: "sid-new", Ufrag: "u2", Pwd: "p2"}, &ans2); err != nil {
		t.Fatalf("second offer: %v", err)
	}
	waitFor(t, "old pending session closed", func() bool {
		host.mu.Lock()
		defer host.mu.Unlock()
		return host.sessions["sid-old"] == nil && host.sessions["sid-new"] != nil
	})
}

// 纯 TURN 兜底模式（offer.Relay=true）不经任何本地 host 候选，0ms 等待提名，应很快经 relay 连上并收发数据。
func TestRelayOnlyAttemptConnectsFast(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	turnAddr := pc.LocalAddr().String()
	pc.Close()
	ts, err := StartTURN(TURNConfig{
		Listen:       turnAddr,
		PublicIP:     net.ParseIP("127.0.0.1"),
		Secret:       []byte("relay-secret"),
		Realm:        "test",
		allowPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()

	g := newFakeGoogle(t)
	s := &Server{
		Store:      &Store{Dir: serverDir(t)},
		ICEURLs:    []string{"stun:" + turnAddr, "turn:" + turnAddr + "?transport=udp"},
		TURNSecret: []byte("relay-secret"),
		Google:     Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token"},
	}
	h := httptest.NewServer(s.Handler())
	s.BaseURL = h.URL
	defer h.Close()

	host := start(t, login(t, h.URL, "mac", KindHost), true)
	phone := start(t, login(t, h.URL, "phone", KindApp), false)
	hostID := host.Identity().Device
	waitFor(t, "host online", func() bool {
		for _, d := range phone.Devices() {
			if d.ID == hostID && d.Online {
				return true
			}
		}
		return false
	})
	if !host.hasTURN() || !phone.hasTURN() {
		t.Fatalf("expected hasTURN()=true on both sides")
	}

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

	// 直接走一次 relayOnly 拨号，验证 offer.Relay=true 与 0ms 提名等待
	sess := &session{id: randToken(12), peer: hostID, ready: make(chan struct{})}
	phone.mu.Lock()
	phone.toDevice[hostID] = sess
	phone.sessions[sess.id] = sess
	phone.mu.Unlock()
	t.Cleanup(sess.close)

	t0 := time.Now()
	if err := phone.dialSession(context.Background(), sess, attempt{
		nets:      []ice.NetworkType{ice.NetworkTypeUDP4},
		timeout:   5 * time.Second,
		relayOnly: true,
	}); err != nil {
		t.Fatalf("relayOnly dialSession failed: %v", err)
	}
	close(sess.ready)
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatalf("relayOnly took too long: %v", d)
	}
	if p := phone.Path(hostID); p != "relay" {
		t.Fatalf("expected path=relay, got %q", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := phone.Dial(ctx, hostID)
	if err != nil {
		t.Fatalf("Dial stream: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("got %q, want ping", buf)
	}
}

// 控制面 WebSocket 半开假死（写入成功但对端不再回 Pong）时，NetworkChanged 应在 clientPongWait 内断开并自动重连，而不是干等 75s。
func TestHalfOpenWSReconnectsFastOnNetworkChanged(t *testing.T) {
	origPing, origPong, origIP := clientPingEvery, clientPongWait, ipCheckEvery
	clientPingEvery, clientPongWait, ipCheckEvery = 5*time.Second, 200*time.Millisecond, 5*time.Second
	t.Cleanup(func() { clientPingEvery, clientPongWait, ipCheckEvery = origPing, origPong, origIP })

	g := newFakeGoogle(t)
	srv := &Server{
		Store:  &Store{Dir: serverDir(t)},
		Google: Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token"},
	}
	baseHandler := srv.Handler()
	var dials atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WSPath && dials.Add(1) == 1 {
			// 第 1 次连接：走完 challenge/auth/hello 后故意不再读（模拟切网后 TCP 半开黑洞，不回 Pong）。
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			_ = ws.WriteJSON(msg{T: "challenge", Nonce: "n1"})
			var a msg
			if err := ws.ReadJSON(&a); err != nil {
				return
			}
			_ = ws.WriteJSON(msg{T: "hello", Device: a.Device, Email: "user-1@example.com"})
			// 卡住不读不回，直到测试结束或客户端主动关掉连接
			time.Sleep(5 * time.Second)
			return
		}
		baseHandler.ServeHTTP(w, r)
	}))
	srv.BaseURL = h.URL
	defer h.Close()

	dir := login(t, h.URL, "mac", KindHost)
	c := start(t, dir, true)
	if dials.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", dials.Load())
	}

	t0 := time.Now()
	c.NetworkChanged()
	waitFor(t, "reconnected after half-open WS", func() bool {
		return dials.Load() >= 2 && c.Status().Connected
	})
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("reconnect after half-open WS took too long: %v", d)
	}
}
