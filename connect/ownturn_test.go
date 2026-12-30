package connect

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeCloudflare 签的凭据，turnAddr 上密钥是 secret 的那个 TURN 认。
func fakeCloudflare(t *testing.T, turnAddr, secret string) OwnTURN {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/turn/keys/kid/credentials/generate-ice-servers" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if b, _ := io.ReadAll(r.Body); string(b) != `{"ttl":86400}` {
			t.Errorf("body %s", b)
		}
		user := fmt.Sprintf("%d:cf", time.Now().Add(time.Hour).Unix())
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"iceServers":[{"urls":["stun:stun.cloudflare.com:3478"]},{"urls":["turn:turn.cloudflare.com:3478?transport=udp"],"username":%q,"credential":%q}]}`,
			user, turnPassword([]byte(secret), user))
	}))
	t.Cleanup(h.Close)
	return OwnTURN{CloudflareKeyID: "kid", CloudflareToken: "tok", cloudflareAPI: h.URL, cloudflareURL: "turn:" + turnAddr + "?transport=tcp"}
}

func TestOwnTURNCheck(t *testing.T) {
	for _, c := range []struct {
		o  OwnTURN
		ok bool
	}{
		{OwnTURN{}, false},
		{OwnTURN{CloudflareKeyID: "a"}, false},
		{OwnTURN{CloudflareKeyID: "a", CloudflareToken: "b"}, true},
		{OwnTURN{CloudflareKeyID: "a", CloudflareToken: "b", URL: "x"}, false},
		{OwnTURN{URL: "turn.example.com"}, false},
		{OwnTURN{URL: "turn.example.com", Username: "u", Password: "p"}, true},
		{OwnTURN{URL: "https://turn.example.com", Username: "u", Password: "p"}, false},
		{OwnTURN{URL: "stun:turn.example.com", Username: "u", Password: "p"}, false},
	} {
		if err := c.o.Check(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.o, err)
		}
	}
	for in, want := range map[string]string{
		"1.2.3.4:3478":                 "turn:1.2.3.4:3478?transport=udp turn:1.2.3.4:3478?transport=tcp",
		"turn:a.example?transport=tcp": "turn:a.example?transport=tcp",
		"turns:a.example:443":          "turns:a.example:443?transport=tcp",
	} {
		got, err := OwnTURN{URL: in}.urls()
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
}

func TestOwnTURNTest(t *testing.T) {
	ctx := context.Background()
	addr := localTURN(t, "mine")
	cf := fakeCloudflare(t, addr, "mine")
	r, err := cf.Test(ctx, addr)
	if err != nil || !r.Receives || r.Relay == "" {
		t.Fatalf("%+v %v", r, err)
	}
	user := fmt.Sprintf("%d:me", time.Now().Add(time.Hour).Unix())
	own := OwnTURN{URL: addr, Username: user, Password: turnPassword([]byte("mine"), user)}
	if r, err := own.Test(ctx, addr); err != nil || !r.Receives {
		t.Fatalf("%+v %v", r, err)
	}
	own.Password = "wrong"
	if _, err := own.Test(ctx, addr); err == nil {
		t.Fatal("a wrong password passed")
	}
	cf.CloudflareToken = "bad"
	if _, err := cf.Test(ctx, addr); err == nil || strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad token: %v", err)
	}
}

// slowTCP 把连接转给 to，每个方向晚 d 送到，每条连接每秒最多 rate 字节（0 = 不限）；数着经过的字节。
func slowTCP(t *testing.T, to string, d time.Duration, rate int) (string, *atomic.Int64) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int64
	type chunk struct {
		at time.Time
		b  []byte
	}
	pipe := func(dst, src net.Conn) {
		ch := make(chan chunk, 4096)
		if rate > 0 {
			ch = make(chan chunk, 1)
		}
		go func() {
			defer close(ch)
			for {
				b := make([]byte, 32<<10)
				k, err := src.Read(b)
				if k > 0 {
					n.Add(int64(k))
					ch <- chunk{time.Now().Add(d), b[:k]}
				}
				if err != nil {
					return
				}
			}
		}()
		for c := range ch {
			time.Sleep(time.Until(c.at))
			if rate > 0 {
				time.Sleep(time.Duration(len(c.b)) * time.Second / time.Duration(rate))
			}
			if _, err := dst.Write(c.b); err != nil {
				break
			}
		}
		dst.Close()
		src.Close()
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", to)
			if err != nil {
				c.Close()
				continue
			}
			go pipe(up, c)
			go pipe(c, up)
		}
	}()
	return ln.Addr().String(), &n
}

func localTURN(t *testing.T, secret string) string {
	// Not on 127.0.0.1: a relay there reaches the machine's own address from that address, not from the one it gives out
	ip := "127.0.0.1"
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil { // sends nothing
		ip = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	if isFakeIP(net.ParseIP(ip)) || ip == "127.0.0.1" {
		addrs, _ := net.InterfaceAddrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
				ip = n.IP.String()
				break
			}
		}
	}
	pc, err := net.ListenPacket("udp4", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	ts, err := StartTURN(TURNConfig{Listen: addr, PublicIP: net.ParseIP(ip), Secret: []byte(secret), Realm: "test", allowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ts.Close() })
	return addr
}

// Only the host has a TURN of its own, the phone knows nothing of it. The phone ends up on whichever is faster all the
// way to it, whatever each one's latency, without its open stream being cut; and can say which one it is.
func TestPhoneChoosesTheFasterRelay(t *testing.T) {
	// Takes the connection and never answers, like a line that loses everything
	silent := func(t *testing.T) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln.Addr().String()
	}
	const slow = 100 << 10
	for _, tc := range []struct {
		name                string
		serverRate, ownRate int
		want                string
	}{
		{"server slow", slow, 1 << 20, RelayCloudflare},
		// Its answers come long after the server's relay could have been picked
		{"own late", slow, 1 << 20, RelayCloudflare},
		{"own slow", 1 << 20, slow, RelayServer},
		{"server down", -1, 1 << 20, RelayCloudflare},
		{"own down", 1 << 20, -1, RelayServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			line := func(secret string, d time.Duration, rate int) (string, *atomic.Int64) {
				if rate < 0 {
					return silent(t), new(atomic.Int64)
				}
				return slowTCP(t, localTURN(t, secret), d, rate)
			}
			late := 45 * time.Millisecond
			if tc.name == "own late" {
				late = 130 * time.Millisecond
			}
			near, nearBytes := line("own", 20*time.Millisecond, tc.serverRate)
			far, farBytes := line("cf", late, tc.ownRate)
			own := fakeCloudflare(t, far, "cf")
			g := newFakeGoogle(t)
			s := &Server{Store: &Store{Dir: serverDir(t)}, ICEURLs: []string{"turn:" + near + "?transport=tcp"}, TURNSecret: []byte("own"),
				Google: Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.srv.URL + "/auth", TokenURL: g.srv.URL + "/token"}}
			h := httptest.NewServer(s.Handler())
			s.BaseURL = h.URL
			defer h.Close()
			mk := func(cfg Config) *Client {
				cfg.Logf = t.Logf
				c, err := Start(cfg)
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
			var told atomic.Int64
			// ForceRelay on the host only: nothing direct leads to it
			host := mk(Config{Dir: login(t, h.URL, "mac", KindHost), Serve: true, ForceRelay: true, OwnTURN: &own})
			phone := mk(Config{Dir: login(t, h.URL, "phone", KindApp), OnPath: func(string) { told.Add(1) }})
			waitFor(t, "the own relay's credentials", func() bool { return len(host.iceServers(true)) == 2 })
			go func() {
				for {
					c, err := host.Listener().Accept()
					if err != nil {
						return
					}
					go io.Copy(c, c)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			id := host.Identity().Device
			t0 := time.Now()
			c, err := phone.Dial(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if took := time.Since(t0); took > 5*time.Second {
				t.Errorf("took %v to come up", took)
			}
			first := phone.toDevice[id]
			chosen := func() string {
				phone.mu.Lock()
				defer phone.mu.Unlock()
				return phone.chosen[id].relay
			}
			if tc.serverRate > 0 && tc.ownRate > 0 {
				for t1 := time.Now(); chosen() == "" && time.Since(t1) < 25*time.Second; time.Sleep(20 * time.Millisecond) {
				}
				t.Logf("chose %s after %v", chosen(), time.Since(t0))
			}
			if r := phone.Relay(id); r != tc.want || phone.Path(id) != "relay" {
				t.Fatalf("on %q (%s), want %q", r, phone.Path(id), tc.want)
			}
			n0, f0 := nearBytes.Load(), farBytes.Load()
			payload := bytes.Repeat([]byte("0123456789abcdef"), 16<<10) // 256 KB
			go c.Write(payload)
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("payload came back wrong: %v", err)
			}
			n, f := nearBytes.Load()-n0, farBytes.Load()-f0
			t.Logf("the server's %d KB, own %d KB", n>>10, f>>10)
			used, other := n, f
			if tc.want == RelayCloudflare {
				used, other = f, n
			}
			if used < int64(len(payload)) || other > used/4 {
				t.Errorf("data went the wrong way: the server's %d, own %d", n, f)
			}
			if phone.toDevice[id] != first {
				t.Error("the session was replaced")
			}
			if told.Load() == 0 {
				t.Error("OnPath never called")
			}
			if tc.name == "server slow" {
				// The next session goes there without measuring
				c.Close()
				first.close()
				if err := phone.Reach(ctx, id); err != nil {
					t.Fatal(err)
				}
				waitFor(t, "the last winner", func() bool { return phone.Relay(id) == tc.want })
			}
		})
	}
}

// What a host gives a dialer that can't choose: the person's own relay, and the control plane's too in the relay-only round.
func TestOwnTURNServers(t *testing.T) {
	c := &Client{ice: []ICEServer{{URLs: []string{"stun:s"}}, {URLs: []string{"turn:s"}, Username: "u"}}}
	c.own = ownState{servers: []ICEServer{{URLs: []string{"turn:o"}, Username: "o"}}}
	if a, b := len(c.iceServers(false)), len(c.iceServers(true)); a != 2 || b != 3 {
		t.Fatal(a, b)
	}
	c.own.until = time.Now().Add(-time.Second)
	if s := c.iceServers(false); len(s) != 2 || s[1].Username != "u" {
		t.Fatalf("expired credentials: %+v", s)
	}
}
