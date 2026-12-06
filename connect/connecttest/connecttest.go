// Package connecttest 给其他项目的测试跑一个带假 Google 的 Gerdr Connect 控制面：设备不用浏览器就能登录
// 同一个账号，并在本机上经 ICE 互相连通。
package connecttest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/zbysir/dialhome/connect"
)

// Env 是一个运行中的控制面。Sub 是下一次登录拿到的 Google 账号。
type Env struct {
	URL string

	mu     sync.Mutex
	Sub    string
	nonces map[string]string
}

// Start 跑起控制面和它的假 Google，直到测试结束。
func Start(t testing.TB) *Env {
	t.Helper()
	e := &Env{Sub: "user-1", nonces: map[string]string{}}
	g := httptest.NewServer(http.HandlerFunc(e.google))
	t.Cleanup(g.Close)
	dir, err := os.MkdirTemp("", "connecttest")
	if err != nil {
		t.Fatal(err)
	}
	// 设备断开时服务端会写 LastSeen，这发生在测试的 cleanup 阶段。
	t.Cleanup(func() { time.AfterFunc(time.Second, func() { os.RemoveAll(dir) }) })
	s := &connect.Server{Store: &connect.Store{Dir: dir},
		Google: connect.Google{ClientID: "cid", ClientSecret: "secret", AuthURL: g.URL + "/auth", TokenURL: g.URL + "/token"}}
	h := httptest.NewServer(s.Handler())
	t.Cleanup(h.Close)
	s.BaseURL, e.URL = h.URL, h.URL
	return e
}

func token() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (e *Env) google(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/auth":
		q := r.URL.Query()
		code := token()
		e.mu.Lock()
		e.nonces[code] = q.Get("nonce")
		e.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	case "/token":
		_ = r.ParseForm()
		e.mu.Lock()
		nonce, ok := e.nonces[r.Form.Get("code")]
		delete(e.nonces, r.Form.Get("code"))
		sub := e.Sub
		e.mu.Unlock()
		if !ok {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims, _ := json.Marshal(map[string]any{"iss": "https://accounts.google.com", "aud": "cid", "sub": sub,
			"email": sub + "@example.com", "email_verified": true, "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce})
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"})
	default:
		http.NotFound(w, r)
	}
}

// Browser 像真人的浏览器那样跟着登录的跳转走。
func Browser() func(string) error {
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

// Login 让一台设备登录（它的钥匙和登录信息放在 dir 里）。
func (e *Env) Login(t testing.TB, dir, name, kind string) connect.Identity {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := connect.Login(ctx, connect.LoginConfig{Server: e.URL, Dir: dir, Name: name, Kind: kind}, Browser())
	if err != nil {
		t.Fatalf("connect login %s: %v", name, err)
	}
	return id
}
