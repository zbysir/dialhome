package connect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	prodToken = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"
	devToken  = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22"
	goneToken = "cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33"
)

type applePush struct {
	path, jwt string
	header    http.Header
	body      []byte
}

// fakeApple 是一台苹果推送服务器：只认自己环境里的令牌，签名不对就 403。
type fakeApple struct {
	mu   sync.Mutex
	got  []applePush
	srv  *httptest.Server
	fail int // 非 0：一律回这个状态
}

func newFakeApple(t *testing.T, key *ecdsa.PublicKey, tokens ...string) *fakeApple {
	a := &fakeApple{}
	a.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(status int, reason string) {
			w.WriteHeader(status)
			if reason != "" {
				_ = json.NewEncoder(w).Encode(map[string]string{"reason": reason})
			}
		}
		if r.ProtoMajor != 2 {
			answer(http.StatusHTTPVersionNotSupported, "HTTP/2 only") // 真的苹果只收 HTTP/2
			return
		}
		jwt := strings.TrimPrefix(r.Header.Get("authorization"), "bearer ")
		b, _ := io.ReadAll(r.Body)
		token := strings.TrimPrefix(r.URL.Path, "/3/device/")
		a.mu.Lock()
		a.got = append(a.got, applePush{path: r.URL.Path, jwt: jwt, header: r.Header.Clone(), body: b})
		fail := a.fail
		a.mu.Unlock()
		switch {
		case fail != 0:
			answer(fail, "InternalServerError")
		case !validJWT(jwt, key):
			answer(http.StatusForbidden, "InvalidProviderToken")
		case token == goneToken:
			answer(http.StatusGone, "Unregistered")
		case !contains(tokens, token):
			answer(http.StatusBadRequest, "BadDeviceToken")
		default:
			answer(http.StatusOK, "")
		}
	}))
	a.srv.EnableHTTP2 = true
	a.srv.StartTLS()
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeApple) pushes() []applePush {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]applePush(nil), a.got...)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func validJWT(jwt string, key *ecdsa.PublicKey) bool {
	p := strings.Split(jwt, ".")
	if len(p) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil || len(sig) != 64 {
		return false
	}
	head, _ := base64.RawURLEncoding.DecodeString(p[0])
	claims, _ := base64.RawURLEncoding.DecodeString(p[1])
	var h struct{ Alg, Kid string }
	var c struct {
		Iss string
		Iat int64
	}
	if json.Unmarshal(head, &h) != nil || json.Unmarshal(claims, &c) != nil || h.Alg != "ES256" || h.Kid != "KEY1" || c.Iss != "TEAM1" ||
		time.Since(time.Unix(c.Iat, 0)) > time.Hour {
		return false
	}
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	return ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// newPush：正式环境认 prodToken，测试环境认 devToken。
func newPush(t *testing.T, perMin int) (url string, prod, sandbox *fakeApple) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	key, err := LoadPushKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	prod, sandbox = newFakeApple(t, &k.PublicKey, prodToken), newFakeApple(t, &k.PublicKey, devToken)
	pool := x509.NewCertPool()
	pool.AddCert(prod.srv.Certificate())
	pool.AddCert(sandbox.srv.Certificate())
	hc := prod.srv.Client()
	hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	p := &Push{KeyID: "KEY1", TeamID: "TEAM1", Topic: "com.example.app", Key: key,
		Production: prod.srv.URL, Sandbox: sandbox.srv.URL, HTTP: hc, PerMin: perMin}
	mux := http.NewServeMux()
	mux.Handle(PushPath, p)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + PushPath, prod, sandbox
}

func push(t *testing.T, url string, q PushRequest) (int, string) {
	t.Helper()
	b, _ := json.Marshal(q)
	res, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func box(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }

func TestPush(t *testing.T) {
	url, prod, sandbox := newPush(t, 0)
	if st, out := push(t, url, PushRequest{Token: prodToken, Box: box(100), Collapse: "abc", Lang: "zh"}); st != 200 {
		t.Fatalf("%d %s", st, out)
	}
	got := prod.pushes()
	if len(got) != 1 || len(sandbox.pushes()) != 0 {
		t.Fatalf("正式版的令牌只该推给正式环境：%d %d", len(got), len(sandbox.pushes()))
	}
	h := got[0].header
	for k, want := range map[string]string{"apns-topic": "com.example.app", "apns-push-type": "alert", "apns-priority": "10", "apns-collapse-id": "abc"} {
		if h.Get(k) != want {
			t.Errorf("%s = %q，要 %q", k, h.Get(k), want)
		}
	}
	var body struct {
		Aps struct {
			Alert   struct{ Title, Body string }
			Sound   string
			Mutable int `json:"mutable-content"`
		}
		Box string
	}
	if err := json.Unmarshal(got[0].body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Box != box(100) || body.Aps.Mutable != 1 || body.Aps.Sound != "default" || !strings.Contains(body.Aps.Alert.Body, "打开看看") {
		t.Errorf("%s", got[0].body)
	}

	// 签名攒着用，不是每条新签一个
	push(t, url, PushRequest{Token: prodToken, Box: box(10)})
	got = prod.pushes()
	if len(got) != 2 || got[0].jwt != got[1].jwt {
		t.Error("第二条换了签名")
	}
	if !strings.Contains(string(got[1].body), "Open the App") {
		t.Errorf("没给语言时该是英文：%s", got[1].body)
	}
}

// 开发版（模拟器、Xcode 直接装的）的令牌只有测试环境认：正式环境说不对就去那边推。
func TestPushDevelopmentBuild(t *testing.T) {
	url, prod, sandbox := newPush(t, 0)
	if st, out := push(t, url, PushRequest{Token: devToken, Box: box(10)}); st != 200 {
		t.Fatalf("%d %s", st, out)
	}
	if len(prod.pushes()) != 1 || len(sandbox.pushes()) != 1 {
		t.Fatalf("%d %d", len(prod.pushes()), len(sandbox.pushes()))
	}
}

// 不能再用的令牌：App 删了（410），或者两个环境都不认。
func TestPushGone(t *testing.T) {
	url, _, sandbox := newPush(t, 0)
	if st, _ := push(t, url, PushRequest{Token: goneToken, Box: box(10)}); st != http.StatusGone || len(sandbox.pushes()) != 0 {
		t.Errorf("删了的 App：%d", st)
	}
	if st, _ := push(t, url, PushRequest{Token: strings.Repeat("dd", 32), Box: box(10)}); st != http.StatusGone {
		t.Errorf("两边都不认的：%d", st)
	}
}

// 苹果那边出错时不能说成「令牌没了」：电脑会把手机忘掉。
func TestPushAppleDown(t *testing.T) {
	url, prod, _ := newPush(t, 0)
	prod.fail = 500
	if st, _ := push(t, url, PushRequest{Token: prodToken, Box: box(10)}); st != http.StatusBadGateway {
		t.Errorf("500：%d", st)
	}
	prod.srv.Close()
	if st, _ := push(t, url, PushRequest{Token: prodToken, Box: box(10)}); st != http.StatusBadGateway {
		t.Errorf("连不上：%d", st)
	}
}

func TestPushRefused(t *testing.T) {
	url, prod, _ := newPush(t, 0)
	for name, q := range map[string]PushRequest{
		"没有令牌":        {Box: box(10)},
		"令牌里有路径":      {Token: "../../3/device/" + prodToken, Box: box(10)},
		"令牌是大写":       {Token: strings.ToUpper(prodToken), Box: box(10)},
		"没有内容":        {Token: prodToken},
		"内容不是 base64": {Token: prodToken, Box: `","aps":{}`},
		"太长":          {Token: prodToken, Box: box(3000)},
		"替换的名字太长":     {Token: prodToken, Box: box(10), Collapse: strings.Repeat("x", 65)},
	} {
		if st, _ := push(t, url, q); st != http.StatusBadRequest {
			t.Errorf("%s：%d", name, st)
		}
	}
	if res, err := http.Get(url); err != nil || res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET：%v %v", res, err)
	}
	if n := len(prod.pushes()); n != 0 {
		t.Errorf("不对的请求到了苹果那里：%d 条", n)
	}
	// 收得下的最长一条，加上外面那层也不超过苹果的 4096
	if st, _ := push(t, url, PushRequest{Token: prodToken, Box: box(maxBox / 4 * 3), Lang: "zh"}); st != 200 {
		t.Errorf("最长的一条：%d", st)
	}
	if n := len(prod.pushes()[0].body); n > 4096 {
		t.Errorf("给苹果的有 %d 字节", n)
	}
}

func TestPushRateLimit(t *testing.T) {
	url, _, _ := newPush(t, 3)
	for i := range 3 {
		if st, _ := push(t, url, PushRequest{Token: prodToken, Box: box(10)}); st != 200 {
			t.Fatalf("第 %d 条：%d", i+1, st)
		}
	}
	if st, _ := push(t, url, PushRequest{Token: prodToken, Box: box(10)}); st != http.StatusTooManyRequests {
		t.Errorf("第 4 条：%d", st)
	}
}
