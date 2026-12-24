package connect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Push 把 Gerdr 的通知转给苹果（APNs）：iPhone App 不在前台时，「等你 / 跑完了 / 出错了」靠它弹出来。
//
// 为什么非要有它：iOS 不让 App 在后台挂着连接（安卓 App 就是那么收的），后台通知只有苹果推送一条路；而推送要用
// App 开发者账号的钥匙签名，这把钥匙不能发到每个用户的电脑上，只能放在一台服务器上。
//
// 这里看得到什么：手机的推送令牌、什么时候有一条通知、密文多长。**看不到内容**：内容由电脑用手机给它的钥匙加密，
// 那把钥匙走的是手机和电脑自己的连接，只有手机上的通知扩展解得开（格式见 Gerdr 仓库 docs/dev/IOS.md）。
// 苹果看到的也只有密文。
//
// 什么都不存：令牌由电脑保存，每次随请求带来。也不用登录：知道令牌才推得了，令牌只有手机、它配对的电脑和苹果知道；
// 别人拿到了，最多让手机弹出下面那句固定的话，填不进自己的字。
type Push struct {
	KeyID, TeamID string
	Topic         string // App 的 bundle id
	Key           *ecdsa.PrivateKey
	// 苹果的两个地址；空 = 正式的（测试指向假的）。
	Production, Sandbox string
	HTTP                *http.Client
	// PerMin：每个来源 IP、每台手机每分钟最多几条；0 用默认 120，< 0 关闭。
	PerMin int

	once           sync.Once
	byIP, byDevice *ipLimiter

	mu       sync.Mutex
	jwt      string
	jwtSince time.Time
}

// PushPath 和 Connect 用同一个域名（电脑上只配一个服务器地址），由前面那层按这个路径转给 `dialhome push`。
const PushPath = "/connect/push"

const (
	apnsProduction = "https://api.push.apple.com"
	apnsSandbox    = "https://api.sandbox.push.apple.com"
	// jwtTTL：苹果要求签名用的令牌 20 分钟到 1 小时换一次，换得更勤会回 TooManyProviderTokenUpdates。
	jwtTTL = 40 * time.Minute
	// pushKeep：手机关机 / 没网时苹果替我们留多久。一夜够了，再久的「等你」多半已经过时。
	pushKeep          = 24 * time.Hour
	defaultPushPerMin = 120
	// maxBox：苹果整条最多 4096 字节，外面那层 JSON 不到 300。
	maxBox = 3700
)

// PushRequest 是电脑发来的一条通知。
type PushRequest struct {
	Token    string `json:"token"`              // 手机的推送令牌（十六进制）
	Box      string `json:"box"`                // base64 的密文，原样交给手机
	Collapse string `json:"collapse,omitempty"` // 同一个值的新通知顶掉旧的（同一个对话只留最新一条）
	Lang     string `json:"lang,omitempty"`     // "zh" = 手机解不开时显示的那句话用中文
}

// LoadPushKey 读苹果给的 .p8（PKCS#8 的 P-256 私钥）。
func LoadPushKey(p8 []byte) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode(p8)
	if b == nil {
		return nil, errors.New("不是 PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("不是 ECDSA 私钥（%T）", k)
	}
	return ec, nil
}

func (p *Push) init() {
	p.once.Do(func() {
		if p.Production == "" {
			p.Production = apnsProduction
		}
		if p.Sandbox == "" {
			p.Sandbox = apnsSandbox
		}
		if p.HTTP == nil {
			// 和苹果之间是一条长开的 HTTP/2 连接。夜里没通知时它会在半路上悄悄断掉，不探一下的话，早上第一条
			// 就写进一条死连接里等到超时
			t := http.DefaultTransport.(*http.Transport).Clone()
			t.HTTP2 = &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 10 * time.Second}
			t.IdleConnTimeout = time.Hour
			p.HTTP = &http.Client{Transport: t, Timeout: 15 * time.Second}
		}
		n := p.PerMin
		if n == 0 {
			n = defaultPushPerMin
		}
		if n > 0 {
			p.byIP, p.byDevice = newIPLimiter(n, time.Minute), newIPLimiter(n, time.Minute)
		}
	})
}

// ServeHTTP：POST /connect/push。
//
//	200  苹果收下了
//	400  请求不对
//	410  这个令牌不能用了（App 删了、换了手机、不是这个 App 的）：电脑该把它忘掉
//	429  太多了
//	502  苹果那边没收下，过会儿再试
func (p *Push) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.init()
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		pushAnswer(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if !p.byIP.allow(clientIP(r)) {
		pushAnswer(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	var q PushRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&q); err != nil {
		pushAnswer(w, http.StatusBadRequest, "bad request")
		return
	}
	if !isPushToken(q.Token) || q.Box == "" || len(q.Box) > maxBox || len(q.Collapse) > 64 {
		pushAnswer(w, http.StatusBadRequest, "bad request")
		return
	}
	if _, err := base64.StdEncoding.DecodeString(q.Box); err != nil {
		pushAnswer(w, http.StatusBadRequest, "bad request")
		return
	}
	if !p.byDevice.allow(q.Token) {
		pushAnswer(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	status, reason := p.send(r.Context(), q)
	pushAnswer(w, status, reason)
}

func pushAnswer(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if status == http.StatusOK {
		_, _ = io.WriteString(w, "{}\n")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// isPushToken：十六进制。苹果没说死长度（现在 64 个字符，说过以后可能更长），它还会进到请求的路径里，所以只收这些字符。
func isPushToken(s string) bool {
	if len(s) < 32 || len(s) > 200 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// payload 是给苹果的那段 JSON。mutable-content 让手机先把它交给 App 的通知扩展，扩展解开 box、换上真正的标题和正文；
// 解不开（钥匙没了、扩展超时）时就显示这里这句。
func (q PushRequest) payload() []byte {
	body := "Something in Gerdr needs a look. Open the App."
	if q.Lang == "zh" {
		body = "Gerdr 里有事等你，打开看看"
	}
	b, _ := json.Marshal(map[string]any{
		"aps": map[string]any{
			"alert":           map[string]string{"title": "Gerdr", "body": body},
			"sound":           "default",
			"mutable-content": 1,
		},
		"box": q.Box,
	})
	return b
}

// send 交给苹果。先当正式版 App 的令牌推；苹果说令牌不对，再当开发版的（Xcode 直接装的、模拟器里的）推一次：
// 令牌自己看不出是哪种，让 App 去猜的话，猜错了就是一条都收不到、也不报错。
func (p *Push) send(ctx context.Context, q PushRequest) (int, string) {
	body := q.payload()
	status, reason, err := p.post(ctx, p.Production, q, body)
	if err == nil && status == http.StatusBadRequest && reason == "BadDeviceToken" {
		status, reason, err = p.post(ctx, p.Sandbox, q, body)
	}
	switch {
	case err != nil:
		log.Printf("推送：连不上苹果：%v", err)
		return http.StatusBadGateway, "can't reach Apple"
	case status == http.StatusOK:
		return http.StatusOK, ""
	case status == http.StatusGone, reason == "BadDeviceToken", reason == "DeviceTokenNotForTopic":
		return http.StatusGone, "this phone no longer takes notifications"
	case status == http.StatusTooManyRequests:
		return http.StatusTooManyRequests, "too many requests"
	case status == http.StatusRequestEntityTooLarge:
		return http.StatusBadRequest, "too long"
	}
	// 走到这儿多半是我们自己的事（钥匙被吊销、topic 不对），要看得见
	log.Printf("推送：苹果没收下：%d %s", status, reason)
	return http.StatusBadGateway, "Apple refused it: " + reason
}

func (p *Push) post(ctx context.Context, base string, q PushRequest, body []byte) (int, string, error) {
	jwt, err := p.token()
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+q.Token, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	h := req.Header
	h.Set("authorization", "bearer "+jwt)
	h.Set("apns-topic", p.Topic)
	h.Set("apns-push-type", "alert")
	h.Set("apns-priority", "10")
	h.Set("apns-expiration", strconv.FormatInt(time.Now().Add(pushKeep).Unix(), 10))
	if q.Collapse != "" {
		h.Set("apns-collapse-id", q.Collapse)
	}
	res, err := p.HTTP.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	var out struct{ Reason string }
	_ = json.NewDecoder(io.LimitReader(res.Body, 4<<10)).Decode(&out)
	return res.StatusCode, out.Reason, nil
}

// token 是给苹果看的签名（ES256 的 JWT），攒着用：每条都新签一个会被苹果拒。
func (p *Push) token() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.jwt != "" && now.Sub(p.jwtSince) < jwtTTL {
		return p.jwt, nil
	}
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	head := enc(map[string]string{"alg": "ES256", "kid": p.KeyID}) + "." + enc(map[string]any{"iss": p.TeamID, "iat": now.Unix()})
	sum := sha256.Sum256([]byte(head))
	r, s, err := ecdsa.Sign(rand.Reader, p.Key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	p.jwt, p.jwtSince = head+"."+base64.RawURLEncoding.EncodeToString(sig), now
	return p.jwt, nil
}
