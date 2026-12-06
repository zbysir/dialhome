// Package connect 是「Gerdr Connect」：每台设备都用 Google 登录，同一个账号的设备之间靠 NAT 打洞（ICE）直连，
// 打不通时走连接器的 TURN 中继。
//
// 结构照着 Tailscale，三个角色（为什么这么分见 docs/CONNECT.md）：
//
//   - 控制面（Server）：Google 登录、账号的设备列表（公钥），外加一个傻邮箱，在同一账号的两台设备之间传信令。
//     它手上没有任何能登进设备的东西。
//   - 连接器（TURN，turn.go）：STUN，两台设备打不通时中继 UDP。按「已经被攻破」对待：它只看得到 QUIC 包，
//     里面的载荷是设备自己钉住的 TLS。
//   - 设备（Client）：每台有自己的 Ed25519 钥匙。放谁进来由设备自己决定；同一个 Google 账号只让你能敲门
//     （真正放人进来的是主机的配对码，它以 PAKE 的方式经邮箱跑，控制面和连接器都看不到配对码，
//     也看不到任何能拿来猜它的东西）。
//
// 数据通路：ICE（pion/ice）给出一条数据报通路，上面跑 QUIC（quic-go）提供流和拥塞控制；每条 QUIC 流是交给应用的
// 原始字节流，应用在里面跑自己在配对时钉住的 TLS（Gerdr 的 peer 端口）。QUIC 自带的 TLS 不负责保密，也不校验：
// 告诉我们对方 ICE 凭据的信令经过了控制面，本来就信不过。安全靠的是里面那层钉住的 TLS，和中继那条路一样。
//
// 线上格式一改，所有已装的设备都会坏：下面的字符串都带版本号。
package connect

import (
	"crypto/ed25519"
	"encoding/json"
)

const (
	// 控制面域名上的路径。
	LoginPath    = "/connect/login"    // 浏览器：给 loopback 客户端发起 Google 登录
	CallbackPath = "/connect/callback" // Google 跳回这里
	RegisterPath = "/connect/register" // 客户端：一次性 code + PKCE verifier + 公钥 → 设备
	WSPath       = "/connect/ws"       // 设备的长连接：设备列表 + 邮箱

	// 两台设备之间 QUIC 连接的 ALPN。
	ALPN = "gerdr-connect/1"

	wsSigPrefix = "gerdr-connect/1 ws "
)

// 设备种类。host 接受连接；console、app 和浏览器只往外拨。
const (
	KindHost    = "host"
	KindConsole = "console"
	KindApp     = "app"
)

// DeviceInfo 是账号里其他设备看到的一台设备。
type DeviceInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Online bool   `json:"online"`
	Self   bool   `json:"self,omitempty"`
	// Created / LastSeen：unix 秒。
	Created  int64 `json:"created"`
	LastSeen int64 `json:"lastSeen,omitempty"`
}

// ICEServer 是给 ICE agent 用的 STUN 或 TURN 服务器。TURN 凭据有效期短（turnTTL）、绑在设备上；
// 每次连上 WebSocket 都发一份新的。
type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// msg 是一帧 WebSocket 消息，两个方向共用。
//
//	server → device: "challenge" {nonce}, "hello" {device, email, ice}, "devices" {devices}, "recv" {from, body},
//	                 "error" {error, ref}
//	device → server: "auth" {device, sig}, "send" {to, body, ref}, "remove" {id}, "rename" {name}
type msg struct {
	T       string          `json:"t"`
	Nonce   string          `json:"nonce,omitempty"`
	Device  string          `json:"device,omitempty"`
	Sig     []byte          `json:"sig,omitempty"`
	Email   string          `json:"email,omitempty"`
	ICE     []ICEServer     `json:"ice,omitempty"`
	Devices []DeviceInfo    `json:"devices,omitempty"`
	To      string          `json:"to,omitempty"`
	From    string          `json:"from,omitempty"`
	Body    json.RawMessage `json:"body,omitempty"`
	Ref     string          `json:"ref,omitempty"`
	ID      string          `json:"id,omitempty"`
	Name    string          `json:"name,omitempty"`
	Error   string          `json:"error,omitempty"`
}

func wsSigned(nonce string) []byte { return []byte(wsSigPrefix + nonce) }

func verifyWS(pub ed25519.PublicKey, nonce string, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, wsSigned(nonce), sig)
}

// registerReq 是客户端在 loopback 跳转之后 POST 到 RegisterPath 的内容。
type registerReq struct {
	Code     string `json:"code"`
	Verifier string `json:"verifier"`
	Pub      []byte `json:"pub"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	// Device：同一账号里已有的设备重新注册（用同一把钥匙再登录一次）时沿用它的 id。
	Device string `json:"device,omitempty"`
}

type registerResp struct {
	Device string `json:"device"`
	Email  string `json:"email"`
}
