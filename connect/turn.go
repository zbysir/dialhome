package connect

import (
	"net"

	"github.com/pion/logging"
	"github.com/pion/turn/v4"
)

// TURNConfig 在一个 UDP 端口上跑 STUN + TURN（同一端口号上也开 TCP，给封了 UDP 的网络用）。
type TURNConfig struct {
	Listen   string // 比如 ":3478"
	PublicIP net.IP // 对外宣告的中继地址（VPS 的公网 IP）；nil = 只做 STUN，不中继
	Secret   []byte // 和 Server.TURNSecret 共用
	Realm    string
	// MinPort / MaxPort：分配中继用的 UDP 端口范围（防火墙要放开）。0 = 49152–65535。
	MinPort, MaxPort uint16
	// allowPrivate：测试里在本机两台设备之间中继。
	allowPrivate bool
}

// StartTURN 启动连接器的 STUN / TURN 服务。它中继的是 QUIC，流里跑的是设备自己钉住的 TLS，
// 所以它只知道地址和字节数。
func StartTURN(c TURNConfig) (*turn.Server, error) {
	if c.MinPort == 0 {
		c.MinPort, c.MaxPort = 49152, 65535
	}
	udp, err := net.ListenPacket("udp", c.Listen)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", c.Listen)
	if err != nil {
		udp.Close()
		return nil, err
	}
	gen := func() turn.RelayAddressGenerator {
		return &turn.RelayAddressGeneratorPortRange{RelayAddress: c.PublicIP, Address: "0.0.0.0", MinPort: c.MinPort, MaxPort: c.MaxPort}
	}
	perm := publicPeerOnly
	if c.allowPrivate {
		perm = func(net.Addr, net.IP) bool { return true }
	}
	lf := logging.NewDefaultLoggerFactory()
	auth := turn.LongTermTURNRESTAuthHandler(string(c.Secret), lf.NewLogger("turn"))
	if c.PublicIP == nil {
		// STUN binding 请求不要认证，照样应答；所有 allocation 都拒掉。
		auth = func(string, string, net.Addr) ([]byte, bool) { return nil, false }
		c.PublicIP = net.IPv4zero
	}
	return turn.NewServer(turn.ServerConfig{
		Realm:       c.Realm,
		AuthHandler: auth,
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: udp, RelayAddressGenerator: gen(), PermissionHandler: perm,
		}},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener: tcp, RelayAddressGenerator: gen(), PermissionHandler: perm,
		}},
		LoggerFactory: lf,
	})
}

// publicPeerOnly：TURN 中继客户端说发哪就发哪，不加限制就成了钻进 VPS 自己的 loopback 和内网的口子
// （包括 169.254.169.254 上的云元数据）。设备只需要用它去够对方的公网地址（server-reflexive）或中继地址，
// 别的一律拒掉。
func publicPeerOnly(_ net.Addr, peer net.IP) bool {
	return !(peer.IsLoopback() || peer.IsPrivate() || peer.IsLinkLocalUnicast() || peer.IsLinkLocalMulticast() ||
		peer.IsUnspecified() || peer.IsMulticast() || isCGNAT(peer))
}

func isCGNAT(ip net.IP) bool { // 100.64.0.0/10，也是 Tailscale 用的段
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64
}
