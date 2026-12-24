// dialhome：云端中继。跑在一台有公网 IP 的 VPS 上，主机（herdr-web / gerdr）主动连进来，
// 手机打开 https://<主机名>/ 时按 SNI 把整条 TLS 原样转给那台主机。
//
// 它**不终止主机的 TLS、不存任何能登录主机的东西**，为什么见 docs/DESIGN.md。
//
// 配置只走环境变量（前缀 DIALHOME_；改名之前的 HERDR_RELAY_ 照样认，两个都给时新的优先）：
//
//	DIALHOME_DOMAIN   中继自己的域名（控制面 + 管理后台），relay.example.com        必填
//	DIALHOME_LISTEN   监听地址，默认 :443
//	DIALHOME_DIR      数据目录，默认 ~/.dialhome（老的 ~/.herdr-relay 在、新的不在时沿用老的）
//	DIALHOME_TLS_CERT / DIALHOME_TLS_KEY   控制面的证书；不给就自己用 TLS-ALPN-01 签
//	DIALHOME_ACME_EMAIL                    自己签时的 ACME 邮箱（可空）
//
// 前面已经有一层占着 443 的反代（Traefik / nginx）时，用下面两项：
//
//	DIALHOME_CONTROL_LISTEN   控制面单独听一个**明文**口，由前面那层终止 TLS 再转进来
//	                          （那层和中继在同一台 VPS 上，信任边界没变）。设了它就不自己签证书
//	DIALHOME_PROXY_PROTOCOL   =1：SNI 那个口上的连接开头必须带 PROXY 头（前面那层透传时加的），
//	                          不然中继看到的手机地址全是反代自己的，按 IP 的限速整层失效
//
// Gerdr Connect（谷歌登录 + 设备之间打洞直连，docs/CONNECT.md），给了谷歌的 OAuth 客户端才开：
//
//	DIALHOME_GOOGLE_CLIENT_ID / DIALHOME_GOOGLE_CLIENT_SECRET   重定向地址填 https://<DIALHOME_DOMAIN>/connect/callback
//	DIALHOME_TURN_LISTEN      STUN / TURN 的口（UDP + TCP），默认 :3478
//	DIALHOME_TURN_PUBLIC_IP   这台 VPS 的公网 IP（TURN 给设备的中转地址）；不给就只开 STUN、打不通的就连不上
//	DIALHOME_TURN_PORTS       中转用的 UDP 端口段，默认 49152-65535（防火墙要放行）
//	DIALHOME_TURN_SECRET      TURN 凭据的密钥；不给就在数据目录里生成一个（turn.secret）
//	DIALHOME_ICE_URLS         发给设备的 STUN / TURN 地址（逗号分隔），默认按 Connect 的域名和上面的口拼
//	DIALHOME_CONNECT_DOMAIN   设备连的 Connect 域名（比如 connect.gerdr.dev），默认就是 DIALHOME_DOMAIN。
//	                          只决定谷歌回调地址和发给设备的 STUN / TURN 地址；/connect/ 不看 Host，前面那层把这个名字转进来就行
//	DIALHOME_TURN_LISTEN=off  这个进程不起 TURN，改由 `dialhome turn` 单独跑（docker swarm 里要这样：
//	                          TURN 得看到设备的真实地址，只能用 host 网络，控制面又得在 Traefik 的 overlay 网络上）
//	DIALHOME_TURN_MAX_ALLOC_PER_ACCOUNT   单个账号同时最多占几个 TURN allocation，默认 48（< 0 不限）
//	DIALHOME_TURN_MAX_ALLOC               全局同时最多几个 TURN allocation，默认 500（< 0 不限）
//	DIALHOME_TURN_RATE_MB                 单条 TURN allocation 的速率上限（MB/s），默认 5（< 0 不限）
//	DIALHOME_TURN_MAX_MB                  单条 TURN allocation 的累计流量上限（MB），默认 500（< 0 不限）
//	DIALHOME_CONNECT_ALLOW                可选：允许登录的邮箱或 @domain（逗号分隔）；空 = 开放
//	DIALHOME_CONNECT_DENY                 可选：禁止登录的邮箱或 @domain（逗号分隔）
//
// iPhone App 的后台通知（POST /connect/push，docs/CONNECT.md「推送」）由 `dialhome push` 单独跑，只看这几项：
//
//	DIALHOME_PUSH_LISTEN      明文口，默认 :8080，由前面那层反代终止 TLS 再把 /connect/push 转进来
//	DIALHOME_APNS_KEY         苹果给的 .p8：文件路径，或者直接是它的内容（-----BEGIN PRIVATE KEY----- 开头）
//	DIALHOME_APNS_KEY_ID / DIALHOME_APNS_TEAM_ID   钥匙的 Key ID、开发者账号的 Team ID
//	DIALHOME_APNS_TOPIC       App 的 bundle id
package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/zbysir/dialhome/connect"
	"github.com/zbysir/dialhome/internal/admin"
	"github.com/zbysir/dialhome/internal/version"
	"github.com/zbysir/dialhome/internal/webui"
	"github.com/zbysir/dialhome/relay"
)

type config struct {
	Domain, Listen, Dir string
	Cert, Key, Email    string
	Control             string
	ProxyProtocol       bool

	GoogleID, GoogleSecret        string
	TURNListen, TURNIP, TURNPorts string
	TURNSecret, ICEURLs           string
	ConnectDomain                 string
	TURNMaxAllocPerAcct           int
	TURNMaxAllocTotal             int
	TURNRateMB                    int64
	TURNMaxMB                     int64
	ConnectAllow, ConnectDeny     string

	PushListen                                string
	APNsKey, APNsKeyID, APNsTeamID, APNsTopic string
}

// connectDomain 是设备看到的 Connect 域名。
func (c config) connectDomain() string {
	if c.ConnectDomain != "" {
		return c.ConnectDomain
	}
	return c.Domain
}

var keys = []string{"domain", "listen", "dir", "tls_cert", "tls_key", "acme_email", "control_listen", "proxy_protocol",
	"google_client_id", "google_client_secret", "turn_listen", "turn_public_ip", "turn_ports", "turn_secret", "ice_urls", "connect_domain",
	"turn_max_alloc_per_account", "turn_max_alloc", "turn_rate_mb", "turn_max_mb", "connect_allow", "connect_deny",
	"push_listen", "apns_key", "apns_key_id", "apns_team_id", "apns_topic"}

func load() config {
	v := viper.New()
	// 新名字在前：BindEnv 给多个名字时按顺序取第一个有值的
	for _, k := range keys {
		u := strings.ToUpper(k)
		_ = v.BindEnv(k, "DIALHOME_"+u, "HERDR_RELAY_"+u)
	}
	v.SetDefault("listen", ":443")
	v.SetDefault("dir", defaultDir())
	v.SetDefault("turn_listen", ":3478")
	v.SetDefault("push_listen", ":8080")
	return config{
		Domain: strings.ToLower(strings.TrimSpace(v.GetString("domain"))),
		Listen: v.GetString("listen"),
		Dir:    v.GetString("dir"),
		Cert:   v.GetString("tls_cert"),
		Key:    v.GetString("tls_key"),
		Email:  v.GetString("acme_email"),

		Control:       v.GetString("control_listen"),
		ProxyProtocol: v.GetBool("proxy_protocol"),

		GoogleID:     strings.TrimSpace(v.GetString("google_client_id")),
		GoogleSecret: strings.TrimSpace(v.GetString("google_client_secret")),
		TURNListen:   v.GetString("turn_listen"),
		TURNIP:       strings.TrimSpace(v.GetString("turn_public_ip")),
		TURNPorts:    v.GetString("turn_ports"),
		TURNSecret:   v.GetString("turn_secret"),
		ICEURLs:      v.GetString("ice_urls"),

		ConnectDomain:       strings.ToLower(strings.TrimSpace(v.GetString("connect_domain"))),
		TURNMaxAllocPerAcct: v.GetInt("turn_max_alloc_per_account"),
		TURNMaxAllocTotal:   v.GetInt("turn_max_alloc"),
		TURNRateMB:          v.GetInt64("turn_rate_mb"),
		TURNMaxMB:           v.GetInt64("turn_max_mb"),
		ConnectAllow:        v.GetString("connect_allow"),
		ConnectDeny:         v.GetString("connect_deny"),

		PushListen: v.GetString("push_listen"),
		APNsKey:    strings.TrimSpace(v.GetString("apns_key")),
		APNsKeyID:  strings.TrimSpace(v.GetString("apns_key_id")),
		APNsTeamID: strings.TrimSpace(v.GetString("apns_team_id")),
		APNsTopic:  strings.TrimSpace(v.GetString("apns_topic")),
	}
}

// defaultDir：~/.dialhome；但改名之前装的那台只有 ~/.herdr-relay，悄悄换成新目录的话
// 主机表「没了」—— 所有主机当场连不上，而且看着像被谁删了。
func defaultDir() string {
	home, _ := os.UserHomeDir()
	cur := filepath.Join(home, ".dialhome")
	old := filepath.Join(home, ".herdr-relay")
	if _, err := os.Stat(cur); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(old); err == nil {
			return old
		}
	}
	return cur
}

func (c config) store() relay.Store { return relay.Store{Dir: c.Dir} }

func main() {
	root := &cobra.Command{
		Use:           "dialhome",
		Short:         "云端中继：只转发密文，TLS 在你自己的机器上终止",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version.Version,
		RunE:          func(*cobra.Command, []string) error { return serve() },
	}
	root.AddCommand(inviteCmd(), hostsCmd(), removeCmd(), adminCmd(), turnCmd(), pushCmd(), connectCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "  ✗ %v\n", err)
		os.Exit(1)
	}
}

func serve() error {
	c := load()
	if c.Domain == "" {
		return errors.New("要给 DIALHOME_DOMAIN（中继自己的域名）")
	}
	if os.Getenv("HERDR_RELAY_ZONE") != "" {
		log.Printf("HERDR_RELAY_ZONE 已经下线了（注册哪个名字由邀请码决定），这一项被忽略，可以从配置里删掉")
	}
	if (c.Cert == "") != (c.Key == "") {
		return errors.New("DIALHOME_TLS_CERT 和 DIALHOME_TLS_KEY 要么都给，要么都不给")
	}

	var conf *tls.Config
	if c.Control != "" {
		// 控制面由前面那层终止 TLS，这里不要证书
	} else if c.Cert != "" {
		pair, err := tls.LoadX509KeyPair(c.Cert, c.Key)
		if err != nil {
			return fmt.Errorf("读控制面证书失败: %w", err)
		}
		conf = &tls.Config{Certificates: []tls.Certificate{pair}}
	} else {
		// TLS-ALPN-01：只要 443，不用 80。白名单只有中继自己的名字 —— 主机名那些握手根本到不了
		// 这里（按 SNI 分走了），但多一道总没错：autocert 对名单外的名字一律不签
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(c.Domain),
			Cache:      autocert.DirCache(filepath.Join(c.Dir, "autocert")),
			Email:      c.Email,
		}
		conf = m.TLSConfig()
	}
	if conf != nil {
		// 去掉 h2：控制面是 http.Serve 在一个自己包的 TLS 监听上跑的，那条路**不会**自动开 HTTP/2。
		// 留着 h2 的话浏览器会协商成 h2、而服务端讲的是 HTTP/1.1，打开后台就是一个协议错误
		conf.NextProtos = []string{"http/1.1", acme.ALPNProto}
	}

	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", c.Listen, err)
	}
	if c.ProxyProtocol {
		// 默认策略就是 REQUIRE：没带 PROXY 头的连接一律拒。不能放宽成「有就读、没有就算了」——
		// 那样谁直连这个口都能自己写一个头、冒充任意来源地址
		ln = &proxyproto.Listener{Listener: ln, ReadHeaderTimeout: 10 * time.Second}
	}
	r := &relay.Relay{Domain: c.Domain, TLS: conf, Store: c.store()}
	adm, err := admin.New(admin.Config{Domain: c.Domain, Data: admin.Data{Store: c.store()}, Relay: r, UI: webui.FS()})
	if err != nil {
		return err
	}
	r.Admin = adm
	if c.GoogleID != "" {
		cs, err := startConnect(c)
		if err != nil {
			return err
		}
		mux := http.NewServeMux()
		mux.Handle("/connect/", cs.Handler())
		mux.Handle("/", adm)
		r.Admin = mux
	}
	if c.Control != "" {
		cl, err := net.Listen("tcp", c.Control)
		if err != nil {
			return fmt.Errorf("控制面监听 %s 失败: %w", c.Control, err)
		}
		srv := &http.Server{Handler: r.ControlHandler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := srv.Serve(cl); err != nil {
				log.Printf("控制面挂了: %v", err)
			}
		}()
	}
	hs, err := c.store().Hosts()
	if err != nil {
		return fmt.Errorf("读主机表失败（%s）: %w", c.Dir, err)
	}
	log.Printf("dialhome %s 在 %s 上跑起来了：后台 https://%s/，已注册 %d 台，数据在 %s",
		version.Version, c.Listen, c.Domain, len(hs), c.Dir)
	if f, err := (admin.Data{Store: c.store()}).Read(); err == nil && len(f.Keys) == 0 {
		log.Printf("还没有管理员 passkey：跑一次 `dialhome admin init`，用它印出来的链接注册")
	}
	return r.Serve(ln)
}

// startConnect 起 Gerdr Connect 的控制面，DIALHOME_TURN_LISTEN 不是 off 时顺带起 STUN / TURN。
func startConnect(c config) (*connect.Server, error) {
	if c.GoogleSecret == "" {
		return nil, errors.New("DIALHOME_GOOGLE_CLIENT_ID 给了，DIALHOME_GOOGLE_CLIENT_SECRET 也要给")
	}
	secret, err := c.turnSecret()
	if err != nil {
		return nil, err
	}
	var urls []string
	if c.ICEURLs != "" {
		for _, u := range strings.Split(c.ICEURLs, ",") {
			if u = strings.TrimSpace(u); u != "" {
				urls = append(urls, u)
			}
		}
	} else {
		port := "3478"
		if c.TURNListen != "off" {
			_, p, err := net.SplitHostPort(c.TURNListen)
			if err != nil {
				return nil, fmt.Errorf("DIALHOME_TURN_LISTEN: %w", err)
			}
			port = p
		}
		hp := net.JoinHostPort(c.connectDomain(), port)
		urls = []string{"stun:" + hp}
		if c.TURNIP != "" {
			urls = append(urls, "turn:"+hp+"?transport=udp", "turn:"+hp+"?transport=tcp")
		}
	}
	if c.TURNListen != "off" {
		if err := startTURN(c, secret); err != nil {
			return nil, err
		}
	}
	base := "https://" + c.connectDomain()
	log.Printf("Connect：谷歌登录已开，回调 %s%s，发给设备的 ICE 地址 %v", base, connect.CallbackPath, urls)
	return &connect.Server{Domain: c.Domain, BaseURL: base, Store: &connect.Store{Dir: c.Dir}, ICEURLs: urls,
		TURNSecret: secret, Google: connect.Google{ClientID: c.GoogleID, ClientSecret: c.GoogleSecret},
		AllowEmails: splitCSV(c.ConnectAllow), DenyEmails: splitCSV(c.ConnectDeny)}, nil
}

// push 是 iPhone App 的推送中转。四项缺一不可：少了哪项都要等到第一条通知才会从苹果那里得到一句拒绝。
func (c config) push() (*connect.Push, error) {
	if c.APNsKey == "" || c.APNsKeyID == "" || c.APNsTeamID == "" || c.APNsTopic == "" {
		return nil, errors.New("要给 DIALHOME_APNS_KEY、DIALHOME_APNS_KEY_ID、DIALHOME_APNS_TEAM_ID、DIALHOME_APNS_TOPIC，缺一不可")
	}
	p8 := []byte(c.APNsKey)
	if !strings.HasPrefix(c.APNsKey, "-----BEGIN") {
		var err error
		if p8, err = os.ReadFile(c.APNsKey); err != nil {
			return nil, fmt.Errorf("读 DIALHOME_APNS_KEY 失败: %w", err)
		}
	}
	key, err := connect.LoadPushKey(p8)
	if err != nil {
		return nil, fmt.Errorf("DIALHOME_APNS_KEY 不是苹果的 .p8: %w", err)
	}
	return &connect.Push{Key: key, KeyID: c.APNsKeyID, TeamID: c.APNsTeamID, Topic: c.APNsTopic}, nil
}

func (c config) turnSecret() ([]byte, error) {
	if c.TURNSecret != "" {
		return []byte(c.TURNSecret), nil
	}
	return turnSecret(c.Dir)
}

func startTURN(c config, secret []byte) error {
	realm := c.connectDomain()
	if c.TURNIP == "" {
		// 没有公网 IP 就不能中转：PublicIP 留空 = 只答 STUN，拒绝所有分配
		if _, err := connect.StartTURN(connect.TURNConfig{Listen: c.TURNListen, Secret: secret, Realm: realm}); err != nil {
			return fmt.Errorf("STUN 起不来（%s）: %w", c.TURNListen, err)
		}
		log.Printf("Connect：没给 DIALHOME_TURN_PUBLIC_IP，只开 STUN（%s）；两边都打不通洞的设备连不上", c.TURNListen)
		return nil
	}
	ip := net.ParseIP(c.TURNIP)
	if ip == nil {
		return fmt.Errorf("DIALHOME_TURN_PUBLIC_IP 不是 IP：%q", c.TURNIP)
	}
	var lo, hi uint16
	if c.TURNPorts != "" {
		if _, err := fmt.Sscanf(c.TURNPorts, "%d-%d", &lo, &hi); err != nil || lo == 0 || hi < lo {
			return fmt.Errorf("DIALHOME_TURN_PORTS 要写成 49152-65535：%q", c.TURNPorts)
		}
	}
	var rateBytes, maxBytes int64
	if c.TURNRateMB < 0 {
		rateBytes = -1
	} else if c.TURNRateMB > 0 {
		rateBytes = c.TURNRateMB << 20
	}
	if c.TURNMaxMB < 0 {
		maxBytes = -1
	} else if c.TURNMaxMB > 0 {
		maxBytes = c.TURNMaxMB << 20
	}
	if _, err := connect.StartTURN(connect.TURNConfig{Listen: c.TURNListen, PublicIP: ip, Secret: secret,
		Realm: realm, MinPort: lo, MaxPort: hi,
		MaxAllocPerAccount: c.TURNMaxAllocPerAcct, MaxAllocTotal: c.TURNMaxAllocTotal,
		RateBytesPerSec: rateBytes, MaxBytesPerAlloc: maxBytes}); err != nil {
		return fmt.Errorf("TURN 起不来（%s）: %w", c.TURNListen, err)
	}
	log.Printf("Connect：TURN 在 %s，中转地址 %s", c.TURNListen, ip)
	return nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func connectCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "connect", Short: "管理 Gerdr Connect 账号（查看 / 封禁 / 解封）"}
	cmd.AddCommand(&cobra.Command{
		Use:   "accounts",
		Short: "列出登录过 Gerdr Connect 的账号",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			st := &connect.Store{Dir: load().Dir}
			accts := st.Accounts()
			if len(accts) == 0 {
				fmt.Println("  还没有账号登录过。")
				return nil
			}
			for _, a := range accts {
				state := "ok"
				if a.Banned {
					state = "banned"
				}
				fmt.Printf("  %-36s  %-8s  设备 %d  创建 %s\n", a.Email, state, len(st.Devices(a.Sub)),
					time.Unix(a.Created, 0).Local().Format(time.DateTime))
			}
			return nil
		},
	})
	ban := func(banned bool, verb string) *cobra.Command {
		return &cobra.Command{
			Use:   verb + " <邮箱或 sub>",
			Short: map[bool]string{true: "封禁一个 Gerdr Connect 账号（拒绝登录并断开在线连接）", false: "解封一个 Gerdr Connect 账号"}[banned],
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				st := &connect.Store{Dir: load().Dir}
				a, ok, err := st.SetBanned(args[0], banned)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("找不到账号：%s", args[0])
				}
				if banned {
					fmt.Printf("  已封禁 %s（运行中的服务会自动踢掉在线设备；已发出的 TURN 凭据最多 2 小时后失效）。\n", a.Email)
				} else {
					fmt.Printf("  已解封 %s。\n", a.Email)
				}
				return nil
			},
		}
	}
	cmd.AddCommand(ban(true, "ban"), ban(false, "unban"))
	return cmd
}

// turnCmd 只跑 STUN / TURN：和控制面分成两个进程时用（见 DIALHOME_TURN_LISTEN=off）。
// 两边要用同一个 DIALHOME_TURN_SECRET（或同一个数据目录里的 turn.secret），控制面发的凭据这边才认。
func turnCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "turn",
		Short: "只跑 Gerdr Connect 的 STUN / TURN（和控制面分开部署时用）",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			c := load()
			if c.TURNListen == "off" {
				return errors.New("DIALHOME_TURN_LISTEN=off 是给控制面用的；这里要给一个监听地址，比如 :3478")
			}
			secret, err := c.turnSecret()
			if err != nil {
				return err
			}
			if err := startTURN(c, secret); err != nil {
				return err
			}
			select {}
		},
	}
}

// pushCmd 跑推送中转。它不并进中继那个进程：两边没有一点共用的东西，分开以后苹果的钥匙只在它自己手里，
// 部署、升级、换钥匙也都不用重启中继（中继一重启，挂在上面的主机和 Connect 的设备都要断一次）。
func pushCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "push",
		Short: "只跑 iPhone App 后台通知的推送中转（POST " + connect.PushPath + "）",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			c := load()
			p, err := c.push()
			if err != nil {
				return err
			}
			ln, err := net.Listen("tcp", c.PushListen)
			if err != nil {
				return fmt.Errorf("监听 %s 失败: %w", c.PushListen, err)
			}
			mux := http.NewServeMux()
			mux.Handle(connect.PushPath, p)
			log.Printf("dialhome %s 推送中转在 %s 上跑起来了，推给 %s", version.Version, c.PushListen, p.Topic)
			srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
			return srv.Serve(ln)
		},
	}
}

func turnSecret(dir string) ([]byte, error) {
	p := filepath.Join(dir, "turn.secret")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b = []byte(hex.EncodeToString(b))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return b, os.WriteFile(p, b, 0o600)
}

func domainOr(c config) string {
	if c.Domain == "" {
		return "<DIALHOME_DOMAIN>"
	}
	return c.Domain
}

func inviteCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "invite <主机名>",
		Short: "给一台主机出一个一次性邀请码（" + relay.InviteTTL.String() + " 内有效）",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			c := load()
			host, err := relay.CleanHost(args[0])
			if err != nil {
				return err
			}
			if host == c.Domain {
				return fmt.Errorf("%s 是中继自己的名字，不能注册成主机", host)
			}
			code, err := c.store().NewInvite(host)
			if err != nil {
				return err
			}
			d := domainOr(c)
			fmt.Printf("\n  邀请码（%s 内有效，用一次就废）：%s\n\n", relay.InviteTTL, code)
			fmt.Printf("  在那台主机上敲（看它跑的是哪个）：\n\n")
			fmt.Printf("    herdr-web relay join https://%s %s %s\n", d, host, code)
			fmt.Printf("    gerdr remote join https://%s %s %s\n\n", d, host, code)
			return nil
		},
	}
}

func hostsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "hosts",
		Short: "列出注册过的主机",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			c := load()
			hs, err := c.store().Hosts()
			if err != nil {
				return err
			}
			if len(hs) == 0 {
				fmt.Println("  还没有主机注册过。")
				return nil
			}
			for _, h := range hs {
				fmt.Printf("  %-40s 注册于 %s\n", h.Name, h.Created.Local().Format(time.DateTime))
			}
			return nil
		},
	}
}

func removeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <主机名>",
		Short: "删掉一台主机（跑着的中继会在 30 秒内掐掉它的隧道）",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			c := load()
			host, err := relay.CleanHost(args[0])
			if err != nil {
				return err
			}
			ok, err := c.store().Remove(host)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("没有 %s 这台主机", host)
			}
			fmt.Printf("  删掉了 %s。\n", host)
			return nil
		},
	}
}

func adminCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "admin", Short: "管理后台的管理员 passkey"}
	cmd.AddCommand(&cobra.Command{
		Use:   "init",
		Short: "印一个一次性链接，用它在浏览器里注册管理员 passkey（" + admin.SetupTTL.String() + " 内有效）",
		Long: "印一个一次性链接，在手机 / 电脑的浏览器里打开它注册一把管理员 passkey。\n" +
			"已经有 passkey 时照样能用：换了设备、或者想在另一台设备上也能登录，就再跑一次。",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			c := load()
			tok, err := (admin.Data{Store: c.store()}).NewSetup()
			if err != nil {
				return err
			}
			// 令牌放在 # 后面：片段不进请求行、不进反代日志、不随 Referer 带出去
			fmt.Printf("\n  在浏览器里打开（%s 内有效，用一次就废）：\n\n    https://%s/#setup=%s\n\n", admin.SetupTTL, domainOr(c), tok)
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "reset",
		Short: "删掉所有管理员 passkey，已登录的会话当场作废",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			c := load()
			n, err := (admin.Data{Store: c.store()}).Reset()
			if err != nil {
				return err
			}
			fmt.Printf("  删掉了 %d 把 passkey，所有会话已作废。重新注册：dialhome admin init\n", n)
			return nil
		},
	})
	return cmd
}
