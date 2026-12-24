# Gerdr Connect：Google 登录，同一账号的电脑打洞直连

**一句话**：每台电脑用 Google 登录、拿一把自己的 Ed25519 钥匙；同一账号的两台电脑经控制面交换信令，
用 ICE 打洞直连，打不通就走这台 VPS 上的 TURN 中继；上面跑 QUIC，每条流里是设备自己在配对时钉住的 TLS。
样子照 Tailscale，差别在一点：**账号只让设备能敲门，不让它进门**——进门要主机屏幕上的 6 位配对码，
而配对码以 PAKE 的方式跑，控制面和中继都看不到它，也看不到任何能离线去猜它的东西。

客户端那一半（Gerdr 怎么用它、配对之后怎么拨）见 Gerdr 仓库的 docs/dev/CONNECT.md。这里讲服务端和协议。

```
设备 A ──wss── 控制面（/connect/*：Google 登录、设备表、邮箱）──wss── 设备 B
   │                                                              │
   └── ICE（host / STUN / TURN 候选）── QUIC ── 流 ── 设备自己钉住的 TLS ──┘
```

代码在 `connect/`：

| 文件 | 内容 |
|---|---|
| proto.go | 路径、消息格式、版本串 |
| server.go | 控制面：登录、注册、WebSocket（设备表 + 邮箱）、发 ICE 服务器和 TURN 凭据 |
| store.go | 账号和设备存在 `<DIALHOME_DIR>/connect.json` |
| turn.go | STUN / TURN（pion/turn） |
| client.go | 设备端：登录、身份文件、长连接、请求 / 应答 |
| session.go | 设备之间：ICE + QUIC，`Dial` / `Listener` |
| push.go | iPhone App 的推送中转（§8），和登录、打洞没有关系，只是放在同一个域名下 |
| connecttest/ | 给别的仓库写测试用：真控制面 + 假 Google |

## 1. 谁能做什么（按「服务端已经被拿下」来设计）

| 谁 | 手里有 | 被拿下时 |
|---|---|---|
| Google | 账号 | 能往账号里登一台新设备：它会出现在设备列表里，没有配对码进不了任何电脑 |
| 控制面 | 账号、设备公钥、谁在线 | 和上面一样，外加元数据（谁、什么时候、哪些地址）；换掉 ICE 凭据也没用（钉住的 TLS 握手会失败） |
| TURN 中继 | 什么都没有 | 密文和字节数 |
| 一台设备 | 自己的私钥、别人发给它的设备凭据 | 那台设备本来就能做的事 |

「同一账号自动互信」（Tailscale 和 T3 Connect 的默认做法）在这里**不做**：那样控制面或者一个被盗的 Google
账号就等于每台电脑的 shell。2026-12-06 定的：每台新设备首次都要配对一次。

## 2. 登录（loopback + PKCE）

1. 设备在 `127.0.0.1:随机端口` 上听，生成 PKCE verifier，打开浏览器到
   `/connect/login?port=…&challenge=…&state=…`。
2. 控制面跳 Google（`openid email`，带 nonce），Google 跳回 `/connect/callback`。
3. 控制面拿 code 去 Google 的 token 端点换 ID token。ID token 是从 Google 直接经 TLS 拿到的，按 OIDC Core
   3.1.3.7 可以不验签名；照样查 iss、aud、exp、nonce、`email_verified`。
4. 控制面发一个一次性 code（60 秒），跳回 `http://127.0.0.1:端口/callback`。
5. 设备把 code + verifier + 公钥 POST 到 `/connect/register`，拿到设备 id。

被别的程序截到 code 也没用：没有 verifier。同一把钥匙再登录一次沿用原来的设备 id（别的设备和它的配对才不会失效）。

## 3. 长连接（`/connect/ws`）

连上后服务端发 challenge，设备用私钥签 `gerdr-connect/1 ws <nonce>`。之后：

- `hello`：设备 id、email、ICE 服务器（STUN + 这次的 TURN 凭据）。
- `devices`：账号的设备列表，有变化就推。
- `send` / `recv`：邮箱。**只在同一账号的设备之间转**，内容不看（ICE 信令、PAKE 消息都走这里）。
- `remove` / `rename`。

有限速，25 秒一次 ping。

## 4. TURN

- 凭据是 TURN REST 的格式：用户名 `<过期时间>:<账号 sub>:<设备 id>`（老格式 `<过期时间>:<设备 id>` 照样兼容），
  密码 `base64(HMAC-SHA1(secret, 用户名))`，控制面和 TURN 共用 secret（`DIALHOME_TURN_SECRET`，不给就生成到
  `turn.secret`）。凭据有效期 2 小时，在线设备每 1 小时经 `hello` 自动刷新一次。
- **不给内网中转**：目标是回环 / 私有 / 链路本地 / CGNAT 地址的一律拒。开放的 TURN 否则就是进 VPS 内网
  （包括云厂商的元数据接口）的门。
- **防滥用配额**：默认每个账号最多 48 个并发 allocation、全局最多 500 个；1 分钟没有任何数据的 allocation 自动收回（App 被杀掉时来不及归还，不收回要占 10 分钟）；单条 allocation 限速 5 MB/s（超速丢弃 UDP 包让 QUIC 自动降速）、累计流量上限 500 MB（读写合计）。均可通过环境变量调整。
- 不给 `DIALHOME_TURN_PUBLIC_IP` 时只开 STUN，所有中转都拒：打不通的两台就连不上。

## 5. 设备之间：ICE + QUIC

- ICE（pion/ice）：关掉 mDNS 候选（`.local` 名字只有同一局域网能解析），滤掉链路本地 IPv6 和
  bridge* / vmenet* / docker* / veth* / vnic* 这些虚拟机网桥。
- **pion 的 controlling 一方选中一对就一直提名它**：那一对刚验证完就不通了（Mac 的 IPv6 临时地址、OrbStack 的
  bridge100 都遇到过），这次就永远起不来，实测约五次失败一次。所以分几次短的尝试，每次新的 agent：
  先 UDP4 6 秒 ×2，再 UDP4+UDP6 9 秒 ×2，一共 30 秒。上层拨号的超时要比这个长（Gerdr 用 40 秒）。
- QUIC（quic-go）跑在 ICE 的连接上，ALPN `gerdr-connect/1`。它的 TLS 用临时自签证书、**不校验**：
  ICE 凭据经过了控制面，这一层本来就信不过。每条 QUIC 流交给应用当原始字节流，应用在里面跑自己钉住的 TLS。

## 6. 配对码：PAKE 经邮箱跑

用户的要求是连接器不能读到明文配对码。给 6 位数字做哈希不够：10⁶ 种可能，离线几毫秒就穷举完。所以把配对码
当作 **CPace**（`filippo.io/cpace`，ristretto255）的口令：

1. 主机显示 6 位码，5 分钟有效，最多 5 次交换。
2. 另一台把码输进去，跟主机经邮箱跑 CPace（上下文带上双方设备 id）。
3. 主机用协商出的密钥（HKDF → AES-GCM）封一个盒子，里面是应用自己的凭据（Gerdr 放的是 peer 邀请）。
4. 码不对的话对方打不开盒子。

中间人每次交换只能在线猜一次，5 次 / 10⁶，没有能拿去离线猜的东西。这一步在 Gerdr 里实现（`internal/remote/connect.go`），
这里只提供邮箱（`Client.Request` / `Handle`）。

## 7. 部署

在原来 dialhome 的基础上加环境变量（不给 `DIALHOME_GOOGLE_CLIENT_ID` 就不开 Connect）：

| 变量 | 意思 |
|---|---|
| `DIALHOME_GOOGLE_CLIENT_ID` / `DIALHOME_GOOGLE_CLIENT_SECRET` | Google OAuth 客户端（Web 应用），重定向地址填 `https://<DIALHOME_DOMAIN>/connect/callback` |
| `DIALHOME_TURN_LISTEN` | STUN / TURN 的口（UDP + TCP），默认 `:3478` |
| `DIALHOME_TURN_PUBLIC_IP` | VPS 的公网 IP；不给就只有 STUN |
| `DIALHOME_TURN_PORTS` | 中转用的 UDP 端口段，默认 `49152-65535` |
| `DIALHOME_TURN_SECRET` | TURN 凭据的密钥；不给就生成到数据目录的 `turn.secret` |
| `DIALHOME_ICE_URLS` | 发给设备的 STUN / TURN 地址（逗号分隔），默认按 Connect 域名和上面的口拼 |
| `DIALHOME_CONNECT_DOMAIN` | 设备连的 Connect 域名（比如 `connect.gerdr.dev`），默认就是 `DIALHOME_DOMAIN`。谷歌回调地址和 STUN / TURN 地址都用它；`/connect/` 不看 Host，前面那层把这个名字转进来就行 |
| `DIALHOME_TURN_MAX_ALLOC_PER_ACCOUNT` | 单账号并发 TURN allocation 上限，默认 `48`（`< 0` 不限） |
| `DIALHOME_TURN_MAX_ALLOC` | 全局并发 TURN allocation 上限，默认 `500`（`< 0` 不限） |
| `DIALHOME_TURN_RATE_MB` | 单条 TURN allocation 速率上限（MB/s），默认 `5`（`< 0` 不限） |
| `DIALHOME_TURN_MAX_MB` | 单条 TURN allocation 累计流量上限（MB），默认 `500`（`< 0` 不限） |
| `DIALHOME_CONNECT_ALLOW` / `DIALHOME_CONNECT_DENY` | 可选：允许 / 禁止的邮箱或 `@domain`（逗号分隔）；也可用 `dialhome connect ban / unban / accounts` 管理 |

防火墙放行：TCP 443（控制面）、UDP + TCP 3478、UDP 中转端口段。

**TURN 一定要看到设备的真实地址**（STUN 回的就是它）：docker swarm 的 ingress 端口映射会把来源地址换掉，
几万个 UDP 端口也映射不过来，所以 TURN 要跑在 host 网络上。控制面又要挂在 Traefik 的 overlay 网络上，两个放不进一个容器，
于是分成两个服务，用同一个镜像：

- 控制面（原来的中继服务）：加 `DIALHOME_GOOGLE_*`、`DIALHOME_CONNECT_DOMAIN`、`DIALHOME_TURN_PUBLIC_IP`、
  `DIALHOME_TURN_SECRET`，`DIALHOME_TURN_LISTEN=off`（这个进程不起 TURN）。Traefik 把 `Host(connect.gerdr.dev) && PathPrefix(/connect/)`
  转到它的控制面口。
- TURN：`dialhome turn`，host 网络，同一个 `DIALHOME_TURN_SECRET`、`DIALHOME_TURN_PUBLIC_IP`、`DIALHOME_CONNECT_DOMAIN`（当 realm）。

单机直接跑（不在 swarm 里）的话一个进程就够，不用拆。

`DIALHOME_ICE_URLS` 最好写 IP 不写域名（`stun:<IP>:3478,turn:<IP>:3478?transport=udp,…`）：开着 Clash 之类 fake-ip
代理的电脑会把域名解析成 198.18.x，STUN 的 UDP 被代理截走，打洞和 TURN 都起不来（2026-12-07 在一台开着 Clash TUN 的 Mac 上实测）。
再加上公共 STUN（`stun:stun.cloudflare.com:3478,stun:stun.l.google.com:19302`）：有的网络到 VPS 的 UDP 不通
（家里那台 Mac 实测：Cloudflare / Google 的 STUN 都回，VPS 的 3478 不回，TURN 只能走 TCP），只有自己这台 STUN 的话
它拿不到外网地址，两边明明都是能打洞的 NAT 也只能走中继。加上之后同一对机器直接打通。

## 8. 推送：iPhone App 的后台通知

iOS 不让 App 在后台挂着连接（安卓 App 是那么收通知的），后台通知只有苹果推送（APNs）一条路。推送要用 App 开发者账号的
钥匙签名，这把钥匙不能发到每个用户的电脑上，所以放在这里，电脑把通知交过来，这里签名转给苹果：

```
Gerdr（电脑）──POST /connect/push──▶ 这里 ──APNs──▶ iPhone 上的通知扩展（解密，换上标题和正文）
```

- **看不到内容**：`box` 是电脑用手机给它的钥匙加密的（AES-256-GCM），钥匙走手机和电脑自己的连接。这里和苹果看到的是：
  手机的推送令牌、时间、密文多长。手机解不开时显示一句固定的话（`Gerdr 里有事等你，打开看看`），这句话写死在这里。
- **不存东西、不用登录**：令牌由电脑保存，每次带来。知道令牌的人最多让那台手机弹出那句固定的话；按 IP 和按令牌各限每分钟 120 条。
- **请求**：`{token, box, collapse?, lang?}`。`collapse` 相同的新通知顶掉旧的（同一个对话只留最新一条）。
- **回答**：200 收下了；410 这个令牌不能用了（App 删了、不是这个 App 的），电脑该把它忘掉；429 太多；502 苹果没收下，过会儿再试。
  苹果那边的故障绝不能回 410：电脑会把手机忘掉，之后一条都不推，也没人知道为什么。
- **正式版还是开发版的令牌**自己看不出来，先推正式环境，苹果说 `BadDeviceToken` 再推测试环境。让 App 去猜的话，猜错了就是一条都收不到。
- 每条留 24 小时：手机关机、没网时苹果替我们存着。

用 `dialhome push` 单独跑一个进程，前面那层反代终止 TLS，把 `Host(connect.gerdr.dev) && Path(/connect/push)` 转进来（在 Traefik 里
优先级要高过控制面那条 `PathPrefix(/connect/)`）。不并进中继那个进程：两边没有一点共用的东西，分开以后钥匙只在它自己手里，
部署、升级、换钥匙也都不用重启中继（中继一重启，挂在上面的主机和 Connect 的设备都要断一次）。它不要数据目录，也不要谷歌登录。

| 变量 | 意思 |
|---|---|
| `DIALHOME_PUSH_LISTEN` | 明文口，默认 `:8080` |
| `DIALHOME_APNS_KEY` | 苹果开发者后台 Keys 里建的那把（APNs，Sandbox & Production）下载来的 `.p8`：文件路径，或者直接是它的内容 |
| `DIALHOME_APNS_KEY_ID` / `DIALHOME_APNS_TEAM_ID` | 钥匙的 Key ID、开发者账号的 Team ID |
| `DIALHOME_APNS_TOPIC` | App 的 bundle id |

自己打包的 App（换了 bundle id 和开发者账号）要自己跑一份，配自己的钥匙，电脑上用 `GERDR_CONNECT_SERVER` 指过来。

## 9. 还没做的

- 手机（gomobile 把 `connect` 编进 App）、浏览器（浏览器照旧走 SNI 透传那条路，不打洞）。
- 没有浏览器的机器的登录（OAuth device flow）。
- 不会自动从 TURN 换回直连：会话起在 TURN 上就一直在 TURN 上，直到重建。
