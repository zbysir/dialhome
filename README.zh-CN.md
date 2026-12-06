# dialhome

[English](README.md) · 简体中文

**从哪儿都能连回你自己的机器** —— 一个只转发密文的云端中继。

你的电脑（跑着 [herdr-web](https://github.com/zbysir/herdr-web) 或 gerdr）主动连上一台 VPS 上的 dialhome；
手机打开 `https://mac.example.com`，dialhome 读一眼 TLS 握手里的主机名（SNI），把整条连接**原样**转给那台电脑。

- **中继看不到内容。** TLS 在你自己的机器上终止，页面也是你的机器发的。dialhome 手里没有证书私钥、
  没有你的登录凭据；VPS 整台被拿下，也只能断你的网。
- **加一台机器一条命令。** 后台出一个邀请码，在那台机器上 `herdr-web relay join …`（gerdr 在「设置 → 远程访问」里填，或者 `gerdr remote join`）。
- **每台机器自己的身份。** Ed25519 密钥对，中继只存公钥；没有共享 token。
- **网页后台**：管理员用 passkey 登录，出邀请码、看谁在线、删主机。

和 frp / ngrok / Cloudflare Tunnel 的区别：后两者默认在它们的服务器上解开 TLS；frp 的 https 透传和这里
是同一个形状，dialhome 多做的是按主机的身份、一条命令加入、和这个后台。为什么非这样不可，见
[docs/DESIGN.md](docs/DESIGN.md) §1。

## 部署（VPS 上）

```sh
docker run -d --name dialhome --restart unless-stopped \
  -p 443:443 -v dialhome-data:/data \
  -e DIALHOME_DOMAIN=relay.example.com \
  ghcr.io/zbysir/dialhome:latest
```

DNS：`relay.example.com`（后台 + 主机连进来的地方）和每台主机的名字（`mac.example.com`，或者一条
`*.h.example.com` 通配）都 A 记录指到这台 VPS。控制面的证书 dialhome 自己用 TLS-ALPN-01 签。

然后注册管理员 passkey：

```sh
docker exec dialhome dialhome admin init
# 在浏览器里打开它印出来的 https://relay.example.com/#setup=… ，按一下 Face ID / 指纹
```

之后就在 `https://relay.example.com/` 后台里邀请主机。命令行也能做同样的事：
`dialhome invite <主机名>` / `dialhome hosts` / `dialhome remove <主机名>`。

### 配置（环境变量）

| 变量 | 说明 |
|---|---|
| `DIALHOME_DOMAIN` | 中继自己的域名（后台 + 控制面），必填 |
| `DIALHOME_LISTEN` | 监听地址，默认 `:443` |
| `DIALHOME_DIR` | 数据目录，默认 `~/.dialhome`（镜像里是 `/data`） |
| `DIALHOME_TLS_CERT` / `DIALHOME_TLS_KEY` | 控制面的证书；不给就自己签 |
| `DIALHOME_ACME_EMAIL` | 自己签证书时的邮箱（可空） |
| `DIALHOME_CONTROL_LISTEN` | 前面已经有 Traefik / nginx 占着 443 时：控制面单独听一个明文口，由前面那层终止 TLS 再转进来 |
| `DIALHOME_PROXY_PROTOCOL` | `=1`：SNI 那个口上的连接必须带 PROXY 头（前面那层透传时加），不然按 IP 的限速全算到反代头上 |
| `DIALHOME_GOOGLE_CLIENT_ID` / `DIALHOME_GOOGLE_CLIENT_SECRET` | 打开 Gerdr Connect（Google 登录、同一账号的电脑打洞直连，见 [docs/CONNECT.md](docs/CONNECT.md)）。重定向地址填 `https://<DIALHOME_DOMAIN>/connect/callback` |
| `DIALHOME_TURN_LISTEN` | Connect 的 STUN / TURN 口（UDP + TCP），默认 `:3478` |
| `DIALHOME_TURN_PUBLIC_IP` | VPS 的公网 IP，TURN 中转用；不给就只开 STUN |
| `DIALHOME_TURN_PORTS` | 中转用的 UDP 端口段，默认 `49152-65535`（防火墙要放行） |
| `DIALHOME_TURN_SECRET` | TURN 凭据的密钥；不给就生成到数据目录的 `turn.secret` |
| `DIALHOME_ICE_URLS` | 发给设备的 STUN / TURN 地址（逗号分隔），默认按域名和上面的口拼 |
| `DIALHOME_CONNECT_DOMAIN` | 设备连的 Connect 域名（比如 `connect.gerdr.dev`），默认就是 `DIALHOME_DOMAIN`；`DIALHOME_TURN_LISTEN=off` 时 TURN 交给单独的 `dialhome turn`（host 网络，见 docs/CONNECT.md §7） |

改名之前的 `HERDR_RELAY_*` 照样认（两个都给时新的优先），老的 `~/.herdr-relay` 目录在、新的不在时沿用老的。

## 不用域名的主机（Gerdr 控制 Gerdr）

主机的名字平常要配 DNS、要有证书，都是为了浏览器：手机得靠这个名字找到中继，还要认主机为这个名字出示的证书。
如果来连的只有另一台 Gerdr（一台电脑操作另一台的会话），这两样都用不上：中继按 TLS 握手里的名字转发、从不去解析它，
Gerdr 控制端直接连中继自己的地址，认的是配对时记下的主机自签证书。所以这种主机可以登记**任意名字，不用 DNS 记录、不用证书**：

1. 名字起在自己的域名下面，比如 `*.peer.example.com`（DNS 里什么都不用加；用自己的域名只是免得和别人的真实域名混淆）。
   照常为每台主机出邀请码：`dialhome invite mac.peer.example.com`。
2. 在那台电脑上：Gerdr → 设置 → 远程访问 → 其他电脑 →「让别的电脑控制这台」→「接入中继」（中继地址、名字、邀请码），
   或者 `gerdr host relay https://relay.example.com mac.peer.example.com <邀请码>`。之后出的配对码就会带控制端经中继连过来。

注意事项：

- **dialhome 自己占着 443**：不用再做什么，登记过的名字都会转发。
- **前面有 Traefik / nginx**：要把这些名字按 TLS 原样透传（TCP 透传）。写一条通配规则，以后加主机都不用再改，比如 Traefik 的
  `` HostSNIRegexp(`^[a-z0-9-]+\.peer\.example\.com$`) `` 加 `tls.passthrough=true`。没登记过的名字照样被 dialhome 断开。
  同一个名字上有 http 路由的话会压过 TCP 透传，两样别同时有。想让主机拿到真实来源 IP（按 IP 限速），两边都开 PROXY 头
  （`DIALHOME_PROXY_PROTOCOL=1`，以及前面那层的 `proxyProtocol`）。
- **中继的 TLS 端口不是 443**：告诉主机实际的地址（`gerdr host relay … --addr relay.example.com:8443`，或者表单里的
  「中继的 TLS 端口不是 443？」）。
- **名字**：要像一个正常的域名，不能是 IP，不能和中继自己的域名重复；主机填的名字要和出邀请码时的一模一样。
- **中继主人能看到什么**：名字、两端的地址、什么时候连、传了多少。看不到内容，也插不进中间：控制端只认配对时记下的那张证书。

## 主机这一侧（给别的项目用）

主机侧是一个 Go 包，herdr-web 和 gerdr 都直接 import：

```go
import "github.com/zbysir/dialhome/relay"

relay.Join(ctx, relay.HostConfig{URL: "https://relay.example.com", Host: "mac.example.com", Dir: keyDir}, inviteCode)
tn, _ := relay.Start(relay.HostConfig{...}) // tn 是一个 net.Listener，Accept 出来的是手机连过来的 TLS 字节流
```

隧道出来的连接要当成**公网**的来处理（对端地址是中继说的，只能拿来限速），TLS 由你自己终止。

## 开发

```sh
make build   # 前端打包 + go build → ./dialhome
make test    # go vet + go test + 前端 typecheck
make dev     # 前端热更新（/api 转到 127.0.0.1:7900）
```

发版：`make release V=v0.1.0` 推 tag，GitHub Actions 出二进制和 `ghcr.io/zbysir/dialhome` 镜像。

## License

MIT
