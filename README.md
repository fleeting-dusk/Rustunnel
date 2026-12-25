# Rustunnel

个人自用的内网穿透 / 反连代理工具，Rust + tokio 单二进制，体积小、功能完整、性能高。

服务端跑在公网 VPS 上，客户端跑在内网 / 个人电脑上。客户端**主动出站**连接服务端建立隧道，服务端按客户端上报的代理配置在 VPS 本地监听端口，再经隧道把请求转回客户端，由客户端出站连接真正的目标服务（TCP / UDP / HTTP / HTTPS SNI / SOCKS5）。

## 目录

- [功能特性](#功能特性)
- [工作原理](#工作原理)
- [快速开始](#快速开始)
- [使用文档](#使用文档)
  - [服务端部署](#服务端部署)
  - [客户端运行](#客户端运行)
  - [后台运行（守护进程模式）](#后台运行守护进程模式)
  - [代理类型与配置示例](#代理类型与配置示例)
  - [联机游戏示例](#联机游戏示例)
- [配置参考](#配置参考)
- [运行日志与排障](#运行日志与排障)
- [安全与抗探测说明](#安全与抗探测说明)
- [构建](#构建)
- [测试](#测试)
- [性能参考](#性能参考)
- [项目结构](#项目结构)
- [已知边界](#已知边界)

## 功能特性

- **TCP 转发**：服务端 `remote_port` → 客户端 `local`
- **UDP 转发**：按访客源地址维护关联，单数据报最大 65535 字节，空闲 60 秒回收
- **SOCKS5 代理**：无认证 `CONNECT`（TCP），目标由客户端解析并连接
- **HTTP 虚拟主机路由**：按 `Host` 头分发多个本地 HTTP 服务，可共用端口
- **HTTPS SNI 透传路由**：按 TLS ClientHello 的 SNI 分发，不终止 TLS；可与 HTTP 路由共用同一 `remote_port`
- **传输层**：`ws`（TLS 1.3 内跑 WebSocket，默认）或 `raw`（TLS 直连）
- **安全**：服务端自签证书 + 客户端固定 SHA-256 指纹；`token` 首包 HMAC 认证；内层再套 AES-256-GCM 加密帧（带随机 padding）与会话密钥派生
- **保活与重连**：控制流 10–20 秒随机抖动心跳；客户端断线指数退避自动重连（0.5s → 3s）
- **内置后台运行**：client / server 均支持 `start` / `status` / `stop` / `restart`，状态文件 + 仅回环控制通道 + 日志追加写（见[后台运行（守护进程模式）](#后台运行守护进程模式)）
- **主动探测防护**：明文 HTTP 探针、WS 模式下非合法 WebSocket 升级请求返回可配置的假 nginx 诱饵页；`token` 错误时静默断开
- **可选 Chrome TLS 指纹**（`chrome-fp` feature）：客户端出站 TLS ClientHello 形状对齐真实 Chrome（GREASE、ECH、X25519MLKEM768 key share、扩展乱序等）

## 工作原理

```text
访问者 ──► VPS:remote_port（由 rustunnel server 监听）
              │
              ▼
    TLS 1.3 + WebSocket/raw + SecureStream(AES-256-GCM) + yamux
              ▲
              │  客户端主动出站建立并保持
              │
        rustunnel client ──► 127.0.0.1:<local>（SSH / Web / 游戏服务…）
```

所有代理都是**反连语义**：监听由服务端创建，目标连接由客户端发起。客户端不需要公网 IP，也不需要路由器端口映射。

## 快速开始

下面以 VPS 暴露 SSH（`VPS:2222` → 本机 `127.0.0.1:22`）为例。

### 1. 配置服务端

生成一个长随机 token：

```sh
openssl rand -hex 24
```

在 VPS 上创建 `/opt/rustunnel/server.toml`：

```toml
[server]
bind = "0.0.0.0:7443"
token = "把上面生成的随机串填在这里"
data_dir = "/opt/rustunnel/data"
```

启动服务端（首次启动会生成证书）：

```sh
rustunnel server /opt/rustunnel/server.toml
```

日志会打印证书指纹，记下来填到客户端：

```text
[rustunnel] server certificate sha256: <64位hex>
[rustunnel] listening on 0.0.0.0:7443 (tls 1.3, transport ws)
```

### 2. 放行防火墙

VPS 上放行隧道主端口和代理对外端口（云服务器还要在网页控制台的安全组放行）：

```sh
ufw allow 7443/tcp
ufw allow 2222/tcp
```

### 3. 配置客户端

在客户端电脑创建 `client.toml`：

```toml
[client]
server = "<VPS_IP>:7443"
token = "与服务端相同的 token"
server_fingerprint = "<服务端启动日志打印的 64 位 sha256>"
transport = "ws"
path = "/ws"

[[proxy]]
name = "ssh"
type = "tcp"
local = "127.0.0.1:22"
remote_port = 2222
```

### 4. 启动客户端

```sh
rustunnel client client.toml
```

看到下面的日志即连接成功：

```text
[rustunnel] connected: session=<会话ID> server_version=0.2.0
```

此时服务端日志也会出现代理监听信息：

```text
[rustunnel] 203.0.113.10:54321 session <会话ID>: client=<主机名> version=0.2.0 proxies=1
[rustunnel] proxy ssh: tcp listening on 0.0.0.0:2222
```

如需让客户端后台常驻（推荐日常使用）：

```sh
rustunnel client start client.toml    # Windows 使用 rustunnel.exe client start client.toml
rustunnel client status client.toml   # phase: connected 表示隧道已连上
```

后台日志写到 `client.toml.log`，完整命令与示例见[后台运行（守护进程模式）](#后台运行守护进程模式)。

### 5. 使用

```sh
ssh -p 2222 user@<VPS_IP>
```

## 使用文档

### 服务端部署

建议目录结构：

```text
/opt/rustunnel/
├── bin/rustunnel
├── server.toml
└── data/
    ├── cert.der
    └── key.der
```

Linux systemd 部署示例（对应 `examples/rustunnel.service`）：

```sh
sudo install -d -m 755 /opt/rustunnel/bin /opt/rustunnel/data
sudo install -m 755 dist/rustunnel /opt/rustunnel/bin/rustunnel
sudo install -m 600 examples/server.example.toml /opt/rustunnel/server.toml
sudo cp examples/rustunnel.service /etc/systemd/system/rustunnel.service
sudo systemctl daemon-reload
sudo systemctl enable --now rustunnel
sudo journalctl -u rustunnel -f
```

注意：

- `server.toml` 里的 `token`、`bind`、`data_dir` 要按实际环境修改；配置文件含密钥，建议 `chmod 600`。
- `examples/rustunnel.service` 默认以 `MemoryMax=256M`、`NoNewPrivileges=true`、`ProtectSystem=strict` 等方式运行，只允许写 `/opt/rustunnel/data`。
- 首次启动在 `data_dir` 自动生成 `cert.der` / `key.der`，之后每次启动打印同一个证书指纹。删除证书后重新生成会得到新指纹，客户端必须同步更新。
- `bind` 支持 `0.0.0.0:7443` 这类 `ip:port`；证书 SAN 使用 `bind` 中的具体 IP（`0.0.0.0` 时仅 `localhost`）。客户端实际只校验证书 DER 的 SHA-256 指纹，不依赖 SAN。
- 如需改传输方式，服务端和客户端必须同时改：`transport = "ws"` 或 `"raw"`；`ws` 模式下 `path` 也必须两边一致。
- 如默认诱饵页不合适，可在服务端配置 `decoy_file = "/opt/rustunnel/decoy.html"` 指向自定义 HTML/文本文件；文件读取失败会导致服务端启动失败。

也可以不依赖 systemd，直接用内置后台模式运行：

```sh
/opt/rustunnel/bin/rustunnel server start /opt/rustunnel/server.toml
/opt/rustunnel/bin/rustunnel server status /opt/rustunnel/server.toml
/opt/rustunnel/bin/rustunnel server stop /opt/rustunnel/server.toml
```

后台模式的日志写到 `<config>.log`，开机自启与进程托管仍建议使用 systemd。

### 客户端运行

Windows：

```powershell
rustunnel.exe client client.toml
```

Linux / WSL：

```sh
./rustunnel client client.toml
```

客户端运行后会：

- 主动连接 `server` 指定地址并校验证书指纹；
- 上报配置中的 `[[proxy]]` 列表，由服务端动态创建监听；
- 每 10–20 秒随机间隔发送控制心跳；
- 连接断开后自动重连（0.5s → 1s → 2s → 3s 封顶）。

后台运行：

```sh
rustunnel client start client.toml     # 后台启动并等待就绪
rustunnel client status client.toml    # 查看状态
rustunnel client stop client.toml      # 优雅停止
rustunnel client restart client.toml   # 重启
```

日志写到 `client.toml.log`，状态文件为 `client.toml.state`。完整说明、退出码与平台差异见[后台运行（守护进程模式）](#后台运行守护进程模式)。

- 旧方式（Linux systemd / Windows 任务计划程序 / NSSM）仍可用于开机自启与进程托管；
- 停止客户端时，服务端创建的监听会自动回收；重新连接后重新建立。

客户端配置文件也含 `token`，注意不要提交到 Git 或发给不可信的人。

### 后台运行（守护进程模式）

客户端和服务端使用同一套后台生命周期命令：

```text
rustunnel <server|client> start   <config.toml>
rustunnel <server|client> status  <config.toml>
rustunnel <server|client> stop    <config.toml>
rustunnel <server|client> restart <config.toml>
```

运行产物（与配置文件同路径前缀）：

- `<config>.state`：JSON 状态文件（`role` / `pid` / `port` / `token` / `started_at` / `log`），Unix 权限 `0600`，正常退出时删除；含本机控制 token，不要外传；
- `<config>.log`：守护进程 stdout / stderr 追加写，日志中不输出 token；
- 控制通道仅监听 `127.0.0.1` 的随机端口，使用随机 token 认证，只支持查询状态和停止，不是远程管理接口。

常用行为：

- `start`：校验配置后脱离终端启动后台进程，最多等待 5 秒确认控制通道就绪，输出 pid 与日志路径；重复启动报 `already running`；`start` 成功只代表守护进程就绪，隧道连接状态看 `status` 的 `phase`。
- `status`：运行中退出码 `0`，输出 pid、uptime、`phase`、`session`、`listen`、`last_error`、`reconnects`、`log`；未运行或清理陈旧 state 后退出码 `3`。
- `stop`：通知守护进程优雅退出并释放端口，最多等待 5 秒；本来未运行也返回 `0`（幂等）；进程异常残留的 state 会被自动清理。
- `restart`：`stop` 后重新 `start`。
- `phase`：server 为 `starting` → `listening`；client 为 `starting` → `connecting` → `connected` → `reconnecting` → `connecting` …
- 前台命令 `rustunnel client <toml>` / `rustunnel server <toml>` 行为不变，`Ctrl+C`（Unix 下还包括 `SIGTERM`）可优雅退出。
- 后台模式下请在配置里使用绝对路径：子进程工作目录继承自执行 `start` 时的目录。
- 开机自启：Linux 建议继续用 systemd 前台运行（`ExecStart=... client /path/client.toml`、`Restart=always`），不要用 systemd 托管 `start`；Windows 可用任务计划程序在登录时运行 `rustunnel.exe client start "<绝对路径>"`。

#### 后台运行用法示例

客户端（Windows PowerShell，建议使用绝对路径）：

```powershell
cd D:\rustunnel
.\rustunnel.exe client start D:\rustunnel\client.toml
# started rustunnel client (pid 1234), log: D:\rustunnel\client.toml.log

.\rustunnel.exe client status D:\rustunnel\client.toml
# rustunnel client: running (pid 1234, uptime 12s)
#   phase: connected
#   session: 95adca4401cf72f3
#   log: D:\rustunnel\client.toml.log

# 实时查看日志（Ctrl+C 退出跟踪，不影响后台进程）
Get-Content -Wait D:\rustunnel\client.toml.log

# 修改配置后重启，或停止并释放服务端监听
.\rustunnel.exe client restart D:\rustunnel\client.toml
.\rustunnel.exe client stop D:\rustunnel\client.toml
```

客户端（Linux）：

```sh
./rustunnel client start /opt/rustunnel/client.toml
./rustunnel client status /opt/rustunnel/client.toml
tail -f /opt/rustunnel/client.toml.log
./rustunnel client restart /opt/rustunnel/client.toml
./rustunnel client stop /opt/rustunnel/client.toml
```

服务端（Linux 示例，Windows 将 `./rustunnel` 换成 `rustunnel.exe`）：

```sh
./rustunnel server start /opt/rustunnel/server.toml
# started rustunnel server (pid 2345), log: /opt/rustunnel/server.toml.log

./rustunnel server status /opt/rustunnel/server.toml
# rustunnel server: running (pid 2345, uptime 5s)
#   phase: listening
#   listen: 0.0.0.0:7443
#   log: /opt/rustunnel/server.toml.log

./rustunnel server stop /opt/rustunnel/server.toml
```

使用要点：

- `start` 输出 `started ...` 即守护进程已就绪并继续在后台运行；Windows 下无控制台窗口，关闭当前终端不会结束进程（除非进程受禁止 breakaway 的 job 限制）。
- `start` 成功只表示守护进程就绪；判断隧道是否可用看 `status` 的 `phase`：客户端为 `connected`、服务端为 `listening` 即正常。若处于 `connecting` / `reconnecting`，查看 `last_error` 和 `<config>.log`。
- 脚本中可用退出码判断状态：`status` 返回 `0` 表示运行中，返回 `3` 表示未运行（若存在陈旧 state 会同时清理）。
- 客户端重启后会重新向服务端注册监听端口；`stop` 后服务端创建的监听会自动回收。

完整设计、安全边界与验收记录见 [`docs/daemon-mode.md`](docs/daemon-mode.md)。

### 代理类型与配置示例

所有 `[[proxy]]` 条目都写在客户端配置里，`name` 在同一个客户端内必须唯一且非空。同一个 `(协议, remote_port)` 同时只能被一个会话占用；多个客户端声明同一端口时，后到者绑定失败。

#### TCP 转发

```toml
# 服务端 0.0.0.0:2222 → 客户端 127.0.0.1:22
[[proxy]]
name = "ssh"
type = "tcp"
local = "127.0.0.1:22"
remote_port = 2222

# Windows 远程桌面：服务端 0.0.0.0:13389 → 客户端 127.0.0.1:3389
[[proxy]]
name = "rdp"
type = "tcp"
local = "127.0.0.1:3389"
remote_port = 13389
```

- 必填：`name`、`local`、`remote_port`。
- `local` 是**运行客户端的这台电脑**能访问到的目标地址，通常是 `127.0.0.1:端口`，也可以是局域网内其他机器的 `192.168.x.x:端口`。
- 服务端监听 `0.0.0.0:remote_port`，记得在 VPS 防火墙放行对应 TCP 端口。
- 每个入站连接会单独打开一条隧道数据流，支持多连接并发。

#### UDP 转发

```toml
# 服务端 0.0.0.0:15353 → 客户端 127.0.0.1:53
[[proxy]]
name = "dns"
type = "udp"
local = "127.0.0.1:53"
remote_port = 15353
```

- 必填：`name`、`local`、`remote_port`。
- 服务端监听 UDP `0.0.0.0:remote_port`，防火墙需要放行 UDP。
- 按访客源地址（IP:端口）维护独立关联，每个关联空闲 60 秒后回收。
- 单数据报最大 65535 字节；数据报经 TLS/TCP 可靠隧道传输，丢包时会重传，极端网络下实时性不如原生 UDP。

#### SOCKS5 代理

```toml
# 服务端 0.0.0.0:1080，无认证 SOCKS5；目标由客户端解析并连接
[[proxy]]
name = "socks"
type = "socks5"
remote_port = 1080
```

- 必填：`name`、`remote_port`。
- 仅支持无认证 `CONNECT`（TCP），支持 IPv4、IPv6 和域名目标；不支持 `BIND` 与 `UDP ASSOCIATE`。
- 目标域名/地址由客户端侧解析与连接，适合通过隧道访问客户端所在内网。
- 测试：

```sh
curl --socks5-hostname <VPS_IP>:1080 http://192.168.1.1/
```

> 安全提示：SOCKS5 没有认证，相当于把你客户端能访问的网络开放给任何能连到 `VPS_IP:1080` 的人。请用 `ufw allow from <你的IP> to any port 1080 proto tcp` 之类的方式限制来源，或不要长期对公网开放。

#### HTTP 虚拟主机路由

```toml
# 多个 HTTP 服务共用服务端 0.0.0.0:8088，按 Host 头分发
[[proxy]]
name = "web-a"
type = "http"
domain = "app.example.com"
local = "127.0.0.1:8080"
remote_port = 8088

[[proxy]]
name = "web-b"
type = "http"
domain = "api.example.com"
local = "127.0.0.1:8081"
remote_port = 8088
```

- 必填：`name`、`domain`、`local`、`remote_port`。
- `domain` 匹配 HTTP 请求的 `Host` 头（去掉端口、转小写、去掉末尾点后精确匹配，不支持通配符）。
- 多个 `http` 条目可以共用同一个 `remote_port`；同一端口上 HTTP 与 HTTPS 路由表相互独立，也可以共存。
- 不需要真实域名解析，测试时可直接指定 Host 或 `--resolve`：

```sh
curl -H 'Host: app.example.com' http://<VPS_IP>:8088/
curl --resolve app.example.com:8088:<VPS_IP> http://app.example.com:8088/
```

- 未匹配到 `Host` 时服务端返回 404（nginx 风格页面）；首包既不是 HTTP 也不是 TLS 时返回诱饵页；请求头大小上限 16 KiB。
- 对客户端本地服务来说，它收到的是原始 HTTP 请求（包括客户端发来的 `Host`），本地 Web 服务无需额外改造。

#### HTTPS SNI 透传路由

```toml
# 服务端 0.0.0.0:8088 同时承载 HTTP 与 HTTPS 路由
[[proxy]]
name = "tls-a"
type = "https"
domain = "secure.example.com"
local = "127.0.0.1:8443"
remote_port = 8088

[[proxy]]
name = "tls-b"
type = "https"
domain = "admin.example.com"
local = "127.0.0.1:9443"
remote_port = 8088
```

- 必填：`name`、`domain`、`local`、`remote_port`。
- 服务端只解析 TLS ClientHello 中的 SNI 并透传原始 TLS 字节，**不终止 TLS**；证书与 TLS 由客户端本地服务提供和终结。
- 多个 `https` 条目可共用端口，也可与 `http` 条目共用同一端口；服务端根据首包自动区分 TLS 与明文 HTTP。
- 未匹配到 SNI 或 ClientHello 中没有 SNI 时直接关闭连接；本地服务必须配置与 `domain` 匹配的证书。
- 测试（本地证书为自签时可加 `-k`）：

```sh
curl --resolve secure.example.com:8088:<VPS_IP> https://secure.example.com:8088/ -k
```

### 联机游戏示例

rustunnel 可以把运行在你电脑上的游戏服务端暴露给朋友，朋友连接 `VPS_IP:remote_port`。常见游戏端口：

| 游戏 | 协议 | 默认端口 |
|------|------|----------|
| Minecraft Java 版 | TCP | 25565 |
| Terraria | TCP | 7777 |
| Factorio 联机 | UDP | 34197 |
| Palworld 专用服 | UDP | 8211（部分版本还需 27015） |
| Valheim | UDP | 2456–2458（三端口都需要） |

示例配置：

```toml
[[proxy]]
name = "mc"
type = "tcp"
local = "127.0.0.1:25565"
remote_port = 25565

[[proxy]]
name = "factorio"
type = "udp"
local = "127.0.0.1:34197"
remote_port = 34197
```

步骤：

1. 在你电脑上启动游戏服务端/开房，确认监听端口和协议（TCP 还是 UDP）；
2. 在 `client.toml` 中加入对应 `[[proxy]]` 并重启客户端；
3. 在 VPS 上放行端口，例如：

```sh
ufw allow 25565/tcp
ufw allow 34197/udp
# 也可以只允许朋友的来源 IP：
# ufw allow from <朋友IP> to any port 25565 proto tcp
```

4. 朋友连接 `<VPS_IP>:25565` 等你配置的 `remote_port`。

注意事项：

- 所有流量按 `朋友 → VPS → 你的电脑` 路径转发，VPS 的延迟、带宽和流量套餐会直接影响体验；当前方案是纯中转，不做 P2P 打洞。
- UDP 联机数据走可靠隧道，极端丢包时可能增加延迟。
- 依赖局域网广播发现联机的游戏（Minecraft 局域网、Stardew Valley 等）通常无法跨隧道自动发现，需要手动输入 `VPS_IP:端口`（游戏支持时）或改用虚拟局域网工具。
- 需要多个固定端口的游戏，每个端口写一条 `[[proxy]]`；服务端只接受单个端口配置，不支持端口范围。

## 配置参考

### `[server]`

| 字段 | 必填 | 默认 | 说明 |
|------|------|------|------|
| `bind` | 是 | - | 监听地址 `ip:port`，如 `0.0.0.0:7443`，必须能解析为 `SocketAddr` |
| `token` | 是 | - | 共享密钥，至少 8 字符，建议长随机串；客户端必须一致 |
| `data_dir` | 否 | `./data` | `cert.der` / `key.der` 存放目录，不存在时自动生成证书 |
| `transport` | 否 | `ws` | `ws` 或 `raw` |
| `path` | 否 | `/ws` | WebSocket 升级路径，必须以 `/` 开头；仅 `ws` 模式使用 |
| `decoy_file` | 否 | 内置假 nginx 页 | 诱饵页 HTML/文本文件路径；读取失败则启动失败 |

### `[client]`

| 字段 | 必填 | 默认 | 说明 |
|------|------|------|------|
| `server` | 是 | - | 服务端地址 `ip:port`（也支持可用 `lookup_host` 解析的主机名） |
| `token` | 是 | - | 与服务端一致，至少 8 字符 |
| `server_fingerprint` | 是 | - | 服务端证书 DER 的 SHA-256，64 个十六进制字符；可带 `sha256:` 前缀、冒号分隔或空白 |
| `transport` | 否 | `ws` | 必须与服务端一致：`ws` 或 `raw` |
| `path` | 否 | `/ws` | 必须与服务端一致，以 `/` 开头；仅 `ws` 模式使用 |

### `[[proxy]]`

| 字段 | 必填 | 说明 |
|------|------|------|
| `name` | 是 | 客户端内唯一标识，不能为空或重复 |
| `type` | 是 | `tcp` / `udp` / `socks5` / `http` / `https` |
| `local` | 视类型 | 客户端侧目标地址 `host:port`；`tcp`、`udp`、`http`、`https` 必填 |
| `remote_port` | 是 | 服务端监听端口 `1–65535`；所有代理类型均必填 |
| `domain` | 视类型 | `http` / `https` 必填；匹配前会 trim、去除末尾点并转小写 |

类型字段要求：

| `type` | 必填字段 | 服务端行为 | 客户端行为 |
|--------|----------|------------|------------|
| `tcp` | `name`, `local`, `remote_port` | 监听 `0.0.0.0:remote_port` (TCP) | 每个连接出站连接 `local` |
| `udp` | `name`, `local`, `remote_port` | 监听 `0.0.0.0:remote_port` (UDP)，按源地址关联 | 每个关联出站连接 `local` |
| `socks5` | `name`, `remote_port` | 监听 `0.0.0.0:remote_port` (TCP)，无认证 CONNECT | 解析并连接访客请求的目标 |
| `http` | `name`, `domain`, `local`, `remote_port` | 监听端口并按 `Host` 路由 | 连接对应 `local`，透传 HTTP 字节 |
| `https` | `name`, `domain`, `local`, `remote_port` | 监听端口并按 TLS SNI 路由 | 连接对应 `local`，透传 TLS 字节 |

## 运行日志与排障

日志输出：前台运行时普通日志 `[rustunnel] ...` 到 stdout，警告 `[rustunnel] WARN ...` 到 stderr；systemd 部署用 `journalctl -u rustunnel -f` 查看。后台模式（`start` / `restart`）的日志追加写到 `<config>.log`，可用 `rustunnel <role> status <config>` 查看日志路径。

常见现象与处理：

| 现象 | 可能原因与处理 |
|------|----------------|
| 客户端反复 `reconnecting in ... ms`，日志出现 `server closed the connection (wrong token or fingerprint?)` | `token` 不一致，或 `server_fingerprint` 不是当前服务端证书指纹；核对两端配置并确认服务端日志打印的 sha256 |
| 客户端 `disconnected: ... certificate fingerprint mismatch` | 服务端证书已重新生成，更新客户端 `server_fingerprint` |
| 服务端日志 `connection ...: tls handshake: ...` 或客户端连接超时 | VPS 安全组/防火墙未放行 `bind` 端口，或 `transport` / `path` 两端不一致，或客户端填错 `server` 地址 |
| 服务端日志 `remote_port <port> is already bound by another session` | 同一 `(协议, remote_port)` 被另一个客户端会话占用，修改端口或断开另一个客户端 |
| 服务端日志 `bind 0.0.0.0:<port>: Address already in use` | VPS 上该端口已被其他服务占用（xray/nginx/docker 等），换一个端口并在防火墙放行 |
| 客户端日志 `connect local 127.0.0.1:<port> failed` / `timed out` | 本机目标服务未启动、端口写错，或目标只监听了其他地址（例如仅 IPv6 / 局域网 IP）；确认 `local` 可从客户端主机访问 |
| HTTP 访问返回 404 | 请求的 `Host` 没有匹配到任何 `http` 路由的 `domain`；检查域名拼写（大小写不敏感、不能带端口，不支持通配符） |
| HTTPS 连接被重置/关闭 | SNI 未匹配 `https` 路由，或请求未携带 SNI，或本地服务不是 TLS 服务；检查客户端 `--resolve`/SNI 与本地证书 |
| UDP 不通 | VPS 防火墙未放行 UDP（`ufw allow <port>/udp`），或 `local` 地址/端口不对；UDP 代理的 `local` 需要是客户端能直接访问的地址 |
| 本地服务能访问但通过隧道超时 | 检查 VPS `ufw status` 和云厂商安全组；确认服务端日志出现对应外网监听；检查两端 `transport`/`path` 配置 |
| 配置解析报错 `error: parse ...` / `read ...` | TOML 语法错误或文件路径不对；按提示检查 `token`（至少 8 字符）、必填字段和 `bind` 的 `ip:port` 格式 |
| 启动报错 `server.token is too short` / `client.token is too short` | 两端 `token` 至少 8 个字符，且必须完全一致 |
| 后台 `start` 报 `already running` | 该配置路径已有守护进程；先 `rustunnel <role> status <config>` / `stop <config>`，或使用另一份配置文件 |
| 后台 `start` 报 `child exited during startup` / `did not become ready within 5s` | 查看提示的 `<config>.log`：常见原因是端口被占用、配置文件不可读或权限不足 |
| 后台命令报 `state file ... belongs to ..., not ...` | `<config>.state` 记录的是另一角色（client/server）；为两端使用不同配置文件，或确认后清理该 state 文件 |
| 后台 `status` 报 `not running (removed stale state, pid ...)` | 守护进程已退出（例如被任务管理器/强杀），state 已自动清理，重新 `start` 即可 |

快速连通性检查：

```sh
# 服务端状态与日志
systemctl status rustunnel
journalctl -u rustunnel -n 50 --no-pager

# VPS 防火墙（Ubuntu）
ufw status numbered

# 主动探测：主端口明文 HTTP 应返回假 nginx 200 页面
curl -i http://<VPS_IP>:7443/
```

## 安全与抗探测说明

### 协议分层

```text
TCP
 └─ TLS 1.3 (rustls/ring, 自签证书, 客户端固定证书 DER 指纹, 仅 TLS 1.3)
     └─ ws: WebSocket (RFC 6455)  |  raw: 直连
         └─ SecureStream: 64 字节认证首包 + AES-256-GCM 加密帧
             └─ yamux 多路复用
                 ├─ control stream (JSON: hello / ping / pong / open_tcp / open_udp / open_target)
                 └─ data streams ([u32 id][u8 status] + payload)
```

- **认证与密钥**：客户端首包为 32 字节随机 nonce + HMAC-SHA256(token, nonce)；双方用 HKDF-SHA256 派生 c2s / s2c 两把 256 位密钥；服务端校验失败直接静默断开。
- **加密帧**：AES-256-GCM，单帧明文分块最大 16 KiB，随机 padding 0–96 字节，计数器 nonce；`raw` 模式同样走 SecureStream。
- **保活**：控制流 10–20 秒随机间隔发送 `ping` / `pong`；客户端连接、TLS 握手、HelloAck 等阶段有 8 秒超时，服务端 TLS 握手与认证各有 10 秒超时。
- **证书**：首次启动用 `rcgen` 生成自签证书（SAN 含 `localhost` 与 `bind` 的具体 IP），私钥权限 `0600`；客户端只认证书指纹，不做 CA 校验。

### 主动探测与回退

| 场景 | 服务端响应 |
|------|------------|
| 主端口收到明文 HTTP 请求（GET/POST 等） | 返回假 nginx 200 诱饵页（可用 `decoy_file` 替换内容） |
| 主端口收到其他非 HTTP / 非 TLS 字节 | 按普通 TLS 端口处理，握手失败返回 TLS alert，不返回诱饵页 |
| `ws` 模式：TLS 握手成功，但不是合法 WebSocket 升级（非 GET、路径不是 `path`、缺少 WS 头等） | 返回同样的诱饵页 |
| `raw` 模式：TLS 握手成功，但首包不是合法 SecureStream 认证 | 认证失败/超时后断开，不返回诱饵页 |
| 合法 WS 升级或 `raw` TLS 后，SecureStream 认证失败（token 错误） | 静默关闭，不返回可区分信息 |
| HTTP/HTTPS 路由端口：首包既非 HTTP 也非 TLS | 返回诱饵页 |
| HTTP/HTTPS 路由端口：HTTP `Host` 未匹配 | 返回 404（nginx 风格页面） |
| HTTP/HTTPS 路由端口：TLS SNI 未匹配 | 直接关闭连接 |

### `chrome-fp`（可选）

- 构建：`cargo build --release --features chrome-fp`（依赖 `shaped-rustls`，基于 rustls 0.23）。
- 效果：客户端出站 TLS 1.3 ClientHello 逐字段对齐实测 Chrome（159.x）：
  - record 版本 `0x0301` / legacy `0x0303`、32 字节 session id、16 密码套件（GREASE + 15 个 Chrome 套件）；
  - 扩展乱序 + 首尾 GREASE；`key_share` 含 `X25519MLKEM768`（1216 字节）与 X25519；ECH 使用合法长度档位；
  - `supported_versions` / `signature_algorithms` / `supported_groups` 均带 GREASE 与 Chrome 顺序；ALPN 为 `h2`, `http/1.1`；无域名（IP 直连）时不发 SNI，与真实 Chrome 访问 IP 一致。
- 边界：只改变**客户端出站 TLS 握手的线上形状**；服务端仍是标准 rustls。不做进程注入、加壳、内存加载、AMSI/ETW 绕过，二进制不使用 UPX、不伪造签名。这类手段只能降低常见指纹/规则命中概率，不承诺绕过任何特定检测系统；请仅用于自己的 VPS 与设备。
- `chrome-fp` 与普通版客户端使用同一套配置文件，服务端不需要区分；性能与普通版接近。

### 密钥与文件安全

- `server.toml` / `client.toml` 含 `token`，不要提交到仓库（`.gitignore` 已忽略根目录下这两个文件），也不要贴到聊天记录或工单里。
- 服务端 `data_dir` 下的 `key.der` 是证书私钥，Unix 上生成时权限为 `0600`；不要把整个 `data/` 目录公开。
- SOCKS5 无认证，公网暴露前务必用防火墙限制来源 IP。

## 构建

环境要求：

- Rust 工具链需支持 edition 2024（rustc ≥ 1.85；本项目用 1.96.0 验证）；
- 编译 `ring` 需要 C 编译器（Linux 上安装 `build-essential` / `gcc` 即可）。

```sh
# 默认版（体积最小）
cargo build --release

# 启用 Chrome ClientHello 指纹
cargo build --release --features chrome-fp
```

Linux x86_64 可执行文件可在 Linux 或 WSL 中构建并复制到 `dist/`：

```sh
sh scripts/build-linux.sh             # -> dist/rustunnel
sh scripts/build-linux.sh chrome-fp   # -> dist/rustunnel-chrome-fp
```

脚本默认使用 `/tmp/rustunnel-target` 与 `/tmp/rustunnel-target-fp` 作为 `CARGO_TARGET_DIR`（避免在 WSL 的 /mnt 盘上编译变慢），可用环境变量 `CARGO_TARGET_DIR` 覆盖单个构建的 target 目录。

Release 产物大小参考：

| 平台 | 默认 | `chrome-fp` |
|------|------|-------------|
| Windows x64 | 约 1.92 MiB | 约 2.22 MiB |
| Linux x86_64 | 约 2.31 MiB | 约 2.72 MiB |

`Cargo.toml` 的 release profile 使用 `opt-level = "s"`、`lto = "thin"`、`codegen-units = 1`、`panic = "abort"`、`strip = true`。

## 测试

```sh
cargo test                      # 默认构建：集成测试
cargo test --features chrome-fp # 4 个 chrome 指纹单元测试 + 集成测试
```

- 单元测试（`chrome-fp`）：基于真实 Chrome ClientHello 采样校验扩展集合/顺序/长度/ECH/keyshare 与 GREASE 联动、多次连接随机化，以及 `ChromeStream` 1 MiB 回显。
- 集成测试 `tests/e2e.rs`：启动真实的 `rustunnel server` / `client` 进程，动态分配端口和临时目录，自动读取 `cert.der` 指纹；覆盖 TCP、UDP、SOCKS5、HTTP Host 路由、HTTPS SNI 透传、诱饵页回退以及 `raw` 传输。
- 守护进程测试：`daemon_client_lifecycle` / `daemon_server_lifecycle` 覆盖后台 `start` / `status` / `stop` / `restart`、重复启动、重复绑定端口失败、陈旧 state 清理、错误 token 拒绝、日志不泄露 token、停止后端口释放；其中客户端测试使用后台 server + 后台 client 完成真实 TCP 回显。
- 已分别在 Windows 与 WSL (Linux) 运行 `cargo test` 验证；WSL 下额外验证了 state 权限 `0600`、控制端口仅监听 `127.0.0.1`、后台 `SIGTERM` 与前台 `SIGINT` 优雅退出。详见 [`docs/daemon-mode.md`](docs/daemon-mode.md)。
- 抓包验证：曾对 VPS `eth0:7443` 做抓包并驱动带 canary 的隧道流量，线上字节中 canary、`HTTP/1.1`、`Host:`、`127.0.0.1`、`OpenTarget`、`Sec-WebSocket` 等均 0 命中，且捕获的 ClientHello 解析为 Chrome 形状（16 套件、18 扩展、ECH、无 SNI）。

## 性能参考

本机回环 64 MiB 回显（release，Python 客户端，单连接，非公网实测）：

| 构建 | `ws` | `raw` |
|------|------|-------|
| 默认 | ~110 MiB/s | ~134 MiB/s |
| `chrome-fp` | ~139 MiB/s | ~145 MiB/s |

实际速度受 VPS 带宽、RTT、丢包和并发连接影响；高延迟链路上单流吞吐可能受 yamux 窗口与带宽延迟积限制。

## 项目结构

```text
src/main.rs      入口与子命令 (前台 server/client，后台 start|status|stop|restart，--version)
src/daemon.rs    后台守护模式：脱离启动、state/log、回环控制通道与状态快照
src/config.rs    TOML 配置模型与校验
src/log.rs       简单 stdout/stderr 日志宏
src/tls.rs       证书生成/加载、指纹、rustls 服务端配置、默认客户端校验器
src/chrome.rs    chrome-fp: Chrome ClientHello 构造 + shaped-rustls 适配流
src/ws.rs        WebSocket 帧读写与握手、诱饵页、404 页
src/secure.rs    64B 认证首包 + HKDF + AES-256-GCM 分帧（随机 padding）
src/proto.rs     控制消息 JSON 与 UDP 数据报编解码
src/web.rs       Host / SNI 解析与域名归一化
src/socks5.rs    SOCKS5 服务端握手
src/server.rs    TLS/WS 接入、会话与 yamux、TCP/UDP/HTTP(S)/SOCKS5 监听
src/client.rs    重连循环、隧道会话、数据流打开与目标连接
tests/e2e.rs     端到端集成测试
docs/            设计与验收文档（daemon-mode.md）
examples/        示例配置与 systemd 单元
scripts/         Linux 构建脚本
```

## 已知边界

- 纯中转架构，所有流量都经过服务端 VPS；未实现 P2P 打洞或直连。
- 不是全局 VPN / TUN 代理，只提供按端口的反向转发、HTTP/HTTPS 路由和 SOCKS5。
- SOCKS5 仅支持无认证 `CONNECT`（TCP），不支持 `BIND` / `UDP ASSOCIATE`。
- HTTPS 路由为 SNI 透传，证书与 TLS 由客户端侧本地服务终结，rustunnel 不解析 TLS 内容；客户端必须发送 SNI。
- `http` / `https` 的域名匹配是归一化后的精确匹配，不支持通配符；HTTP 请求头上限 16 KiB。
- `remote_port` 监听绑定 `0.0.0.0`（IPv4）；服务端 `bind` 使用 `ip:port` 解析。
- 单个客户端会话主动上报代理列表；多客户端同时声明同一 `(协议, 端口)` 时后到者绑定失败。
- 内置后台模式不注册系统服务、不开机自启、不做日志轮转或日志时间戳；后台长期运行建议使用绝对配置路径。开机自启：Linux 建议保持 systemd 前台运行 `rustunnel client /path/client.toml`（`Restart=always`），不要用 systemd 托管 `start`（`start` 就绪后即退出）；Windows 可用任务计划程序登录时执行 `rustunnel.exe client start "<绝对路径>"`，若进程受 job 限制则改用前台方式。若 Windows 进程所在 job 禁止 breakaway，守护进程可能随父 job 结束而退出。
- `<config>.state` 含本机控制 token（Unix 权限 `0600`，Windows 依赖用户目录默认 ACL），与 `<config>.log` 均位于配置旁边；控制通道仅监听 `127.0.0.1` 随机端口，只支持状态查询和停止，不提供远程命令执行。
- 陈旧 state 判定基于控制通道可达性，不校验 PID 进程身份；若本机安全软件拦截回环连接，`status` / `stop` 可能误判 stale 并删除 state，但不会杀掉守护进程。详见 [`docs/daemon-mode.md`](docs/daemon-mode.md)。
- 仅面向个人自用场景，未实现多用户权限、流量配额、Web 管理面板。
