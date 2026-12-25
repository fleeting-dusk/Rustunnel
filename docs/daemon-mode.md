# rustunnel 后台运行（守护进程模式）

## 背景与范围

此前 rustunnel 只支持前台运行 `rustunnel client <config>` / `rustunnel server <config>`，后台运行需要自行接 systemd、任务计划程序或 NSSM。本改动给 client 和 server 增加内置后台运行命令，不修改隧道协议，也不影响前台用法。

需要说明的是：这里的“后台运行”指**本机进程脱离终端在后台常驻**，不是远程命令执行。客户端仍只做反向代理出站连接。

本轮落地内容：

1. `start` 后台启动（子进程脱离终端，stdin 指向 null，stdout/stderr 追加到日志文件）；
2. `<config>.state` 状态文件 + 仅回环控制通道，支持 `status` / `stop` / `restart`；
3. 状态快照（`phase` / `session` / `listen` / `last_error` / `reconnects` / `uptime`）；
4. server 复用同一套后台命令与生命周期逻辑。

未包含（可选后续，本轮未做）：

- 日志行时间戳；
- Windows 任务计划程序 `schtasks` 安装/卸载封装。

## 命令行

```text
rustunnel server <server.toml>                 # 前台运行（行为不变）
rustunnel client <client.toml>                 # 前台运行（行为不变）
rustunnel <server|client> start   <config.toml>
rustunnel <server|client> status  <config.toml>
rustunnel <server|client> stop    <config.toml>
rustunnel <server|client> restart <config.toml>
rustunnel --version
```

退出码：

| 退出码 | 含义 |
|--------|------|
| `0` | 成功；`status` 表示正在运行；`stop` 在本来未运行时也返回 `0` |
| `3` | `status` 表示未运行，或清理了陈旧 state 后发现未运行 |
| `1` | 配置错误、已在运行、角色不匹配、控制通道 token 不匹配、启动失败/超时、停止超时等 |
| `2` | 命令行用法错误 |

### start

- 启动前先校验配置（TOML 解析与校验），配置无效时不会残留 state 文件。
- 如果 `<config>.state` 已存在：
  - 控制通道可达且应答 `status`：报 `already running`；
  - 控制通道不可达：视为陈旧 state，打印 WARN 并删除后继续启动；
  - state 属于另一角色：直接报错，不清理。
- 打开 `<config>.log` 追加写，重新执行自身隐藏子命令 `__daemon-run <role> <config>` 启动守护进程。
- 轮询等待最多 5 秒，直到 state 文件出现、控制通道应答且 `phase != "starting"`，打印：
  `started rustunnel <role> (pid <pid>), log: <log>`
- `start` 成功只表示守护进程和控制通道已就绪，**不保证隧道已经连上服务端**；连接状态用 `status` 的 `phase` 查看。
- 子进程在启动阶段退出或 5 秒超时则返回错误，并提示查看日志路径。

### status

- 无 state 或 state 无法解析：输出 `rustunnel <role>: not running`，退出码 `3`，并清理损坏的 state。
- 控制通道应答正常，输出：

```text
rustunnel client: running (pid 1234, uptime 42s)
  phase: connected
  session: 95adca4401cf72f3
  last_error: ...
  reconnects: 1
  log: /path/client.toml.log
```

- 控制通道不可达：说明进程已退出但 state 残留，删除 state，输出
  `rustunnel <role>: not running (removed stale state, pid <pid>)`，退出码 `3`。
- state 角色与命令角色不一致时报错退出。状态输出不包含控制 token。

### stop / restart

- `stop` 向控制通道发送 `stop`，守护进程应答后触发优雅退出（断开会话、关闭监听、删除 state）。
- 最多等待 5 秒直到 state 文件消失，成功输出 `rustunnel <role>: stopped (pid <pid>)`。
- 本来未运行：输出 `not running`，退出码 `0`（幂等）。
- 进程已死但 state 残留：删除陈旧 state，输出 `not running (removed stale state, pid <pid>)`，退出码 `0`。
- 控制通道返回 `unauthorized`（state 中 token 与进程不匹配）时报错退出，不删除 state。
- `restart` 等价于 `stop` 后 `start`。

## 运行文件与控制面

### 文件

| 文件 | 说明 |
|------|------|
| `<config>.state` | JSON：`role` / `pid` / `port` / `token` / `started_at` / `log`；Unix 权限 `0600`，Windows 依赖用户目录默认 ACL；正常退出时由 `StateGuard` 删除 |
| `<config>.log` | 守护进程 stdout + stderr 追加写；日志不输出 token |

### 控制通道

- 守护进程在 `127.0.0.1:0` 绑定随机端口，只监听回环地址。
- 启动时用 `secure::random_hex(24)` 生成 48 位十六进制随机 token 写入 state。
- 请求/应答为单行 JSON（换行分隔，请求行上限 4096 字节，读写超时 3 秒）：

```json
{"token":"<state 中的 token>","cmd":"status"}
```

- 支持命令：`status`、`stop`；未知命令、JSON 错误、token 错误会返回 `{"ok":false,"error":...}`。
- 该通道只用于本机状态查看和停止，不是远程管理接口，也不提供远程命令执行。

### 状态快照

`phase` 取值：

- server：`starting` → `listening`（绑定成功后记录 `listen`）；绑定失败则退出并清理 state。
- client：`starting` → `connecting` → `connected`（记录 `session`）→ `reconnecting`（记录 `last_error`、`reconnects += 1`）→ `connecting` ……

## 实现说明

| 文件 | 职责 |
|------|------|
| `src/daemon.rs` | `Role`、`Control` / `Snapshot`、`wait_shutdown`、state/log 路径、回环控制服务、`start` / `status` / `stop` / `restart`、脱离启动 |
| `src/main.rs` | 子命令路由；隐藏子命令 `__daemon-run <role> <config>`；前台模式沿用 `server::run` / `client::run` |
| `src/client.rs` | 重连循环与休眠阶段接入 `wait_shutdown`；上报 `connecting` / `connected` / `reconnecting` 快照 |
| `src/server.rs` | 绑定监听后上报 `listening`；accept 循环接入 `wait_shutdown` |
| `src/daemon.rs`（隐藏子命令） | `run_child` 加载配置 → 绑定控制端口 → 写 state → 启动控制任务 → 运行 `client::run` / `server::run` → 退出时删除 state |
| `tests/e2e.rs` | 守护进程生命周期集成测试 |

平台脱离细节：

- **Unix**：子进程通过 `pre_exec` 调用 `libc::setsid()` 脱离控制终端；stdin 指向 null，stdout/stderr 指向日志文件；同时响应 `SIGTERM` 优雅退出。
- **Windows**：使用 `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB` 启动（若所在 job 不允许 breakaway 则回退为不带 breakaway 的标志），子进程无控制台窗口，不随调用者终端关闭而被杀。
- **Windows 管道继承修复**：`start` 启动子进程前清除自身 stdin/stdout/stderr 句柄的 `HANDLE_FLAG_INHERIT`。否则脱离出的守护进程会继承调用者捕获输出用的管道写端，导致调用方（例如测试的 `Command::output()` 或上层脚本管道）一直等不到 EOF 而挂起。
- 前台模式（`server <toml>` / `client <toml>`）仍响应 `Ctrl+C`，Unix 下也支持 `SIGTERM`；`client` 重连休眠同样可被中断。

## 已知边界与风险

- 后台模式不注册系统服务，不实现开机自启、权限降级、日志轮转或时间戳。长期开机自启建议：Linux 继续用 systemd 前台运行（`ExecStart=... client /path/client.toml` + `Restart=always`），不要用 systemd 托管 `start`（父进程就绪后即退出，systemd 会误判服务结束）；Windows 可用任务计划程序登录时运行 `rustunnel.exe client start "<绝对路径>"`，若任务被 job 限制则改用前台方式。
- 若进程所在 Windows job 禁止 `CREATE_BREAKAWAY_FROM_JOB`，会回退为普通无窗口进程，此时仍可能随父 job 结束而被终止（例如某些终端/CI 环境）。
- 配置文件路径会原样传给子进程；使用相对路径时，子进程工作目录继承自执行 `start` 的目录。长期后台运行或自启动时应使用绝对路径。
- 每个配置文件路径对应一份 state；同一个 config 不能同时启动两个守护进程，但不同 config 之间不做事先的全局互斥（若声明相同 `remote_port`，由服务端会话语义决定后到者失败）。
- 陈旧 state 判定基于控制通道是否可达，不校验 PID 对应进程身份；若本机安全软件拦截回环连接导致控制通道不可达，`status` / `stop` 可能误判 stale 并删除 state，但不会主动杀掉守护进程。
- state 文件包含控制 token，属于本机凭据；Unix 权限为 `0600`，Windows 仅依赖用户目录默认 ACL，未额外加固。不要将 state、配置或日志发给他人；配置文件本身也含隧道 token。
- 控制通道是本机回环明文 JSON + 随机 token，不是为多用户主机设计的强隔离管理面。

## 验收标准与验证记录

| 编号 | 验收标准 | 结果 |
|------|----------|------|
| PH-1 | 前台命令保持可用，`Ctrl+C` / Unix `SIGTERM` 可优雅退出 | 通过：原有 e2e 通过；WSL 手动发送 `SIGINT` 到前台 `server`，日志出现 `shutting down` 且进程退出 |
| PH-2 | `start` / `status` / `stop` / `restart` 完整可用；重复 `start` 报错；`stop` 幂等；退出码符合约定 | 通过：`daemon_server_lifecycle`、`daemon_client_lifecycle` 覆盖 |
| PH-3 | server 可后台运行并复用隧道协议/端口生命周期 | 通过：`daemon_client_lifecycle` 使用后台 server + 后台 client 完成真实 TCP 回显；`daemon_server_lifecycle` 校验 `phase: listening`、`listen`、停止后端口释放，以及重复绑定端口启动失败时不残留 state |
| PH-4 | 后台进程脱离终端：`start` 返回后守护进程继续运行；Windows 无窗口；调用者捕获输出不挂起 | 通过：Windows 下 `start` 经管道/`Command::output()` 立即返回且守护进程存活；WSL `setsid` 启动后进程存活 |
| PH-5 | `stop` 优雅停止并释放端口、删除 state；超时返回错误 | 通过：e2e 校验 state 删除，client 侧远端端口与服务端监听端口均可重新绑定 |
| PH-6 | 进程异常死亡后陈旧 state 可被发现并清理 | 通过：e2e 强杀守护进程，`status` 返回退出码 `3`、提示 `stale` 并删除 state |
| PH-7 | 控制面仅回环监听；token 校验有效；state 在 Unix 为 `0600`；日志与状态输出不泄露 token | 通过：e2e 用错误 token 发送 `stop` 得到 `unauthorized` 且进程仍在运行；断言 client/server 日志不含 token；WSL 实测 `state mode=600`、`ss` 仅见 `127.0.0.1:<port>` |
| PH-8 | Unix 下 `SIGTERM` 触发优雅退出 | 通过：WSL 发送 `SIGTERM` 到后台 server，state 被删除、进程退出、日志出现 `shutting down` |
| PH-9 | `status` 输出结构化快照：pid / uptime / phase / session / listen / last_error / reconnects / log | 通过：e2e 断言 `phase: connected`、`session:`、`phase: listening`、`listen: 127.0.0.1:` 等 |
| PH-10 | 回归测试通过；release 二进制体积增量可控 | 通过：Windows `cargo test` 与 `cargo test --features chrome-fp` 均通过；WSL `cargo test` 通过；release 体积见下 |

体积记录（release profile，`opt-level = "s"` + LTO + strip）：

| 构建 | 改动前 | 改动后 | 增量 |
|------|--------|--------|------|
| Windows x64 默认 | 1,873,920 B | 2,009,600 B | +135,680 B（约 +132 KiB，+7.2%） |
| Windows x64 `chrome-fp` | 2,194,432 B | 2,330,112 B | +135,680 B（约 +132 KiB，+6.2%） |
| Linux x86_64 默认 | 2,294,624 B | 2,419,848 B | +125,224 B（约 +122 KiB，+5.5%） |
| Linux x86_64 `chrome-fp` | 2,722,368 B | 2,851,752 B | +129,384 B（约 +126 KiB，+4.8%） |

发布 v0.2.0 时已按 `scripts/build-linux.sh` 与 Windows release 构建流程重新生成 `dist/` 四份产物。
