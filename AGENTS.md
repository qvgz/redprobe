# AGENTS.md — redprobe v1 AI 开发者维护指南

本文档面向维护与审计 `redprobe` 代码库的 AI 代理与工程师。`redprobe`（当前版本 `1.0.0`，输出契约 `redprobe.v1`）定位为**健壮、轻量、零依赖的 90 分运维入侵排查小工具（薄逻辑采集 + 高信噪比证据 + AI 研判）**，修改本仓库前必须遵守以下红线与契约。

---

## 1. 不可违背的架构红线（Invariants）

1. **严格只读、零副作用**：任何模式与模块严禁修改主机或快照盘状态（禁止杀进程、删文件、改配置、触发网络外连）。输出仅写入 `-o` 文件或 `stdout`（打开 `-o` 必须拒绝软链父目录/软链目标/硬链接/非普通文件及正在扫描的快照目录内部，并强制设为 `0600` 后再截断）。
2. **定位守恒（防过度工程化）**：
   - 本工具面向“人工按需运行 + 输出丢给 AI 综合研判”，定位是**高信噪比证据采集器**，不是专业杀毒软件或国家级 LKM Rootkit 抗对抗平台。
   - **薄逻辑分工判据**：离开现场后难以还原的事实（PID↔Socket 归属、父进程链、两点采样差值、文件哈希与代码上下文）由 Go 采集器完成；需要结合业务背景才能定性的结论（配置/端口/变更是否合法）全部交由 AI 与人；`alert.level` 仅代表复核优先级，不代表定罪结论。
   - 新能力优先由后端 AI 消化原始证据；新增本地高亮规则（`Alert`）前必须确认极低误报且明显高危。
3. **场景隔离与防误伤**：
   - 不做加密勒索排查（直接快照回滚）；不做生产机在线全盘慢扫。
   - `triage` 坚守快扫上限（默认 `60s` 全局超时、`1s` 两点资源采样），纯只读 `/proc`（含 `boot_time`/进程 `started_at`/容器 `in_container` 标记、全量用户态进程简表与非常规路径二进制元信息/SHA256、原始/包套接字、内核模块/tainted/挂载表与活跃连接 500 条智能上限）与 10 项核心静态配置（附 `file_times`）、无条件核心二进制/PAM 全量基线表及认证日志尾部摘要（每份文件只读一次）。
   - `watch` 坚守零磁盘目录遍历、零 Netlink、零全机 `/proc/*/fd` 扫（抓拍仅对选中的 Top PID 逐个查 `/proc/<pid>/fd`）、实时流式 `Flush` 与硬上限退出；`/proc` 瞬态读失败时保留既有基线不造假告警。
   - `deep` 仅面向用户手动指定的 1~N 个快照盘挂载路径，拒绝直接扫 `/`；所有读取基于 Go 标准库 `os.OpenRoot` + `st_dev` 同设备检查（`internal/osfs.SafeRoot`），绝不跟随软链、绝不跨挂载/NFS/FUSE；全核并发。
4. **目标平台、Go 版本与零依赖**：
   - 目标运行时为 **Linux 内核 ≥ 3.2**（`linux/amd64` 与 `linux/arm64`，静态二进制零运行时依赖），主要面向 **RHEL / CentOS / AlmaLinux / Rocky 7~10+**（无发行版公钥或 RPMDB 绑定，PSI 等新特性在旧内核上自动跳过）；不支持 CentOS 6（内核 2.6.32）。
   - 开发编译使用 **Go 1.27** 纯标准库，**绝对禁止引入第三方依赖**与 `unsafe` 结构体强转。
5. **极简 CLI 与统一 UNIX 退出码**：
   - 仅保留 3 个必要可选参数（`-o`、`--duration`、`--since`），子命令为 `triage`、`watch`、`deep`、`version`。
   - 统一输出扁平 **JSONL**（`redprobe.v1`），错误单行 JSON 输出至 `stderr`；保留防 OOM 边界（单字段 `8KB`、单脚本分析 `1MB`、时间线 `5000` 条）。
   - 退出码回归极简语义：`0` = 采集正常完成（异常线索在 `alert`、缺口/截断/超时在 `summary.warnings`）；`1` = 参数错误、不安全输出路径或致命运行失败。
6. **基础凭据脱敏与取证保留边界**：
   - 全模式输出统一经 `model.JSONLWriter.Write` 收口脱敏（PEM 私钥块、URL `://[user]:pass@`、`Authorization` 头、常见 `password/token/secret/api_key` 参数与 KV、云 Token/JWT、SSH 公钥替换为 `SHA256:` 指纹）并执行 UTF-8 安全 `8KB` 截断；逐行读文件入口在切行前先调用 `model.RedactPEMPreserveLines`。
   - 禁止采集 `/etc/shadow`、私钥文件正文、`/root/.bash_history`（及用户命令历史正文）及全量 `/proc/<pid>/environ`。
   - **取证保留**：不脱敏 IP、端口、域名、主机名、用户名、文件 `sha256` 及恶意命令结构。
7. **版本递增与文档同步（每次改代码必查）**：
   - 修改 Go 代码时，同步更新 `Makefile` 的 `VERSION`、`cmd/redprobe/main.go` 的 `version`、`AGENTS.md` 的当前版本，并重新构建 `dist/redprobe-linux-{amd64,arm64}`；
   - 交付前复核并保持根目录 `AGENTS.md`、`README.md` 与 `README.zh-CN.md` 与最新代码一致。

---

## 2. 吸收思路与刻意不做项（防复杂度回弹）

### 吸收的高性价比排查思路

| 方向 | 参考来源 | 本项目落地方式 |
| :--- | :--- | :--- |
| **进程与父进程链取证** | `osquery`、`Kunai` | 纯读 `/proc/<pid>` 采集全量用户态进程简表（含 `started_at`、`in_container` 及非常规路径二进制元信息/SHA256）、Top 进程 `exe`（含 `memfd:`/`(deleted)`）、`cwd`、脱敏后 `cmdline`、父进程链 `ancestors`、可疑 `maps` 与单进程 `fd`，并附 `boot_time`、`/proc/modules`、`tainted` 与 `/proc/mounts` |
| **热点按需网络归属** | Linux `/proc/net` 实践 | 解析 `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,packet}`；`triage` 一次性归属全机 socket（活跃连接上限 500 条且优先保留 `LISTEN` 与唯一远端），`watch` 仅对选中热点 PID 查 `/proc/<pid>/fd`，零全机 FD 扫 |
| **核心持久化与变更时间线** | `UAC`、`PANIX` | 单次读取 10 项核心面（附 `file_times`）、核心二进制与 PAM 无条件全量基线表（`size`/`kind`/`mtime`/`ctime`/`sha256`）及认证/提权日志尾部摘要原文直出给 AI；离线 `deep` 结合 `--since` 最小堆输出最新 `5000` 条变更时间线 |
| **安全只读快照隔离** | Go 标准库 `os.Root` | 使用 Go `os.OpenRoot` + `st_dev` 同设备校验，天然拒绝软链穿越与跨挂载/NFS/FUSE，零手写内核沙箱代码 |
| **可疑脚本上下文与反取证** | `webshell-analyzer`、`GScan` | 离线脚本命中高危特征时输出上下文片段 + `sha256`，同时在 `--since` 窗内自动摘取最新 30 个小体量 Web 脚本代码预览（`recent_web_scripts`）供 AI 识别混淆马；检查关键日志软链 `/dev/null` 或被清空 |

### 刻意不做项（禁止重新引入）

| 排除路线 | 排除原因 |
| :--- | :--- |
| **手写 SQLite3 / OpenPGP / RPMDB 验签与发行商公钥表** | 自维护数据库解析与每代发行版公钥成本过高；核心目录近期变更 + SHA256 结合人工按需 `rpm -Va` 或离线快照比对性价比更高 |
| **内核级 LKM Rootkit 强对抗**（`read` vs `mmap`、`getdents64` 隐藏遍历、`SOCK_DIAG`、`bpf()`、`ftrace`/`kprobes`） | 强耦合内核 ABI 且高并发易出双视图竞态；真遇内核级 Rootkit 应直接下线重装/回滚，而非依赖用户态工具 |
| **手写 `utmp/wtmp`、`security.capability` 与 `ioctl` 二进制解码** | RHEL 10 已移除 `utmp/wtmp`，手写多架构二进制结构体偏移维护收益过低 |
| **`NETLINK_CONNECTOR` 实时内核事件流** | 间歇负载毛刺通常持续分钟级，纯轻量 `/proc` 轮询足以抓现行，无需承担内核溢出与断流降级状态机复杂度 |
| **本地复杂规则裁决、白名单引擎与 `0/1/10/20` 状态机** | 后端 AI 远比硬编码正则/语法解析（如 `sudoers(5)`、ELF 能力画像、香农熵）擅长综合研判；工具只需老实采集证据 + 少量高置信告警 + `warnings` |
| **800+ 行穷举式正则脱敏引擎** | 保留高性价比基础脱敏（PEM/URL/Authorization/常见密码参数与 KV/云 Token/SSH 公钥指纹），避免无止境追逐边缘格式 |
| **第三方 Go 依赖、常驻 Agent、主动处置、勒索排查** | 严守单文件纯标准库静态编译、严格只读零副作用的运维小工具边界 |

---

## 3. 代码地图与验证命令

```text
redprobe/
├── AGENTS.md                  # 架构红线、设计取舍与维护规范
├── README.md                  # 英文用法与 AI 研判话术
├── README.zh-CN.md            # 中文用法与 AI 研判话术
├── cmd/redprobe/main.go       # 极简子命令入口 (triage / watch / deep / version)
└── internal/
    ├── model/
    │   ├── schema.go          # redprobe.v1 Schema 与 JSONLWriter
    │   └── redact.go          # 高性价比基础凭据/PEM/SSH 公钥指纹脱敏 + 8KB 截断
    ├── osfs/
    │   ├── root.go            # 基于标准库 os.OpenRoot + st_dev 防逃逸只读封装 & 0600 安全输出
    │   └── stat_{linux,darwin}.go
    ├── procfs/proc.go         # 纯 /proc 指标、进程画像、父进程链、单 PID FD 与 /proc/net 解析
    ├── collect/
    │   ├── signals.go         # 高危端口表、临时/内存执行与高危命令/脚本特征
    │   └── inventory.go       # HostInfo + 10 项核心静态配置单次采集、日志反取证、核心目录近期变更
    ├── triage/triage.go       # 模式 1：在线快扫 (60s 上限)
    ├── watch/watch.go         # 模式 2：在线轻量 /proc 毛刺抓现行 (按热点 PID 查 FD)
    └── deep/deep.go           # 模式 3：离线多快照盘并发深扫 + 时间线 + 脚本/SUID/临时可执行检测
```

### 改后必跑验证

```bash
go test -race -count=1 ./...
golangci-lint run ./...
GOOS=linux GOARCH=amd64 golangci-lint run ./...
GOOS=linux GOARCH=arm64 golangci-lint run ./...
make build-linux
```

---

## 4. 输出契约（`redprobe.v1`）

- 统一 JSONL envelope：`{"type":"meta|snapshot|inventory|timeline|alert|summary","schema_version":"redprobe.v1","mode":"triage|watch|deep","host":"...","data":{...}}`。
- 所有写出记录均经 `JSONLWriter.Write` 统一脱敏与 8 KiB 截断；破坏性修改已有顶层字段名时必须升级 `model.SchemaVersion`。
