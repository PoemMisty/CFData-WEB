# CFData-WEB 技术文档

本文档承接 `README.md` 中的架构、配置与运行目录、网络策略、CLI、Web、部署、
移动端发布、构建发布、测试门禁与故障排查细节。

## 1. 架构与目录

依赖方向自上而下：`cmd` 仅装配，`internal` 按领域分层，禁止反向依赖与循环依赖；
网络与任务入口接收 `context.Context`，避免包级可变状态。源码注释统一使用中文。

```text
cmd/cfdata/          # 主入口（仅装配）
cmd/ios-patch/       # iOS Mach-O 补丁/校验薄 CLI
internal/
  model/             # 领域类型
  runtimepath/       # 运行基准目录与路径解析
  config/            # v2 配置读写、校验与 v1 迁移
  netx/              # 强制 DNS / dial / tcping / httping / 代理拨号 / 内嵌根证书
  geo/               # ASN / locations / ISP
  pool/              # 通用 worker 池
  scan/              # official / nsb / compact 扫描编排
  reallink/          # 链路复验
  speed/             # 测速
  export/            # CSV / TXT 导出
  remote/            # GitHub / EdgeTunnel 上传与版本检查
  auth/              # Web 会话认证
  proxycfg/          # 管理面代理配置
  proxycheck/        # 地区 / 代理环境探测
  iosmacho/          # iOS Mach-O 补丁、签名重算与校验
  task/              # Session 生命周期与后台任务
  transport/ws/      # WS 服务与类型化协议路由
  cli/               # 菜单 / 向导 / 子命令
  webui/             # embed 前端构建产物（dist/）
web/                 # 前端源码（Vite + Vue 3 + TypeScript）
app/                 # Android WebView 壳与 Gradle 工程
assets/              # 种子数据与运行期数据
platform/            # 平台说明与构建契约
scripts/             # 构建 / 发布 / 证书辅助脚本
deploy/              # cron-only 部署说明
docs/                # 技术文档（TECHNICAL.md 入库；其余本地维护不入库）
Dockerfile           # 多阶段多架构镜像构建（前端构建 + Go 静态编译 + 最小运行时）
.dockerignore        # 镜像构建上下文排除规则
docker/              # 容器入口脚本（data 卷初始化与二进制同步）
```

构建产物 `internal/webui/dist/*`（除占位 `dist/.gitkeep`）、`dist/`、根 `cfdata`、
证书与运行期数据均不入库。

## 2. 环境要求

- Go **1.27.4**（常见路径 `/usr/local/go/bin/go`）。
- 前端需要 Node.js **22.22+ 或 24.15+**（推荐 24 LTS；CI 与镜像构建使用 24）。
- Linux 可完成桌面 6 目标与 Android / iOS 后端交叉编译；iOS 后端补丁不需要 macOS。
- Android 签名 APK 需要 Java 17、Android SDK 35 与 Gradle（通常只在 CI 构建）。

## 3. 配置与运行目录

### 3.1 运行基准目录

所有运行期默认文件统一以**运行基准目录**为根：

- 非 Android：可执行文件所在目录（`os.Executable()` 的父目录；取不到时回退进程
  cwd，再回退 `.`）。
- Android：进程 cwd（由 WebView 壳 `MainActivity` 切换到应用 `filesDir`）。

显式绝对路径保持不变；显式相对路径同样相对基准目录解析，不依赖进程 cwd。
默认文件与目录：

| 文件/目录 | 说明 |
| --- | --- |
| `<基准目录>/cfdata-config.json` | 默认配置文件 |
| `<基准目录>/ips-v4.txt` / `ips-v6.txt` | 官方 IP 段缓存；`compact` 写回 `ips-v4.txt`，菜单「更新」/`cfdata update` 数据下载后原子写回 |
| `<基准目录>/locations.json` | 位置数据缓存（缺失时按需下载并缓存） |
| `<基准目录>/assets/locations.json` | 入库种子位置数据（优先读取） |
| `<基准目录>/assets/GeoLite2-ASN.mmdb` | ASN 数据库种子/手动放置位置（优先读取） |
| `<基准目录>/GeoLite2-ASN.mmdb` | ASN 数据库缓存兜底位置；缺失时非标扫描自动下载至此 |
| `<基准目录>/cfdata-debug.log` | 启用调试日志时立即创建并追加写入；超 50MB 保留最近约 25MB |
| `<基准目录>/cfdata-results*` | 未显式指定 `--out` 时的默认导出位置（按格式生成 CSV/TXT） |

`cfdata cache clear` 或 Web 设置页「清理本地缓存」只删除基准目录下的
`ips-v4.txt`、`ips-v6.txt`、`locations.json`、`GeoLite2-ASN.mmdb`，不触碰
`assets/` 种子数据，也不删除配置或 `.bak`；任务运行中会被拒绝。清理后各缓存会在
下次运行/非标扫描时按需重新下载，**ASN 数据库同样会自动下载**；若 ASN 下载失败或
缓存文件损坏，则非标结果的 ASN/ISP 为空但扫描继续。主菜单「更新」仍只刷新
`ips-v4`、`ips-v6`、`locations`，不刷新 ASN。

非标扫描（CLI 与 WS）打开 ASN 数据库的顺序：先尝试
`<基准目录>/assets/GeoLite2-ASN.mmdb`，再尝试 `<基准目录>/GeoLite2-ASN.mmdb`（路径
均经 `runtimepath.Resolve` 收敛）。仅当两个候选都打不开且缓存错误为不存在时，才经
管理面代理与配置 DNS 自动下载到基准目录缓存路径（60s 超时、64 MiB 响应体上限、
下载内容经 `maxminddb` 校验后原子写入 0644）；缓存已存在但损坏时**不覆盖、不重下**。
下载/打开失败统一汇总为一条脱敏告警并降级为空，扫描继续。

### 3.2 配置文件

- v2 配置为 `"schema": 2` 的嵌套分节结构（`scan` / `official` / `nsb` /
  `compact` / `runtime` / `output` / `network`）。
- 读取到无 `schema` 的 v1 平铺配置时，先在同目录备份 `<config>.bak` 再自动迁移；
  `schema` 存在但不支持时直接报错，不迁移、不改写。
- 配置缺失且路径不可写/不可创建时程序不退出：使用内存默认配置继续启动，前端可经
  WS `config/save` 使新配置在内存生效；落盘失败返回 `persisted=false`（已应用、
  未持久化），重启后回退磁盘旧配置或默认值。
- 已存在但损坏的配置按致命错误处理，可用 `.bak` 恢复。
- 非标链路复验 `nsb.relink` 默认 `false`（相对 v1 默认开启为刻意差异），CLI 仅当
  显式 `nsb.relink=true` 才自动复验，Web 仍为手动「链路复验」按钮；`nsb.relinkHost`
  默认/内置代号为 `auto`，后端解析为实际内置探针域名 `probe.609909.xyz`（空串与旧字面
  内置域名兼容回退内置），自定义域名原样保留；设置页“内置”预设写 `auto`、界面展示
  实际内置域名，保存/持久化边界将启用态的空值归一为 `auto`。
- `official.port` 仅允许 v1 兼容的 13 个官方测试端口：HTTPS `443, 2053, 2083, 2087,
  2096, 8443` 与 HTTP `80, 8080, 8880, 2052, 2082, 2086, 2095`。校验、CLI
  `--port`/交互菜单与 WS 官方入口均复用同一端口集合（错误文案列出全部允许端口）；
  `nsb.fallbackPort` 仍允许 `0–65535`，不受该限制影响。历史结果表格中的其它端口仍可
  作为单行/批量测速目标，不因该限制被过滤。v1 迁移不静默归一化 `offport`：若旧值不在
  13 端口内（如 9443/8444），迁移后 `official.port` 保留原值，并在校验、保存与官方页/
  WS 官方入口/CLI 启动时被拒绝，需在官方页、设置页或 CLI 改为 13 端口之一；前端
  `UiSelect` 以禁用兜底项“不支持的端口 <值>”保留并展示原值，不静默落空或误显首项。
- 凭据（GitHub token、EdgeTunnel 密码）只放配置文件或独立凭据文件，不要写入
  命令行或提交到仓库。

### 3.3 网络与根证书（全平台强制）

- **强制 DNS**：所有平台统一使用 `network.dns` 配置的 DNS 服务器（默认
  `223.5.5.5,8.8.8.8`，可配置或 `--dns` 覆盖）；空/全空白时回退内置默认 DNS。
  不再读取系统 DNS，也不做“系统优先/失败回退”。自定义 DNS 查询失败直接返回错误。
- **覆盖范围**：管理面 HTTP 客户端、扫描/测速/复验/NSB URL 读取、版本检查、上传、
  地区/代理环境探测、HTTP 客户端拨号、SOCKS5 代理主机解析等全部走同一强制解析
  策略；`DNSForced` 字段保留用于配置兼容，但不再改变解析策略。
- **内嵌 CA**：TLS 根证书仅使用内嵌 `ca-certificates.crt` 证书池，生产路径不再
  使用系统根证书池来源或回退；`internal/netx` 保留可测试 seam，统一的
  `TLSConfig` 与所有 HTTP transport/探针使用同一根证书池。
- **下载大小约束**：官方 IP 列表下载（`internal/scan` 的 `FileOrURLSource` 与 CLI
  `update` 数据下载）响应体上限 8 MiB，超限直接报错且不截断写回缓存；位置数据上限
  4 MiB，ASN 数据库上限 64 MiB，NSB 输入/上传与后端最近 CSV 读取上限 8 MiB。
  `cfdata update`（仅 Linux）下载新二进制上限 256 MiB、`.sha256` 校验文件上限 4 KiB。
- 内嵌根证书包不入库，任何 Go 编译/测试/构建前必须先执行 `./scripts/fetch-ca.sh`。

### 3.4 管理面代理

管理面 HTTP 出站统一按配置注入（`http` / `https` / `socks5`），代理主机解析同样
强制使用配置 DNS；扫描、测速、复验拨号不受管理面代理影响。`network.proxy` 属于
敏感信息，日志与启动摘要只显示是否已配置，不打印地址或凭据。

## 4. CLI 用法

全局参数（`--config` / `--dns` / `--proxy` / `--skip-geo` / `--debug` /
`--progress` / `--no-color`）必须放在子命令之后。完整参数以 `cfdata --help` 及
各子命令 `--help` 为准。

```bash
# 交互菜单（TTY）；stdin 非 TTY 时自动按保存配置执行
# Linux/macOS 与 Windows（PowerShell/CMD）控制台下均会进入交互菜单
cfdata cli

# 按保存配置的 mode（official/nsb）执行，适合 cron
cfdata cli run --skip-geo --config /opt/cfdata/cfdata-config.json

# 官方优选：扫描 → 测试 → 测速 → 导出（可选自动上传）
cfdata official --ip-type 4 --threads 100 --port 443 --delay 500 \
  --speed-limit 5 --format csv --fields compact --out cfdata-results.csv \
  --config /opt/cfdata/cfdata-config.json

# 非标优选（NSB）：从文件读取目标，导出 TXT
cfdata nsb --file nodes.txt --tls --threads 100 --result-limit 1000 \
  --speed-limit 5 --format txt --fields ipport --out cfdata-results.txt \
  --config /opt/cfdata/cfdata-config.json

# 精简本地 IPv4 地址库（写回基准目录 ips-v4.txt）
cfdata compact --config /opt/cfdata/cfdata-config.json

# 清理基准目录本地缓存（ips-v4.txt/ips-v6.txt/locations.json/GeoLite2-ASN.mmdb）
# 注意：cache clear 忽略 --config 等全局参数，以基准目录为清理范围；
# 清理后按需重新下载，ASN 数据库也会在非标扫描时自动下载（失败则 ASN/ISP 为空）。
cfdata cache clear

# 单独上传已有文件到 GitHub / EdgeTunnel
cfdata remote --target github --file cfdata-results.csv \
  --token-file /opt/cfdata/github-token \
  --config /opt/cfdata/cfdata-config.json

# 仅 Linux：从 GitHub 最新 Release 校验 SHA-256 后更新二进制与数据
cfdata update --skip-geo --config /opt/cfdata/cfdata-config.json
```

说明：

- 主菜单横幅：标题（Unicode 块字各行或窄终端回退的单行 `CFData-WEB`）默认输出
  绿色加粗 ANSI，作者行 `作者：PoemMisty` 与版本行保持默认色，与 Web 启动横幅/V1
  对齐；`runtime.noColor` 与全局 `--no-color`（显式 `--no-color=false` 可覆盖配置
  true）控制是否禁用标题颜色。
- 菜单「更新」仅刷新 `ips-v4`、`ips-v6`、`locations`，**不刷新 ASN 数据库**；ASN
  仅在非标扫描缺失时自动下载（失败降级为空，扫描继续）。
- `cfdata update`（**仅 Linux**；其它系统不注册该子命令，也不在帮助/可用子命令中
  展示）：加载配置并套用显式全局参数（仅内存副本、不写盘），使用配置代理/DNS/
  内嵌 CA 的管理面客户端（元数据 20s、二进制下载 5 分钟超时）。经 GitHub
  `releases/latest` 获取 tag 与资产，按 `runtime.GOARCH` 选择
  `cfdata-linux-amd64`/`cfdata-linux-arm64` 及同名 `.sha256`（仅支持 amd64/arm64，
  其它架构明确报不支持）；`.sha256` 须严格为 64 位十六进制哈希，二进制下载上限
  256 MiB、校验文件 4 KiB，缺失/非法/不一致即拒绝替换并非零退出。校验通过后解析
  当前可执行文件真实路径（处理符号链接），在同目录临时文件写入、`Sync`、
  `Chmod(0755)`、关闭并 `os.Rename` 原子覆盖，失败清理临时文件。当前版本为空/
  `dev` 视为开发版仍替换并提示；其它版本规范化后与最新 tag 相同则跳过二进制替换，
  但照常刷新数据（同样不刷新 ASN）。二进制实际替换且全部步骤成功时：TTY 下询问
  `是否立即重启以启用新版本？[y/N]: `，确认后以当前参数/环境 `syscall.Exec` 启动
  新二进制；非 TTY 或选择否打印“重启后生效”，不自动重启。二进制已替换但数据更新
  失败时不询问/不自动重启，仅提示手动重启并返回非零；任一步骤失败最终非零退出，
  错误由 main 单次输出（函数内不重复打印已返回错误），文本脱敏（剥离 URL userinfo
  与查询串），不输出响应体或凭据。
- 非标链路复验默认关闭：`nsb.relink` 默认 `false`，CLI `cfdata nsb`/`cli run` 仅在
  显式 `nsb.relink=true` 时于扫描后自动复验；Web/非标页仍为手动「链路复验」按钮。
  `nsb.relinkHost` 默认/内置代号 `auto`，后端解析为实际内置探针域名
  `probe.609909.xyz`（空串与旧字面内置域名兼容，自定义域名原样保留）。
- 调试日志：`runtime.debug`（或全局 `--debug`）控制写入基准目录
  `cfdata-debug.log`；`false` 关闭（恢复仅 stderr、停止写文件），`true`/`error`
  仅记录错误/警告类（error 级启动即创建空文件便于定位），`all` 记录全部。
  Web 启动即按配置接线，且 `config/save` / `config/reset` 改变 `runtime.debug`
  后即时重新接线生效（含落盘失败但内存已应用的分支）；空/空白 `runtime.debug`
  在保存与运行期重配前统一归一化为 `false`（与加载一致，不误启用、不建文件）。
  同一注册处理器内 Save/Reset + Store 读取 + 重配回调经共享互斥量串行化，Manager
  的创建/切换也在锁内完成，保证并发请求下最终接线与 Store 一致。`config/init`/
  `config/data` 下发非敏感 `debugLogPath`（字段省略时前端清空旧路径），设置页基础
  设置展示“调试日志路径（启用后写入）”并区分 `error` 与 `all`。`--debug` 在配置
  已启用 `all` 时保留 `all`，否则以 error 级启用；`--debug=false` 关闭。
  日志页可下载服务端调试日志（需开启 `runtime.debug`）：前端先发 WS
  `system/log_download` 预检，后端以同 `id` 回 `system/log_download_result` 的
  `{available,size}`（不传文件内容）；随后前端用 `<a download>` 请求受认证的
  `GET /logs/debug`，由 `http.ServeContent` 流式返回 `cfdata-debug.log`（支持
  Range、服务端常数内存、`Content-Disposition: attachment`、`Cache-Control:
  no-store`）。未开启或文件不存在时 WS 回同 `id` 的 `system/error`、HTTP 回 409
  「调试日志未开启，请在设置中开启后重试」；其它读取失败统一回「读取服务端日志
  失败，请稍后重试」，不泄漏路径；装配缺失启用状态（`active==nil`）按未启用
  fail-closed 处理（WS 回 disabled 文案、HTTP 回 409 disabled）。前端预检的传输类
  错误（超时/未连接/发送失败/连接关闭）统一提示「下载服务端日志失败，请稍后重试」，
  后端 `system/error` 的原文照常展示。下载文件名为本地时间戳
  `cfdata-debug_YYYYMMDD_HHMMSS.log`。下载按钮 loading 时 spinner 绝对定位、内容
  透明保留占位，保证工具栏宽度不跳动；仅键盘激活（`click.detail===0`）且 loading
  期间无按钮外 `pointerdown`、结束后 `document.activeElement===body` 时才恢复焦点；
  鼠标激活或用户点击背景/Tab 到其它元素不回焦。
- 进度输出：启用 `--progress`（或配置 `runtime.progress=true`）时按阶段打印
  `[模块：阶段]` 阶段行，进度行格式为 `[模块：阶段] done/total (pct%)`（同阶段按
  ≥5% 或 ≥1s 节流，done==total 时必输出）。阶段名包括：官方 `[官方扫描：扫描中]`、
  `[自动选择数据中心：<DC>]`、`[官方详细测试：数据中心 <DC>]`、`[官方测速]`、
  `[官方导出与上传]`；非标 `[非标扫描：加载输入与位置数据]`、`[非标扫描：解析域名]`、
  `[非标扫描：扫描中]`、`[非标链路复验]`、`[非标测速]`、`[非标导出与上传]`；精简
  `[IPv4 地址库精简：加载地址库]`、`[IPv4 地址库精简：第 N 轮精简]`。例如
  `[非标扫描：解析域名] done/total (pct)`（实际输出带 `%` 号，如
  `[非标扫描：解析域名] 1/2 (50%)`）。
- 精简轮次进度：CLI `compact` 先输出 `[IPv4 地址库精简：加载地址库]`，随后仅在
  轮次 `pass` 变化时切换为 `[IPv4 地址库精简：第 N 轮精简]`，同一轮内多次进度回调
  不重复打印阶段行；`reporter.stage` 重置该轮百分比节流。
- 非标菜单输入方式：TTY 交互菜单中每次选择非标「启动」或「启动(自定义参数)」启动
  前都会询问本次输入方式（`1) URL` / `2) 文件` / `3) 混合输入` / `4) 跟随配置`），
  仅作用于本次执行副本、不写盘；URL/文件/混合覆盖对应字段并清空另外两项，跟随
  配置保留 Mixed/File/SourceURL 三来源（最终由 `loadNSBInputs` 按
  Mixed→File→SourceURL 合并），三者全空或空输入会提示并回到选择；官方启动不询问。
- 非标混合输入：逐行识别文件/URL/路径/IP 端点；URL 行先校验主机与端口合法性，
  根路径目标保持严格扫描主机校验（需完整域名或 IP，IPv6 按 netip canonical 归一，
  展开/前导零/大写形式均视为合法），非根路径下载源允许合法可解析主机（含带
  zone ID 的 IPv6 与 localhost/myserver 等单标签内网主机，仍拒绝非 IP 主机中的
  逗号/空白/控制字符/下划线/百分号等非法形式），非法时回退按字段解析提取合法 `host:port`（如首列为 URL 的多列 CSV），
  仍无端点则跳过该行而不中断整次加载；端口后紧跟 `.` 或数字不视为合法 host:port
  （避免把 IPv4 首段误当端口）；单列根路径 URL 仍作扫描目标，非根路径触发下载
  （下载源主机按上述规则校验），显式下载失败仍返回错误。
- 地区/代理环境探测：`official`、`nsb`、`cli run` 执行前经管理面代理探测网络地区
  标签（CF trace，最多 3 次、7s 超时）；`compact`、`remote` 不探测。
  TTY 下检测到代理/VPN 环境会要求输入 `y` 继续（默认 `n`）；非 TTY 无输入同样
  取消。确认跳过用 `--skip-geo` 或 `runtime.skipGeo=true`。`web` 与 `--help` /
  `--version` 不触发检测。无人值守必须加 `--skip-geo`。
- 结果筛选与导出：支持 IPv4/IPv6、合格状态、延迟/丢包/网速、行区间与自定义字段，
  输出 CSV / TXT；前端预览与后端导出语义一致；「筛选排序」支持丢包率/延迟/网速
  三级优先级，同时影响展示、导出、复制与上传顺序。
- 结果表展示（Web）：官方详细测试表与非标结果表按测速合格/不合格显示整行淡色蒙版
  （`--cf-row-qualified-mask` / `--cf-row-unqualified-mask` 直接绘制在 `td` 背景层、
  位于内容下方，适配明暗主题；暗色调低蒙版透明度并收敛 `--cf-danger-soft`，使文字、
  IP 主色链接与官方成功/危险徽标在明暗主题均 ≥4.5:1；未测速行无蒙版，不新增文字徽标）；
  IP 单元格默认隐藏 `ⓘ` ippure 详情链接与非标条件 `ⓗ` 来源域名标记（默认仅透明隐藏，
  始终保留 24px 宽 + 4px 间距的布局位，避免 hover/focus/触屏交互时列宽与后续列抖动；
  hover/focus-within/focus-visible 或长按等原生交互仅切换透明度/命中/颜色显示，不改变
  宽度与布局、不常驻；`web/e2e/results-markers.spec.ts` 覆盖交互、点击隔离、hover/focus
  主色与弱化标记对比度、列宽稳定（1280/触屏 390）与 1280 无溢出）；扫描/详细测试/非标/
  精简四张结果表点击 IP 均复制 `ip:port`（IPv6 为 `[ip]:port`）。
- 远端上传：GitHub 与 EdgeTunnel，可配置分支/路径/提交信息/上传模式；GitHub
  token 支持独立凭据文件。版本检查经管理面代理、带超时、错误脱敏。

## 5. Web 服务与登录认证

```bash
# 默认仅监听回环 127.0.0.1:13335，未启用认证
cfdata web --config /opt/cfdata/cfdata-config.json

# 启用登录认证（--user 与 --password 同时非空才生效）
cfdata web --addr 0.0.0.0:13335 --user admin --password 'change-me' \
  --session 720 --config /opt/cfdata/cfdata-config.json
```

- 默认监听地址为 `127.0.0.1:13335`（仅回环）。
- `--user` / `--password`：同时非空才启用认证；密码仅内存比较，不落盘、不打印。
- `--session`：登录会话有效期（分钟，默认 720，`<=0` 回退 720）。
- 监听非回环地址且未启用认证时仅打印安全告警，仍继续运行；生产环境建议仅在回环
  监听并由反向代理终止 TLS，或务必启用认证。
- 启用认证后所有页面、`/ws` 与 `/logs/debug` 均需登录；`/auth/login`、
  `/auth/logout`、`/favicon.svg`、`/favicon.ico`、`/apple-touch-icon.png` 豁免。
  会话存于内存，进程重启失效。
- `/auth/logout` 仅接受 `POST`：成功删除会话、清除 Cookie 并 302 `/auth/login`；
  `GET`/`HEAD`/`PUT`/`DELETE` 等其它方法返回 `405 Method Not Allowed` 且带
  `Allow: POST`，不删除会话、不下发清除 Cookie、不重定向（防跨站强制登出）。
  前端当前没有登出 UI/调用。
- `POST /auth/login` 按 `r.RemoteAddr` 的主机部分（去端口）对凭据失败限速：每 IP
  每 1 分钟最多 5 次失败。先解析请求体（`400` 格式错误不计数），再在单个 `limitMu`
  临界区内原子完成“限速检查 + 失败名额预占/记录”，消除先检查后记录的 TOCTOU：并发
  错误凭据请求中最多 5 个进入凭据校验并返回 `401`，其余立即返回
  `429 Too Many Requests`；限速窗口内不校验凭据、不创建或清除会话。JSON 限速返回
  `{"status":"error","message":"登录尝试过于频繁，请稍后再试"}`；表单限速返回
  `429` 状态码 + 带 `role="alert"` 专用限速提示（含重试秒数、与 `?error=1` 的
  “用户名或密码错误”机制不同）的登录页 HTML，不是 `302` 丢状态码或裸文本；两者均带
  `Retry-After` 与 `Cache-Control: no-store`，且不创建会话/不设 Cookie。登录成功清零
  该 IP 计数（含本次预占名额），未满阈值的合法登录不会被误挡；窗口到期自动恢复；
  失败记录上限 4096，满时先清扫过期记录，仍满则淘汰窗口最早一条；认证未启用时不受限。
  不信任 `X-Forwarded-For` 等可伪造头（避免客户端轮换头部绕过）；部署在反向代理后各
  客户端共享代理 IP 限速额度，属已知取舍。
- 反向代理需透传 WebSocket Upgrade（`/ws`）并适当放宽读超时；保持同源或正确设置
  `Host` / `X-Forwarded-Proto`，避免认证 Cookie 与 WS 握手异常（登录限速仍按
  `RemoteAddr`，不采信 `X-Forwarded-For`）。
- 「上次结果」（`result/last_query` / `result/last`）内存优先、磁盘 CSV 回退：仅当该模式
  内存结果为空时，按当前配置 `output.export.file` 读取 `<file>-scan.csv`/`<file>-test.csv`
  （官方）或 `<file>-nsb.csv`（非标），相对路径落在运行基准目录（Android 为 `filesDir`）。
  内存有结果时不读取、不合并磁盘；回退只读文件、不写盘、不改内存。仅接受普通文件
  （目录/FIFO/设备等特殊文件直接拒绝，避免阻塞或 /dev/zero 无界读取），通过
  `os.Stat` 先判普通文件，Unix 以 `O_NONBLOCK` 打开避免 Stat→Open 间路径被换成 FIFO
  时阻塞，Open 后 `fstat` 复核并缩小该窗口；按 64 MiB +1 字节有界读取，超限视为不可用。
  仅表头/空/坏 CSV/表头不匹配或无有效数据行视为不可用（`available=false` 且省略 CSV）。

### 5.1 启动输出

监听地址绑定成功后，程序向 stdout 输出（无时间戳，绑定失败不打印成功横幅）：

1. 空行、Unicode 块字符（`▀▄█`）拼出的 `CFData-WEB` 大标题（按终端列宽自适应：
   宽度未知或足够宽显示 5 行块字，窄终端回退单行 `CFData-WEB`；块字各行按 rune
   等宽且无尾随空格）、`by:GitHub/PoemMisty`、空行（默认绿色加粗 ANSI，逐行着色，
   尊重 `runtime.noColor`；CLI 主菜单标题同样默认绿色加粗，作者/版本行保持默认色，
   `--no-color` 可覆盖配置）；
2. `CFData-WEB 版本: <version>`；
3. 配置摘要：认证状态（用户名与会话分钟数，未启用显示未启用）、测速网址（官方与
   非标）、地区验证（跳过/启用）、当前 DNS（空则显示内置默认）、调试模式/等级/
   日志实际路径（与运行期接线器一致）、配置路径与 `schema`/`mode`、管理面代理是否已配置；
4. `服务启动于 http://<addr>` 与 `服务启动成功，复制 http://<addr> 到浏览器打开`。

摘要不输出密码、token、代理 userinfo 等敏感信息。展示地址时，空 host、
`0.0.0.0` 与 `::` 映射为 `localhost`，IPv6 使用方括号与端口（`net.JoinHostPort`），
其余非法地址原样展示。

### 5.2 前端进度保留与测速结束清空

- 进度保留与叠加（G1-15）：`web/src/stores/progress.ts` 在 Pinia 内存中保留官方最近
  扫描基准/`testCount`/测速统计与非标扫描/测速统计，纯函数 `web/src/lib/progress.ts`
  合成展示快照；进度条继续提供 `role=progressbar` 与 aria 数值/文本。官方详细测试
  （标签 `官方详细测试`）更新 `testCount` 并保留扫描基准；测速以当前测速进度为主，
  叠加保留的扫描/测试统计；非标测速同样叠加保留扫描基准。测速进行中的归属展示/记录
  与结束清空共用 `resolveSpeedOwner(snapshot, results.speedOwner)`：合法
  `params.section`（`official`/`nsb`）优先，缺失或非法回退 `results.speedOwner`，仍无
  则默认官方；`speedOwner=null` 或 `params.section` 与当前页归属冲突时，官方/非标进度
  显示、保留统计写入与结束处理结果保持一致。非标链路复验仅在运行中渲染
  独立 `NsbProgress`（`data-progress-kind="reallink"`、标签 `链路复验进度`），运行期间
  隐藏主线扫描/测速卡片，保留/剔除统计显示 `—`；成功、失败、主动停止或异常结束后复验
  卡片消失并恢复主线卡片（仍保留扫描基准并叠加后续测试/测速统计）。完整性守卫失败
  （`replaceNsbWithReallink` 返回 false）不替换原表，结果区仅提示“复验结果未应用、已保留
  原结果”语义。链路复验并发固定为 `reallink.DefaultThreads`（10，CLI 与 WS 同源；
  前端 `buildReallinkOverride` 不再覆盖 `threads`，后端忽略该基底字段）；探针 429 归类
  `rate_limited`，单次退避 1s 继续，连续 3 次提前停止且不应用部分结果/不替换状态与
  CSV/不广播 `reallink/result`，写固定 warn/error 日志与 `phase='链路复验失败'` 快照
  （含保留/剔除/限流次数与安全原因计数摘要）；前端优先展示脱敏后的 `snapshot.message`
  （空则回退固定失败文案），完成后的原因摘要也经日志与快照可见。**CLI 与 WS 有意差异**：
  CLI 自动复验触发限流即返回固定安全错误（含 429、限流次数与“未复验项未处理”含义，
  不含原始 detail）并中止后续测速/导出、不应用部分 Kept；未复验项不会静默丢弃（显式
  非零失败）；WS 则保留原结果与 CSV 未应用新结果（前端提示“复验结果未应用、已保留原
  结果”）。CLI 批量测速触发连续 429 同样输出固定中文限流提示（“检测到触发速率限制，
  请稍后重试或更换网络环境”），成功/失败语义不变。状态为 Pinia 内存态：同一页面会话内
  离页再进仍保留，刷新/整页重载清空；新扫描、清空结果或恢复上次结果按对应页面重置。
  成功恢复「上次结果」会丢弃旧测试/测速叠加与旧复验卡片/已应用标记，并按恢复的扫描/
  测试/非标行重建非零进度基准。
- 测速结束与清空（G1-14，2026-12-18 语义更新）：测速结束由 `main.ts` 安装的全局常驻
  调度器 `installSpeedEndedDispatcher` 监听 `task.lastEnded`（`flush='sync'`）调用
  `handleSpeedLifecycleEnd`，不依赖页面路由挂载，切换至 `/settings`、`/logs` 等路由时
  仍执行处理与提示；归属与进行中进度共用 `resolveSpeedOwner`：优先取快照
  `params.section`（合法值 `official`/`nsb`），缺失或非法时回退
  `results.speedOwner`，仍无则按官方处理，因此外部/跨页面结束事件以任务
  分节为准；`task` store 以 `startedAt|outcome` 对 `speed/complete` 与 `task/ended`
  去重，仅触发一次。
  - `outcome='stopped'`：仅提示“任务已停止”，不清空结果、不展示失败提示。
  - 非 `complete`（panic 等异常）：不清空结果，toast 仅展示经 `redactProxyUserinfo`
    脱敏后的普通异常原因（无原因回退“任务异常结束”），不再宣称“前端结果已清空”。
  - `rateLimited=true`：不清空结果，仅展示一条 info 的 V1 限流文案
    “检测到触发速率限制，请稍后重试或更换网络环境”，不叠加完成/清空提示。
  - 任务级失败（`complete` 且 `phase='测速失败'`）：不清空结果，错误 toast 展示
    `snapshot.message`（空则回退“测速失败”）。
  - **仅一键测速全部目标实测失败才清空**：条件为
    `snapshot.params.kind==='all'`、`outcome='complete'`、非 `rateLimited`、
    `phase!=='测速失败'`、`speedTotal>0`、`speedSuccess===0`、
    `speedFailed>=speedTotal`（不再使用 `speedQualified===0`）。单点（`kind='single'`）、
    继续测速（`kind='continue'`）、数据中心测速（`kind='dc'`）、缺失 `kind` 以及任何
    有成功记录（即使未达阈值）都不清空。命中时调用 `results.clearResultRows(owner)`
    只清对应页前端结果行、`progress.markSpeedFailure(owner)` 置结果区持久提示，并只发
    一条 error toast：`SPEED_CLEARED_TOAST_TEXT`
    “一键测速全部失败，已清空前端结果，可使用“上次结果”恢复”；
    结果区提示条文案 `SPEED_CLEARED_BANNER_TEXT`
    “最近一次一键测速全部失败，当前前端结果已清空，可使用“上次结果”恢复”。
  - 完成但 `speedSuccess===0 && speedFailed>0`（非一键全失败路径，如单点/继续/DC）：
    不清空，错误 toast 展示 `snapshot.message`（空则“测速失败”）。
  - 其余正常完成：展示“官方测速完成/非标测速完成”成功 toast。

  清空只针对对应页面：官方清 `officialTest`+`officialSpeed`，保留
  `officialScan`/`compact`/排序与模式记录/最近 CSV 元数据；非标清
  `nsb`+`nsbSpeed`+残留 `reallink`，保留官方集合与 CSV 元数据；不发送 `task.clear`、
  不改后端结果。结果区渲染可关闭的 `UiNoticeBanner`（`role=status`，浅色警告对比度实测
  4.53:1 满足 WCAG AA），结果为空时也可见；关闭后经 `nextTick` 聚焦结果区容器
  （`role=region`、`tabindex=-1`）而非 `body`。
  限流提前停止：官方批量测速后端收到 `RateLimited=true` 时在最终快照/`speed/complete`/
  `task/ended` 透传 `rateLimited: true` 并写 warn `system/log`，最终快照 `message` 追加
  V1 文案但 phase 保持“测速完成”；前端检测到 `payload.rateLimited === true` 时仅展示
  限流 info toast，不清空也不叠加完成提示。
  成功恢复「上次结果」、开始新扫描/测试/测速、清空结果或手动关闭均会收起提示条；浏览器
  回归覆盖官方/非标切换路由失败与停止、恢复→测速基准以及 320/390/1280 明暗布局。

### 5.3 非标启动长加载等待与失败反馈（G1-12）

- 后端 `nsb/start` 在读循环内只做解码/合并/校验与廉价 busy 判定，输入加载/域名解析在
  连接级 ctx 派生 `nsbInputTimeout=30s` 的 goroutine 中完成；启动任务后改用
  `context.Background()` 父 ctx（断线不取消）。启动前失败统一经 `notifyStartFailed`
  写既有 `system/log`（固定安全文案）并广播无 `id` 的 `nsb/start_failed`
  （`data={message}`），不修改任务快照/历史/进度/结果/CSV，不返回 `system/error`，
  原始错误仅脱敏写服务端日志。文案映射：解码/合并失败→“非标启动请求无效，请查看服务端
  日志”；校验→“非标参数校验失败，请查看服务端日志”；已有任务/并发 `starting`/
  `ctrl.Start=false`→“已有任务在运行，非标扫描未启动”；加载失败/超时/panic→“非标输入
  加载失败，请查看服务端日志”；空输入/解析后为空→“没有可用的非标输入目标，请检查文件、
  URL 或混合输入”；域名解析失败→“非标目标解析失败，请查看服务端日志”。连接 ctx 已取消
  路径静默。
  `ctrl.Start` 前检查 `loadCtx.Err()`，加载超时后即使异常 seam 返回成功也按失败处理且
  不启动任务。
- 前端 `useOfficialPending({mode:'nsb'})` 将非标 `start` 等待上限设为 35s（超时回退
  “非标输入加载超时，请重试”），官方及其它动作保持 10s“请求超时，请重试”。非标页直接
  订阅 `connection.client` 的 `nsb/start_failed`（客户端替换/卸载时解绑），仅在
  `pending==='start'` 时结算并错误提示经 `sanitizeNSBStartFailure` 校验/trim/
  `redactProxyUserinfo` 脱敏后的文案，空或非法负载回退“非标输入加载失败，请查看服务端
  日志”；事件不进入 `bindRealtime`/task/progress/results store。开始扫描发送成功不再
  提前弹成功 toast，由真实进度/完成或失败事件反馈。
- 测试：Go 单测覆盖全部启动前失败路径、安全文案/不泄露、不启动任务、`starting` 复位与
  连接取消静默；前端单测覆盖 >10s 无误报、进度/结束结算、35s 回退、失败提示+复位重试、
  脱敏/回退与官方 10s 不变；E2E 假后端支持延迟成功/失败，覆盖 >10s 保持 pending 后
  续扫完成及 >10s 失败固定提示/复位重试/无残留进度或超时提示。
- 加载圆环无障碍：loading 期间按钮禁用但不再叠加 `opacity:0.6`（保持 `opacity:1`），
  避免把圆环与按钮背景一起合成到页面背景；`tokens.css` 新增 `--cf-spinner-arc`/
  `--cf-spinner-track`/`--cf-spinner-track-on-solid`，primary/danger 顶弧分别使用
  `--cf-primary-contrast`/`--cf-danger-contrast`，实心按钮轨道使用高对比令牌。E2E 通过
  实际按钮 DOM 克隆验证 primary/danger/secondary/ghost/默认 spinner 的解析后
  `borderTopColor`/`borderRightColor` 对按钮背景在明暗主题下均 ≥3:1（浅色实测最低
  3.87:1、深色最低 3.95:1；danger 浅色 7.50/4.61、深色 7.30/4.50），并断言非 loading
  disabled 仍保持 `opacity:0.6` 且无 spinner。切换主题后先结构性等待有限时长 CSS
  过渡/动画全部结束（强制样式刷新并排除无限 spinner 旋转），再用 `expect.poll` 要求
  连续两次采样（间隔 150ms）均达标并取最后一次稳定采样断言；最终低对比度回归会持续
  不达标直至轮询超时失败。

### 5.4 前端布局、控件宽度与移动端 Header 基线

- **全站控件宽度统一（T14）**：结果表筛选容器（非标 `NsbResultsTable`、官方扫描
  `ScanResultsTable`、官方详细测试 `TestResultsTable` 两个 filter-group）由
  `flex-wrap` 改为 `display:grid; grid-template-columns: repeat(auto-fill,
  minmax(min(220px,100%), 1fr))`，单项仅 `min-width:0`（去掉 flex/max-width 差异），
  `≤560px` 单列全宽；设置页 `.settings-grid` 由 `auto-fit` 改 `auto-fill`
  （`minmax(min(260px,100%),1fr)`），子项 `min-width:0`，`≤560px` 单列；排序弹窗
  `ResultSortModal` 三个原生下拉固定 `width:10rem`（保持 40px 高与
  `--cf-border-control` 对比度 ≥3:1）；日志页 `LogsView` 窄屏（`≤560px`）筛选下拉
  整行铺满。特例保留：链路复验/测速网址 `↺` 按钮 40px、开关/颜色等非输入控件。
- **移动端 Header 基线（T18 已回退，2026-12-17 用户反馈）+ 415–510px 防重叠修复**：
  T18 曾将菜单按钮、主题三段与连接徽标放大为 40×40 触控目标并压缩 `≤414px` 间距与
  品牌标题字号；用户反馈原版界面大小与触摸体验已足够、主题切换放大后喧宾夺主，已完整
  回退 `App.vue` 至 T18 前基线：`.theme-switch__option` 高 `28px`、原 padding/字号/
  圆角/间距，`≤414px` 切换为窄屏短文案（浅/系统/深，`auto` 显示“系统”）；菜单按钮
  36×36（`≤414px` 32×32），连接徽标按基线尺寸；Header 间距与品牌标题层级恢复基线
  （`≤414px` 品牌标题 `--cf-text-md` 15px，`≤360` 仅保留品牌图形），Header 高 65px
  （64px 最小高度 + 1px 底边框），320–414 单行无横向溢出；桌面布局不变。另追加
  `415–510px` 紧凑规则（沿用窄屏短文案/间距/15px 标题/32px 菜单与图标，不改变 `≤414`
  基线），并在 `.brand` 右侧预留 23px 给升级提醒；升级图标右移到标题文字区域外，
  `::after` 采用不对称外扩形成 41×41 命中区（左缘位于标题右缘外 1px、右缘距
  `.theme-switch` ≥1px），保证该区间品牌标题与主题切换间距 ≥8px、视觉盒与命中区不覆盖
  标题字形或主题切换；`383–400px` 与 `511–525px` 水平余量不足 41px 时，命中区分别收窄为
  24×41 与 25×41（仍 ≥24×24）；`361–382px` 标题可见但水平余量不足 24px，更新图标上移到
  标题行上方（视觉盒 y 约 6–21px，不覆盖标题行盒/字形）并采用 30×24 垂直命中区
  （左扩 15px、上 6px、下 3px，覆盖 y 0–24px），右缘不超过品牌右缘、不触及主题切换；
  为保持 24px 高度且不把命中区移出视口，命中区底缘与标题行盒顶缘（y=23px）重叠 1px，
  该重叠不覆盖标题字形，标题右端/右下/右上/中心仍命中首页链接。
- **自动化**：`web/e2e/mobile-layout.spec.ts` 覆盖
  320/360/390/414/415/430/480/500/768/1024/1280 宽度，断言无横向溢出、Header 单行
  65px、415–510 品牌/主题间距与更新提醒不重叠、320–414 基线（15px/28px/≤360 隐藏文字）
  以及抽屉/焦点/明暗布局；更新提醒专项按宽度生成用例，覆盖
  320/360/361/370/375/382/383/390/400/401/405/410/413/414/415/430/480/500/501/505/506/
  507/508/510/511/515/520/525/526/768/1024/1280 的明暗两轮，断言无横向溢出、Header 65px、
  命中区 ≥24×24、命中区与主题切换严格正间距 ≥1px、视觉盒不覆盖主题切换、`::after`
  computed inset 与断点一致、≤414 基线（15px/28px）、≤360 隐藏品牌文字但提醒仍可见且
  不覆盖主题切换、标题右端/右下/右上/中心命中 `.brand` 首页链接而非更新提醒、图标中心
  命中自身，并在 361–382px 断言命中区仅与标题行盒顶缘重叠 ≤1px 且视觉盒位于标题行
  上方；不含 40×40 可见触控尺寸。

### 5.5 官方端口、测速类型、TLS 覆盖与自动选源

- **官方端口（13 个）**：`internal/config/official_ports.go` 是唯一来源，HTTPS 为
  `443, 2053, 2083, 2087, 2096, 8443`，HTTP 为 `80, 8080, 8880, 2052, 2082, 2086,
  2095`；提供 `IsOfficialPort`/`OfficialPortsText` 等只读 API。`config.Validate`
  （配置保存与 WS 官方入口覆盖校验）、CLI `official --port` 帮助与交互菜单均使用该
  集合；前端 `web/src/lib/official.ts` 同步同一集合与校验文案
  （`官方端口仅支持 …，实际为 <port>`）。官方页与设置页的测试端口为 `UiSelect`
  下拉（`data-path="official.port"`，首项 `443 (HTTPS，默认)`）；不匹配的
  历史/非法 `official.port` 由禁用兜底项“不支持的端口 <值>”保留并展示原值。
  历史结果表格中的任意端口仍可测速，不做过滤。
- **批量测速类型 `kind`**：`speed/batch` 新增可选 `kind`
  （`"all"|"continue"|"dc"`，空串按 `"all"`）；非法值写固定 warn 日志
  “测速类型非法，测速未启动”且不启动任务。合法 `kind` 写入快照 `params.kind`；
  `speed/start` 固定写 `params.kind="single"`。前端官方 `useOfficialSpeed` 映射
  一键→`all`、继续→`continue`、数据中心→`dc`；非标 `useNsbSpeed` 映射一键→`all`、
  继续→`continue`。
- **逐目标 TLS 覆盖**：`speed/start`/`speed/batch` 增加可选 `tls?: boolean`，`speed.Item`
  增加 `TLS *bool`（`measureOptions` 优先 `item.TLS`）。官方忽略请求 `tls`，逐目标按
  端口经 `netx.IsTLSPort` 判定 fallback scheme（支持同批次混合 HTTPS/HTTP 端口）；
  非标使用请求 `tls`，未传回退 `nsb.tls`。URL 显式 scheme 优先，裸地址与内置地址使用
  fallback scheme。WS 为每个批量目标写入非 nil `TLS`；CLI 批量不传覆盖，保持既有
  行为。前端非标单点与批量 payload 携带 `tls: form.tls`（未保存编辑立即生效），官方
  不携带 `tls`。
- **自动测速源**：内置默认优先 OKL（`speed.okl.abrdns.com`），已测不可用回退 CF 默认源
  `speed.cloudflare.com/__down?bytes=99999999`；两者均不可用回退默认源。`NewSelector`/
  未 `Prepare`/`Resolve`/`ResolveURL` 对 nil/空/auto 均回退 OKL；`speed/url_status`
  展示顺序与前端预设顺序保持 CF 在前、内置在后。
- **配置页保存校验与焦点**：`web/src/lib/configValidation.ts` 镜像 `nsb.mixed` 的
  8 MiB UTF-8 字节上限；设置页非标分页的混合输入文本域置于 `data-path="nsb.mixed"`
  容器并绑定字段错误，`UiTextarea` 渲染 `aria-invalid`/`aria-describedby` 与内联错误
  文案。保存失败阻止 `config/save`，切到首个错误 tab 并在 `nextTick` 后按 `data-path`
  （或首个 `aria-invalid`）聚焦无效控件；超限时焦点落到该 textarea。单测见
  `UiTextarea.test.ts`、`NsbSettings.test.ts`、`SettingsView.test.ts`，E2E 见
  `e2e/settings.spec.ts`（假后端在浏览器内下发 8 MiB+1 字符）。

## 6. 部署（cron-only）

部署仅提供 cron 定时任务方式，不再提供常驻服务或系统服务模板，也不要求系统级
配置目录。所有运行文件收敛在可执行文件所在目录（见 §3.1 运行基准目录）。
Docker 镜像（默认运行 `cfdata web`，非 cron 形态）的构建、端口、卷与 GHCR 发布见 §8.1。

```bash
sudo install -d -m 0755 /opt/cfdata
sudo install -m 0755 ./cfdata /opt/cfdata/cfdata
sudo install -m 0640 ./cfdata-config.json /opt/cfdata/cfdata-config.json
```

以 `/etc/cron.d/cfdata` 为例（第二列为运行账户，按实际替换；无需创建系统用户）：

```cron
SHELL=/bin/sh
PATH=/usr/local/bin:/usr/bin:/bin

0 4 * * * cfdata /opt/cfdata/cfdata cli run --skip-geo --config /opt/cfdata/cfdata-config.json >> /opt/cfdata/cfdata-cli.log 2>&1
```

- 配置文件需包含合法的 `"schema": 2` 与 `mode`（`official` / `nsb`），可先经
  `cfdata cli` 菜单或 Web 配置页保存；`cli run` 不使用 `--mode`。
- 无人值守必须加 `--skip-geo`（或 `runtime.skipGeo=true`），避免非 TTY 地区/代理
  确认默认取消导致任务非零退出。
- 首次读取 v1 配置需在 `<config>.bak` 生成备份，配置目录必须对运行账户可写。
- 缓存、导出、调试日志与 `cache clear` 均按基准目录解析；cron cwd 不影响默认文件
  位置，日志重定向仍建议使用绝对路径。建议为日志配置 logrotate。
- 凭据文件仅对运行账户可读，权限建议 `0640`。

## 7. 移动端发布

### 7.1 Android

- 方案：把 Go 后端交叉编译成普通可执行 ELF 并命名为 `libcfdata.so`，放入
  `app/src/main/jniLibs/arm64-v8a/`，由 Java `WebView` 壳 `ProcessBuilder` 启动；
  `CGO_ENABLED=0` 即可，无需 cgo/NDK。
- 壳启动参数：`-addr 127.0.0.1:13335 -config <filesDir>/cfdata-config.json`；
  壳把 `ProcessBuilder.directory(getFilesDir())`，并将 `HOME` / `TMPDIR` 指向
  `getFilesDir()`，进程 cwd 即运行基准目录；轮询 `/favicon.svg` 判断就绪。
- APK 不打包仓库 `assets/`；首次离线启动官方扫描不可用（与 v1 一致），下载结果
  缓存到应用私有 `filesDir`，后续可复用。
- 主题跟随应用配置：`AppTheme` 在 `values/styles.xml` 为浅色父主题
  （`Theme.Material.Light.NoActionBar`）、`values-night/themes.xml` 为深色父主题
  （`Theme.Material.NoActionBar`，作系统层兜底）；应用内主题模式 `light`/`dark`/`auto`
  经 `CFDataAndroid.setThemeMode(mode)` 持久化到原生 `SharedPreferences`
  （`cfdata_native/theme_mode`，缺失/非法回退 `auto`）。启动与系统配置变化时按
  `resolveDarkMode()` 解析实际深浅色（`light`/`dark` 强制跨启动保持，`auto` 跟随
  系统），用于启动遮罩、状态栏/导航栏（API 26+ 同步 `LIGHT_STATUS_BAR`/
  `LIGHT_NAVIGATION_BAR`，浅色导航栏图标切深色）、根视图/WebView 背景与启动失败
  标题危险色。Manifest `configChanges` 保留 `uiMode`，`onConfigurationChanged`
  不重建 Activity、不重启内置后端。原生仍以 `systemIsDarkMode()` 经
  `cfdata:native-theme` 向 Web 派发系统深浅色驱动前端 `auto`（`isDarkMode()` 亦保持
  系统语义）；前端同时监听 `prefers-color-scheme` 与原生事件，每次 apply 同步
  `setThemeMode(mode)` 并按实际主题回写 `setDarkModeStatusBar`，避免系统变更覆盖
  强制主题配色。原生壳背景与前端 `--cf-bg` 令牌统一。无法本地验证的 Android
  SDK/模拟器行为以 CI 构建与人工设备验证为准。
- WebView 只放行后端精确源（回环主机且端口 13335）；前端 Blob 导出经 `CFDataAndroid`
  桥分片写入缓存临时文件再复制到 SAF 目标（单次上限 64 MiB）。
- 发布：`release.yml` 的 `android-apk` job 用 Java 17、Android SDK 35、Gradle
  8.10.2 构建签名 APK；4 个 Secrets（`ANDROID_KEYSTORE_BASE64`、
  `ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASSWORD`）缺失
  时明确失败。产物为 `cfdata-android-arm64.apk` + `.sha256`。
- 本地冒烟：`CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build ./...`；APK 主要在
  CI 构建。

### 7.2 iOS 后端与 Go 补丁工具

Go 在无 cgo/Xcode 时无法直接以 iOS 为目标，流程为：交叉编译 `darwin/arm64`
Mach-O → 用 Go 工具 `internal/iosmacho` / `cmd/ios-patch` 改写 → 校验：

1. `LC_BUILD_VERSION.platform` 由 macOS(1) 改为 iOS(2)；
2. `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` 中带 `Versions/A|C` 的 framework 路径
   改写为 iOS 路径（仅允许等长或变短，原地补 NUL，不改变布局）；
3. 解析 ad-hoc `CodeDirectory`，用 SHA-256 重算全部 code slot 哈希并写回；仅支持
   64 位小端 arm64 可执行 Mach-O（magic `0xFEEDFACF`）、SHA-256、4KiB 页与
   ad-hoc/linker 签名，拒绝真实分发签名。

工具无第三方依赖，CLI 用法：

```bash
go build -o /tmp/ios-patch ./cmd/ios-patch
/tmp/ios-patch <src> <dst>               # 补丁：同目录临时文件 → verify → 原子 rename，保留权限，失败清理
/tmp/ios-patch --verify-only <file>      # 只读校验
```

退出码：0 成功，1 执行/校验失败，2 参数用法错误。`Verify` 断言 `platform==2`、
dylib 无残留 `/Versions/`、存在 `LC_CODE_SIGNATURE` 且全部 code slot 哈希匹配；
对未知 `/System/Library/Frameworks/` 或 `/usr/lib/` 路径打印警告。补丁失败（含
校验失败/重命名失败）会清理临时文件并保持原目标不变。

CI/Release 接入：

- `ci.yml` 的 `build-test` 在 darwin/arm64 交叉编译后构建并调用 `cmd/ios-patch`
  补丁 + `--verify-only`，并反向断言未补丁 darwin 产物校验失败。
- `release.yml` 的 `ios-backend` job 构建 darwin/arm64 后端，调用 `cmd/ios-patch`
  生成 `cfdata-ios-arm64` + `.sha256`，上传 artifact。

> `cfdata-ios-arm64` 只是带 ad-hoc 重签名的 patched 后端，**不能直接安装到 iOS
> 运行**；真机需要完整壳/IPA，并用 `ldid -S<entitlements.plist>` 以
> `platform-application`、`com.apple.private.security.no-sandbox`、
> `com.apple.private.security.storage.AppDataContainers`、`get-task-allow` 重签。
> 本阶段不含 ObjC 壳/IPA/分发签名/真机验证。

iOS 上运行该 patched 二进制时，非 Android 运行基准目录为可执行文件所在目录：
壳应把二进制放入应用可写容器并确保所需 `assets/` 可用，或显式传入绝对
`--config`/数据路径；壳仍建议将 cwd / `HOME` / `TMPDIR` 指向可写容器。

## 8. 构建与发布

```bash
# 1. 下载内嵌根证书包（不入库；缺失时 go:embed 直接失败）
./scripts/fetch-ca.sh --force

# 2. 前端构建产物（internal/webui/dist）
#    构建顺序：vue-tsc 类型检查 → scripts/clean-dist.mjs 清理旧 hash 资源与
#    index.html → vite build；typecheck 失败不会先删除旧 dist，保留可回退产物
(cd web && npm ci && npm run build)

# 3. 后端构建
CGO_ENABLED=0 /usr/local/go/bin/go build ./...
CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -ldflags="-s -w" -o cfdata ./cmd/cfdata

# 4. 单平台发布构建（注入版本，产物默认 cfdata）
VERSION=2.0.0 ./scripts/build-release.sh
./scripts/build-release.sh 2.0.0

# 5. 6 目标桌面发布构建（dist/，v1 同名产物 + 每文件 .sha256 + SHA256SUMS）
VERSION=v2.0.0 ./scripts/build-release.sh --all
OUTPUT_DIR=/tmp/cfdata-dist ./scripts/build-release.sh --all 2.0.0
```

`scripts/build-release.sh` 行为：

- 版本按原样注入 `-X main.version`（tag `v2.0.0` 注入 `v2.0.0`），单平台与
  `--all` 一致；`GO` 可覆盖 Go 命令。
- `OUTPUT` 覆盖单平台产物名（默认 `cfdata`，不得以 `/` 结尾，否则 exit 2）；
  `OUTPUT_DIR` 覆盖 `--all` 输出目录（默认 `dist`，显式空串报错）。
- 所有目标先写同目录临时文件，成功后原子替换；失败/中断自动清理；`--all`
  构建前清理已知产物与遗留 `*.tmp.*`。
- 构建前校验内嵌根证书包与 `internal/webui/dist/index.html`，缺失时中文报错退出。
- `--all` 目标：`linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、
  `windows/amd64`、`windows/arm64`，均 `CGO_ENABLED=0`、`-trimpath`、
  `-ldflags "-s -w -X main.version=<版本>"`。
- 前端旧产物清理：`npm run build` 顺序为 `vue-tsc --noEmit && node scripts/clean-dist.mjs && vite build`，
  类型检查通过后才执行 `node scripts/clean-dist.mjs`，删除
  `internal/webui/dist/assets` 与 `index.html`，保留 `dist/.gitkeep`（`go:embed` 依赖
  目录非空）及 public 静态文件（favicon 等随后重新拷贝）；`web/vite.config.ts` 的
  `emptyOutDir: false` 仅用于保护 `dist/.gitkeep`。每次构建只保留当前 hash 资源，避免
  陈旧文件累积增大嵌入体积或被客户端访问。若 `vue-tsc` 失败，清理步骤不会执行，旧
  `dist` 产物保留可回退，修复后重新构建即可。

GitHub Release：推送 `v*` tag 或手动触发 `Release` 工作流（输入 `version`，
默认 `v2.0.0`；可选 `prerelease`）。发布前先过独立 `lint` job（runner 预装
shellcheck 检查 `scripts/*.sh docker/*.sh`；固定 actionlint 1.7.12 linux/amd64
二进制并校验 SHA-256）。`release.yml` 顶层权限只读，仅 `release` job 申请
`contents: write`、仅 `docker` job 申请 `packages: write` 与 `actions: write`
（GHA 构建缓存），其余 job 保持 `contents: read`。`android-apk` / `ios-backend`
均 `needs: lint`，`docker` `needs: [lint, android-apk, ios-backend]`，
`release` `needs: [lint, android-apk, ios-backend, docker]`。发布时校验
`SHA256SUMS`、各 `.sha256` 及 Android/iOS 校验和，用 `softprops/action-gh-release`
创建/更新 Release（标题 `CFData-WEB Release <版本>`、`tag_name`=版本、
`target_commitish=github.sha`；版本含 `-` 或勾选 prerelease 时标记预发布），并
同时向 GHCR 推送多架构 Docker 镜像（见 §8.1）。镜像 job 在其它构建 job 成功后、
`release` 创建前推送：若随后 Release 步骤失败，镜像 tag 已存在（可能成为无对应
Release 的孤儿 tag，无自动回滚）。

Release 公告模板（与 v1 对齐，`generate_release_notes: false`）：

- `Resolve version` 后新增 `Get build time`，以 Asia/Shanghai 输出
  `YYYY-MM-DD HH:MM:SS ±ZZZZ` 到 `build_time`。
- `Generate changelog` 使用 `GITHUB_TOKEN` 调 `gh api repos/.../releases` 查找上一个
  非 draft Release（正式版过滤 `prerelease == false`，预发布可选择上一个预发布），
  用 `git log --no-merges --pretty=format:'- %s (%h)' <previous_tag>..<CURRENT_SHA>`
  生成提交列表（空列表提示“本次没有新增提交”），生成 `compare/<prev>...<version>`
  对比链接；未找到可用的上一个 tag 时输出“首次发布，未找到上一个 Release 基准”。
  输出 `PREVIOUS_TAG`/`COMPARE_URL`/`COMPARE_LINK`/`CHANGELOG`（heredoc）供正文使用。
- Release 正文为 V1 风格中文模板：版本发布说明、构建时间/构建方式（GitHub Actions）、
  上一个版本、对比变更、`### 本次变更`、自动构建说明，并声明支持
  macOS / Windows / Linux（ARM64、AMD64）、Android（ARM64 APK）、iOS 后端（ARM64）。
- 正文追加 `### Docker 镜像` 段：镜像地址与版本/latest 规则、`-p 13335:13335`
  与 `-v cfdata-data:/data` 运行示例、非 root 默认命令、端口 `/data` 卷与
  `linux/amd64` + `linux/arm64` 说明、认证覆盖示例，以及“首次推送的 GHCR 包默认为
  Private，需设为 Public 或 `docker login ghcr.io` 认证拉取”的提示。
- 既有资产与校验逻辑不变：桌面 6 目标、`cfdata-android-arm64.apk`、
  `cfdata-ios-arm64` 及各自 `.sha256`/`SHA256SUMS` 仍按原路径校验并上传。
- ci-test 仓库的 `v0.0.4-ci-test` 已按模板回填正文：上一个版本
  `v0.0.3-ci-test`、compare 链接、6 个提交，构建时间 `2026-12-17 02:21:21 +0800`。

一次 Release 包含：桌面 6 目标（`cfdata-{linux,darwin,windows}-{amd64,arm64}[.exe]`）、
`cfdata-android-arm64.apk`、`cfdata-ios-arm64`，以及每个文件的 `.sha256` 和
桌面整体 `SHA256SUMS`；同时在 GHCR 推送 `ghcr.io/poemmisty/cfdata-web:<version>`
（非预发布追加 `latest`，支持 `linux/amd64` 与 `linux/arm64`）。

### 8.1 Docker 镜像与 GHCR 发布

- **基础镜像与可复现性边界**：`Dockerfile` 以 multi-arch manifest list digest
  固定三类基础镜像（`node:24-alpine` 当前受支持 LTS、`golang:1.27.4-alpine` 与
  `alpine:3.25` 最小运行阶段，均为受支持版本，避免 EOL 的 Alpine 3.20 / Node 20
  与依赖 engines 的 `EBADENGINE` 警告）：
  - `node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f`
  - `golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280`
  - `alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e`
  更新基础镜像时执行 `docker buildx imagetools inspect <image:tag>`，取输出顶层
  `Digest`（manifest list digest）替换 `Dockerfile` 顶部 `ARG *_IMAGE` 中的
  `sha256`，再验证 amd64 与 arm64 构建。可复现性边界：digest 固定保证基础镜像层
  可复现、`web/package-lock.json` 与 `go.sum` 锁定依赖版本，但构建期
  `./scripts/fetch-ca.sh --force` 仍会从 `https://curl.se/ca/cacert.pem` 获取上游
  最新 CA（不固定校验和），`npm ci`/`go mod download` 也依赖对应仓库可用性；因此
  相同提交在不同时间构建可能因上游 CA 更新而产生不同二进制。
- **多阶段构建**：`frontend`（`node:24-alpine`）执行 `npm ci && npm run build`
  生成 `internal/webui/dist`；`backend`（`golang:1.27.4-alpine`）在构建平台原生
  运行，**仅声明无默认值的 `ARG TARGETOS`/`ARG TARGETARCH`**（由 BuildKit/buildx
  按目标平台自动注入，禁止写 `=linux`/`=amd64` 默认值，否则
  `--platform linux/arm64` 会误编为 amd64），以 `CGO_ENABLED=0
  GOOS=$TARGETOS GOARCH=$TARGETARCH` 交叉编译 `./cmd/cfdata`，构建前执行
  `./scripts/fetch-ca.sh --force` 获取内嵌 CA，并用
  `-trimpath -buildvcs=false -ldflags "-s -w -X main.version=<版本>"` 注入版本；
  运行阶段为最小 Alpine 3.25 镜像，仅含 `/opt/cfdata/cfdata`、入口脚本与入库种子
  `assets/locations.json`/`assets/ip.csv`，固定非 root 用户 `cfdata`
  （uid/gid 10001），OCI `org.opencontainers.image.*` 标签由 build-args 注入。
- **运行基准目录与 `/data` 卷**：`internal/runtimepath` 在非 Android 平台以可执行
  文件所在目录为运行基准目录，容器入口脚本（`docker/entrypoint.sh`）启动时把
  `/opt/cfdata/cfdata` 原子同步为 `/data/cfdata` 后 `exec /data/cfdata "$@"`，因此
  `cfdata-config.json`、`ips-v4.txt`/`ips-v6.txt`、`locations.json`、
  `GeoLite2-ASN.mmdb`、`assets/`、`cfdata-debug.log` 与导出结果全部落在 `/data`，
  可经 `-v cfdata-data:/data` 持久化；卷不会覆盖镜像内二进制，镜像升级时自动刷新
  `/data/cfdata`，且仅当种子文件缺失时才播种 `assets/locations.json` 与
  `assets/ip.csv`，不覆盖用户已有文件。入口脚本在 `/data` 与 `/data/assets`
  各执行真实写探针（创建并删除临时文件，因 per-mount read-only 下对已存在目录的
  `test -w`/`mkdir -p` 仍可能成功），写失败（只读挂载或宿主机目录属主非 10001）
  时输出明确中文错误并以非零码退出，提示 `chown -R 10001:10001 <宿主机目录>` 与
  `-v <宿主机目录>:/data:rw`；绑定挂载宿主机目录时需保证该目录对 uid/gid 10001
  可写。`assets/GeoLite2-ASN.mmdb` 默认不入镜像，
  可手动放入 `/data/assets/` 或由非标扫描自动下载。
- **端口、默认命令与健康检查**：`CMD ["web", "--addr", "0.0.0.0:13335"]`，容器内
  监听 `0.0.0.0:13335`，`EXPOSE 13335`；宿主机 `-p 13335:13335` 即可从外部访问。
  容器默认未启用登录认证，公网部署应覆盖命令追加 `--user`/`--password`（如
  `docker run ... ghcr.io/poemmisty/cfdata-web:<tag> web --addr 0.0.0.0:13335 --user admin --password 'change-me'`），
  或仅绑定回环端口并由反向代理终止 TLS。镜像内置
  `HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -q -O /dev/null http://127.0.0.1:13335/ || exit 1`
  （Alpine busybox wget；启用认证时根路径 302 会跟随重定向到登录页 200，仍判健康）。
- **`.dockerignore`**：排除 `.git`、`node_modules`、`web/node_modules`、`worker.js`、
  `.wrangler`、`.opencode`、`AGENTS.md`、`web/README.md`、`web/e2e`、本地忽略 docs
  及子目录 README、`internal/webui/dist`（镜像内重建）、`assets/GeoLite2-ASN.mmdb`、
  本地 CA 证书、`ip.txt`、`cfdata-results*`、`*_failures.csv`、
  `*-scan.csv`/`*-test.csv`/`*-official.csv`/`*-nsb.csv` 等运行期产物，保留
  `scripts/fetch-ca.sh`、`assets/locations.json`、`assets/ip.csv`、`web` 构建源文件
  与 `go.mod`/`go.sum`。
- **多架构与 arm64 验证**：本地 `docker build -t cfdata-web:test .` 构建当前架构；
  验证交叉编译后端可执行 `docker buildx build --platform linux/arm64 --target backend
  -o type=local,dest=/tmp/cfdata-arm64 .` 后对产物执行 `file`，应显示
  `ELF 64-bit LSB executable, ARM aarch64`（无需 QEMU 实跑）。release 工作流通过
  `docker/setup-qemu-action` + `docker/setup-buildx-action` +
  `docker/build-push-action` 同时构建并推送 `linux/amd64` 与 `linux/arm64`。
- **GHCR 发布**：`.github/workflows/release.yml` 的独立 `docker` job
  `needs: [lint, android-apk, ios-backend]`（前置构建全部成功后才推送），仅该 job
  申请 `packages: write`、`actions: write`（GHA 缓存）并保留 `contents: read`
  供 checkout，其余 job 与顶层仍为只读；使用 `docker/login-action` 以
  `${{ github.actor }}` + `${{ secrets.GITHUB_TOKEN }}` 登录 `ghcr.io`，镜像名
  `ghcr.io/poemmisty/cfdata-web`。tag 规则与 Release 版本逻辑一致：tag push 使用
  `${{ github.ref_name }}`，`workflow_dispatch` 使用 `${{ inputs.version }}`；
  `Resolve image tags` 额外按 Docker tag 规范校验版本——须以 `[A-Za-z0-9_]` 开头、
  后续仅 `[A-Za-z0-9_.-]`、长度 1-128，拒绝 `.`/`-` 开头与超长并输出明确错误
  （不改变 Release tag 解析行为）；版本含 `-` 或 dispatch 勾选 `prerelease` 时
  视为预发布，仅推送版本 tag，非预发布额外推送 `latest`。构建参数注入 `VERSION`、
  `REVISION`（`github.sha`）与 `SOURCE_URL`，写入 OCI 标签；GHA 缓存使用
  `cache-from: type=gha` 与 `cache-to: type=gha,mode=max,ignore-error=true`（缓存
  导出失败不阻断推送）。推送后执行非致命 `Check GHCR package visibility`：GHCR v2
  即使公开包也会先返回 401 Bearer challenge，故先请求
  `https://ghcr.io/token?service=ghcr.io&scope=repository:poemmisty/cfdata-web:pull`
  获取匿名 pull token，再携带 `Authorization: Bearer <token>`（不输出 token）与
  manifest `Accept` 头请求 manifest；HTTP 200 视为匿名可拉取（Public），
  401/403 或 token 获取/解析失败视为私有/不可匿名拉取，输出 `::warning::` 并写入
  `GITHUB_STEP_SUMMARY` 指引，不阻断 Release。**首次推送的 GHCR package
  默认为 Private**：需在 GitHub package 设置将 `ghcr.io/poemmisty/cfdata-web` 设为
  Public，或使用 `docker login ghcr.io` 认证拉取；`release` job
  `needs: [lint, android-apk, ios-backend, docker]`，在先推送镜像后创建 Release，
  若 Release 步骤失败可能残留无对应 Release 的镜像 tag（无自动回滚）。
- **CI 冒烟**：`.github/workflows/ci.yml` 新增独立 `docker-build` job（只读权限、
  不推送）：`docker build` amd64 镜像后以 `docker run` 启动并轮询
  `http://127.0.0.1:13335/` 冒烟，最后清理容器；`lint` job 的 shellcheck 覆盖
  `scripts/*.sh docker/*.sh`。
- **本地冒烟**：`docker build -t cfdata-web:test .` 后
  `docker run --rm -d -p 13335:13335 -v cfdata-test:/data cfdata-web:test`，访问
  `http://127.0.0.1:13335/` 应返回 200；等待健康检查变为 `healthy`
  （`docker inspect --format '{{.State.Health.Status}}'`），确认非 root/端口/标签
  正确，配置保存、缓存/日志/导出写入 `/data`，删除容器后同卷重启配置保留；以只读
  绑定挂载（含已存在 `assets` 目录）启动应因真实写探针出现 `/data 不可写或为只读
  挂载` 中文错误并非零退出；启用认证参数时 `/` 返回 302、
  `/auth/login` 返回 200 且健康检查仍为 `healthy`。

## 9. 测试与质量门禁

```bash
# 后端（所有编译/测试前先准备证书）
./scripts/fetch-ca.sh
CGO_ENABLED=0 /usr/local/go/bin/go build ./...
CGO_ENABLED=0 /usr/local/go/bin/go vet ./...
/usr/local/go/bin/go test ./...
CGO_ENABLED=1 /usr/local/go/bin/go test -race ./...
gofmt -l .              # 期望无输出

# 跨平台编译
CGO_ENABLED=0 GOOS=android GOARCH=arm64 /usr/local/go/bin/go build ./...
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
  /usr/local/go/bin/go build -o /tmp/cfdata-darwin-arm64 ./cmd/cfdata
CGO_ENABLED=0 /usr/local/go/bin/go build -o /tmp/ios-patch ./cmd/ios-patch
/tmp/ios-patch /tmp/cfdata-darwin-arm64 /tmp/cfdata-ios-arm64
/tmp/ios-patch --verify-only /tmp/cfdata-ios-arm64
if /tmp/ios-patch --verify-only /tmp/cfdata-darwin-arm64; then exit 1; fi

# 前端
cd web
npm ci
npm run typecheck      # src（vue-tsc --noEmit）+ e2e/**/*.ts 与 playwright.config.ts（tsc -p tsconfig.e2e.json --noEmit）
npm run test
npm run build          # 仍为 vue-tsc --noEmit → clean-dist 清理旧资源 → vite build
npm run test:e2e       # Playwright：自动 build + vite preview（默认 4173）

# 仓库卫生与工作流
git diff --check
actionlint         # 或固定版本 actionlint 1.7.12
shellcheck scripts/*.sh docker/*.sh
```

CI 包含 `build-test`（Go build/vet/test、race、前端 typecheck/test/build、Android
与 iOS 交叉编译/补丁冒烟）、独立 `e2e`、独立 `docker-build`（amd64 `docker build`
+ 容器 HTTP 冒烟，不推送）与独立 `lint`（shellcheck `scripts/*.sh docker/*.sh`
+ actionlint）；`ci.yml` 顶层权限只读，并对同一 ref 的旧运行启用 `concurrency`
取消。
- 前端 `npm run typecheck` 同时执行 `vue-tsc --noEmit`（`tsconfig.json` 覆盖 `src`）与
  `tsc -p tsconfig.e2e.json --noEmit`（覆盖 `e2e/**/*.ts` 与 `playwright.config.ts`，
  引入 Playwright 类型但不纳入 `src`，避免与 vue-tsc 冲突）；CI 的 Frontend typecheck
  步骤自动覆盖两者。
  `npm run build` 顺序保持 `vue-tsc --noEmit && node scripts/clean-dist.mjs && vite build`
  不变。
- 函数规模（T15）：9 个 TS 函数/夹具（`useOfficialActions`、`useLastResult`、
  `useOfficialSpeed`、`useNsbActions`、`useResultExportForm`、`useResultUpload`、
  `lib/export` `resolveFields`、`e2e/proxy.spec.ts` `installFakeBackend`、
  `e2e/support/resultVisuals.ts` `collectContrastSamples`）与 Java
  `MainActivity.configureWebView`（拆出 `configureWebViewSettings`/
  `installWebViewClient`/`installDownloadListener`/`installWebChromeClient`）均已拆分
  至 ≤80 行，行为等价；Android 编译由 CI 兜底。

## 10. 常见问题 / 故障排查

- **`go build` 报 `ca-certificates.crt` 缺失**：先执行 `./scripts/fetch-ca.sh`
  （CI/发布使用 `--force`）；检查网络能否访问 `https://curl.se/ca/cacert.pem`。
- **域名解析失败**：所有平台强制使用 `network.dns`（默认 `223.5.5.5,8.8.8.8`）；
  空/空白回退内置默认。自定义 DNS 不可达会直接报错，请检查配置/`--dns` 与网络。
- **TLS/证书错误**：仅信任内嵌根证书包，确认 `./scripts/fetch-ca.sh` 已执行且
  证书包与二进制匹配；不读取系统证书池。
- **配置缺失或不可写**：程序降级为内存默认配置继续启动并记录告警；前端保存返回
  `persisted=false`。检查配置所在目录（默认可执行文件同目录）权限。
- **配置损坏**：启动直接报错；从同目录 `<config>.bak` 恢复，或删除后重新生成。
- **端口被占用 / 无法访问 Web**：默认 `127.0.0.1:13335`；确认 `--addr`、防火墙与
  反向代理；非回环监听请启用认证。
- **cron 下任务直接取消**：为 `cli run` 加 `--skip-geo`，或配置
  `runtime.skipGeo=true`；无人值守场景必须显式跳过确认。
- **运行文件位置不符合预期**：默认文件在可执行文件所在目录（Android 为 cwd/
  `filesDir`）；显式相对路径也相对该基准目录解析，不受 cron cwd 影响；绝对路径
  原样保留。
- **非标结果 ASN/ISP 为空**：非标扫描优先读取基准目录 `assets/GeoLite2-ASN.mmdb`，
  其次读取基准目录根 `GeoLite2-ASN.mmdb` 缓存；缓存缺失时会自动下载（也可手动放置/
  离线安装到 `assets/` 或基准目录根，优先 `assets/`）。若自动下载失败或已存在缓存
  损坏（不会覆盖/重下），ASN/ISP 为空但扫描继续；缓存清理后再次非标扫描会按需重新
  下载。
- **上传失败**：检查 GitHub `owner/repo`、分支/路径、token 权限与网络/代理；
  EdgeTunnel 检查主机、密码与上传模式。
- **iOS 产物校验失败**：确认先交叉编译 `darwin/arm64`，使用 `cmd/ios-patch`
  补丁并校验；未补丁产物（platform=1）或签名槽被改动都会校验失败。
- **登录返回 429**：同一客户端 IP（`RemoteAddr`）在 1 分钟内失败达到 5 次会限速，
  按 `Retry-After` 等待窗口到期或确认凭据后重试；表单登录会保留 429 状态并显示带
  `role="alert"` 的登录页限速提示（含重试秒数），JSON 客户端收到 429 JSON 错误体；
  反向代理后各客户端共享代理 IP 额度。认证未启用时不受限。
- **构建后旧 hash 资源未清理**：确认 `web/package.json` 的 `build` 顺序为
  `vue-tsc --noEmit && node scripts/clean-dist.mjs && vite build`（删除
  `internal/webui/dist/assets` 与 `index.html`，保留 `dist/.gitkeep`）；若 `vue-tsc`
  失败，清理步骤不会执行、旧产物保留，修复后重新 `npm run build` 再执行 Go 构建。
- **发布校验失败**：确认 `.sha256`/`SHA256SUMS` 与产物同时生成且未被二次修改；
  重新执行 `scripts/build-release.sh --all`。
- **Android APK 构建失败**：确认 4 个签名 Secrets 均存在且 keystore 可解码；
  本地通常无 Android SDK/Gradle，APK 主要在 CI 构建。
