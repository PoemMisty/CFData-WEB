# CFData-WEB

基于 Go 的 CF IP 测试与筛选工具，提供 Web UI 与 CLI 两种形态。支持官方 IP 段扫描、非标（NSB）目标测试、compact 地址库精简、链路复验、测速、结果筛选与导出，以及 GitHub / EdgeTunnel 上传。

本仓库为 **v2 重写版本**：采用全新骨架重构，最终功能与 v1 对等；配置结构、WebSocket 协议与 CLI 参数允许破坏性调整，不保证与 v1 兼容。

在线演示站：<https://cfdata-web-demo.ovvo.workers.dev>

## 关于 v2 重构

过去一段时间仓库暂停更新，Issue、PR 未能及时处理，向关注和支持本项目的朋友致歉。目前带来的 **v2 重构版本**并非简单迭代，而是整体重构：重新整理代码结构与实现方式，为后续维护提供更清晰的基础。

本次迁移的绝大部分代码工作由 AI 完成，作者负责提出方向、建议与修正意见；由于架构变化，**v2 与 v1 不保证兼容**，升级前请留意配置、协议与 CLI 参数变化。作者后续可用时间仍不稳定，更新频率与 Issue/PR 响应可能继续较慢，感谢理解与支持。

## 功能特性

- **官方优选**：官方 IP 段扫描、延迟测试、测速、筛选、导出与上传。
- **非标优选（NSB）**：支持文件、URL 或混合文本输入，支持 TLS、指定端口、链路复验、测速与结果上限；ASN 数据库缺失时自动下载。
- **链路复验**：对结果进行二次探针复验；遇 429 限流时退避或提前停止并给出提示，默认关闭。
- **测速**：仅使用内嵌根证书，支持自动/指定测速源与限速阈值。
- **compact**：精简本地 IPv4 地址库。
- **筛选与导出**：按 IPv4/IPv6、合格状态、延迟、丢包、网速、行区间与自定义字段筛选，支持 CSV / TXT；支持三级优先级排序。
- **远端上传**：支持 GitHub 与 EdgeTunnel。
- **Web UI**：Vue 3 单页应用内嵌至单个二进制；支持明暗主题、移动端适配、调试日志、版本检查与可选登录认证。
- **全平台强制 DNS 与内嵌 CA**：出站解析使用配置 DNS，TLS 仅信任内嵌根证书。
- **调试日志**：可配置开启，日志页支持下载服务端调试日志。
- **Android / iOS**：Android WebView 壳跟随应用主题；内置 Go 实现的 iOS 后端 Mach-O 补丁/校验工具。
- **CLI**：提供交互菜单及 `official` / `nsb` / `compact` / `remote` / `cache` / `cli run` 子命令。
- **运行文件收敛**：配置、缓存、资产、日志与导出均位于运行基准目录。
- **发布流水线**：GitHub Actions 构建桌面 6 目标、Android APK、iOS 后端与多架构 Docker 镜像（GHCR），生成校验和与发布公告。

## 环境要求

- Go **1.27.4**（常见路径 `/usr/local/go/bin/go`）。
- 前端构建需要 Node.js **22.22+ 或 24.15+**（推荐 24 LTS）。
- 交叉编译桌面与移动端后端不依赖 macOS；Android 签名 APK 需要 Java 17、Android SDK 35 与 Gradle（通常仅在 CI 构建）。

## 快速开始

```bash
# 1. 下载内嵌根证书包（不入库；go:embed 需要）
./scripts/fetch-ca.sh

# 2. 构建前端（产出 internal/webui/dist）
cd web && npm ci && npm run build && cd ..

# 3. 构建后端
CGO_ENABLED=0 /usr/local/go/bin/go build ./...
CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -ldflags="-s -w" -o cfdata ./cmd/cfdata

# 4. 运行
./cfdata web     # Web UI（默认 127.0.0.1:13335）
./cfdata cli     # 交互菜单（TTY）
./cfdata --help  # 查看全局参数
```

默认配置文件为可执行文件同目录的 `cfdata-config.json`；定时任务部署仅提供 cron 方式。

### Docker

```bash
docker run -d --name cfdata-web -p 13335:13335 \
  -v cfdata-data:/data \
  ghcr.io/poemmisty/cfdata-web:latest
```

镜像支持 `linux/amd64` 与 `linux/arm64`，默认以非 root 用户在容器内监听 `0.0.0.0:13335`；配置、缓存、资产、日志与导出均持久化在 `/data` 卷。默认未启用认证，公网部署请追加 `web --addr 0.0.0.0:13335 --user admin --password 'change-me'`。首次推送的 GHCR 包默认为 Private：匿名拉取前请在 GitHub package 设置将 `ghcr.io/poemmisty/cfdata-web` 设为 Public，或先执行 `docker login ghcr.io` 认证拉取。详见 [docs/TECHNICAL.md](docs/TECHNICAL.md)。

## 更多文档

架构与目录、配置与运行目录、强制 DNS / 内嵌 CA、CLI 用法、Web 启动输出与认证、cron 部署、移动端发布、构建与发布、测试门禁及故障排查详见 [docs/TECHNICAL.md](docs/TECHNICAL.md)。

## 免责声明

本程序仅限用于学习与研究目的。请在下载后24小时内自行删除。使用本程序时，应自行遵守所在地区的法律法规。作者不对使用本程序所产生的任何后果承担责任。下载或使用本程序即视为已阅读、理解并同意上述声明。

## 许可证

本项目基于 **GNU General Public License v3.0** 发布，许可证标识为 **GPL-3.0-only**。

Copyright (C) PoemMisty

任何人都可以按照 GPLv3 的条款使用、复制、修改和分发本项目；如果你创建分支、修改代码或再分发本项目，请遵循 GPLv3 的相关要求。完整条款与免责声明请查看根目录的 [LICENSE](LICENSE)。
