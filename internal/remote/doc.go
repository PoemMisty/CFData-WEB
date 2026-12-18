// Package remote 负责把导出内容上传到 GitHub（Contents API）与 EdgeTunnel。
//
// 职责：
//   - UploadGitHub：按 legacy 语义向 GitHub Contents API 查询 sha 后 PUT 上传，
//     默认最多 3 次、失败按 attempt 秒退避，返回 raw 下载地址；
//   - UploadEdgeTunnel：登录 EdgeTunnel，按 overwrite/append 上传，append 时读取远程
//     内容并前置；
//   - DefaultClient：返回带 20s 超时、注入统一内嵌根证书池（仅内嵌 CA，不读取或
//     回退系统证书池）的独立 *http.Client。
//   - CheckLatest/FormatVersion：拉取 GitHub `releases/latest` 并格式化版本展示
//     （`v1.2.3`/`dev`），供 WS `system/version_check` 与 Web/CLI 共用版本检测；
//   - FetchLatestRelease/ReleaseInfo/ReleaseAsset：请求 GitHub `releases/latest`
//     并解析最新 Release 的 tag、页面地址与可下载资产列表（过滤空名/空地址），
//     供 Linux `cfdata update` 按名称选择 `cfdata-linux-<arch>` 与同名 `.sha256`
//     资产；上下文取消/超时保留 errors.Is 语义，其它错误统一脱敏文案。
//
// 与 legacy 的 parity：
//   - GitHub：3 次重试与 attempt 秒退避、GET sha 404→新建、PUT base64、raw URL、
//     branch/message 默认值、请求头与中文错误文案；
//   - EdgeTunnel：host 规范化（补 https://、去尾 "/"）、登录表单、Content-Type 含
//     text/html 视为密码错误、append 读取并前置（空/"null" 视为空）、写入校验 JSON
//     success、状态回调文案。
//
// 与 legacy 的差异（有意）：
//   - HTTP 客户端由接线层通过 Options.Client 注入，nil 时才使用 DefaultClient()；
//     本包不持有全局 client、不读取配置代理，代理注入由接入层 M5e 负责；
//   - GitHub 空字段校验在重试前完成，不触发无意义重试；错误语义不变；
//   - EdgeTunnel 登录错误不再叠加 legacy 的额外 "登录失败: " 包装（避免重复前缀），
//     各步骤错误文案本身已含步骤名；
//   - 不移植 legacy 的 recordDebugError 调试记录，改由调用方回调/日志处理；
//   - token 文件读取与 "~" 展开由接线层负责；管理面代理注入已于 M5e 落地。
//
// 本包依赖标准库与 internal/netx（统一根证书池），不持有全局可变状态；所有入口
// 接收 context.Context。
package remote
