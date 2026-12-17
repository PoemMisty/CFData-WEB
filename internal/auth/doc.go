// Package auth 负责 Web 登录、会话、认证中间件与登录失败限速。
//
// 登录限速按客户端 IP 在内存窗口内统计失败，并以 limitMu 临界区原子化“检查 +
// 预占失败名额”，并发下最多允许 maxLoginFailures 次进入凭据校验；触发限速时
// JSON 返回 429 JSON，表单返回 429 登录页 HTML（保留状态码、Retry-After 与
// no-store，含 role=alert 限速提示），均不创建会话或设置 Cookie。
package auth
