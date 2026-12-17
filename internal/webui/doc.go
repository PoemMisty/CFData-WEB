// Package webui 通过 go:embed 暴露前端构建产物，并提供 SPA 静态文件服务。
//
// 职责：嵌入 web/ 构建出的 dist，按 HTTP 请求提供静态资源、SPA 历史路由回退
// （无扩展名路径返回 index.html）与缓存头控制。未构建时返回可读 404，不 panic。
// 资源内容与前端实现解耦，接入层只需挂载 Handler()。
package webui
