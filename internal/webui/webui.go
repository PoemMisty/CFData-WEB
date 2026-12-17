package webui

import (
	"bytes"
	"embed"
	"html"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// distFS 嵌入前端构建目录。all: 前缀确保以点开头的占位文件（如 .gitkeep）也被包含，
// 从而在尚未构建前端时仍能通过编译。
//
//go:embed all:dist
var distFS embed.FS

// FS 返回以 dist 为根的只读文件系统。
//
// 仅供 embed 与本地检查使用；服务请求应通过 Handler/HandlerFor。
func FS() fs.FS {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return emptyFS{}
	}
	return sub
}

// Handler 返回服务内嵌前端的 http.Handler。
func Handler() http.Handler {
	return HandlerFor(FS())
}

// HandlerWithVersion 返回服务内嵌前端并注入构建版本的 http.Handler。
//
// version 会替换 index.html 中的 __CFDATA_VERSION__ 占位符；空字符串保持
// 占位符原样（等同于 Handler）。版本值经 html.EscapeString 转义，避免注入。
func HandlerWithVersion(version string) http.Handler {
	return handlerFor(FS(), version)
}

// HandlerFor 返回基于给定文件系统的前端 handler，便于测试或替换资源来源。
//
// 行为：
//   - 仅接受 GET/HEAD；
//   - "/" 返回 index.html；
//   - 已存在的静态文件按扩展名返回 Content-Type 与缓存头；
//   - 无扩展名的未知路径回退 index.html（SPA 历史路由）；
//   - 带扩展名的未知路径返回 404；
//   - 含 ".." 段的路径一律拒绝，避免目录穿越。
func HandlerFor(fsys fs.FS) http.Handler {
	return handlerFor(fsys, "")
}

// handlerFor 是 HandlerFor/HandlerWithVersion 的共用实现。
//
// version 非空时用于替换 index.html 中的 __CFDATA_VERSION__ 占位符；其余
// 路由与静态资源逻辑与版本无关。
func handlerFor(fsys fs.FS, version string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		rel, ok := sanitizePath(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if rel == "" {
			serveIndex(w, r, fsys, version)
			return
		}

		info, err := fs.Stat(fsys, rel)
		if err == nil && !info.IsDir() {
			serveAsset(w, r, fsys, rel, info)
			return
		}
		// SPA 历史路由：无扩展名即视为前端路由，回退 index。
		if path.Ext(rel) == "" {
			serveIndex(w, r, fsys, version)
			return
		}
		http.NotFound(w, r)
	})
}

// sanitizePath 清理请求路径并返回相对文件系统路径。
//
// 根路径返回空串；出现 ".." 段或其它非法路径时返回 ok=false。使用 path.Clean
// 归一化重复斜杠与同义路径，且所有结果都相对于 fsys 根，不会被绝对路径逃逸。
func sanitizePath(urlPath string) (string, bool) {
	if urlPath == "" {
		return "", true
	}
	if !strings.HasPrefix(urlPath, "/") {
		urlPath = "/" + urlPath
	}
	for _, segment := range strings.Split(urlPath, "/") {
		if segment == ".." {
			return "", false
		}
	}
	cleaned := path.Clean(urlPath)
	if cleaned == "/" || cleaned == "." {
		return "", true
	}
	return strings.TrimPrefix(cleaned, "/"), true
}

// serveIndex 提供 index.html，使用 no-cache 以便前端发版后及时更新。
// 未构建（index 不存在）时返回可读的 404 提示，而不是 panic。
//
// version 非空且页面含 __CFDATA_VERSION__ 占位符时，用转义后的版本号替换全部
// 占位符；未注入版本时保持原文，便于本地开发与测试。
func serveIndex(w http.ResponseWriter, r *http.Request, fsys fs.FS, version string) {
	data, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusNotFound)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("前端资源尚未构建，请先在 web/ 执行 npm run build。\n"))
		}
		return
	}
	if version != "" && bytes.Contains(data, []byte("__CFDATA_VERSION__")) {
		data = bytes.ReplaceAll(data, []byte("__CFDATA_VERSION__"), []byte(html.EscapeString(version)))
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(data))
}

// serveAsset 提供静态资源；assets/ 下为带哈希产物，使用长缓存 immutable。
func serveAsset(w http.ResponseWriter, r *http.Request, fsys fs.FS, rel string, info fs.FileInfo) {
	data, err := fs.ReadFile(fsys, rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(rel, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, rel, info.ModTime(), bytes.NewReader(data))
}

// emptyFS 是 FS 解析失败时的安全兜底，所有路径均视为不存在。
type emptyFS struct{}

// Open 始终返回不存在错误。
func (emptyFS) Open(string) (fs.File, error) {
	return nil, fs.ErrNotExist
}
