package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// newTestFS 构造包含 index、带哈希资源与普通文件的测试文件系统。
func newTestFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":       &fstest.MapFile{Data: []byte("<!doctype html><title>CFData</title>")},
		"assets/app-1.js":  &fstest.MapFile{Data: []byte("console.log('cfdata')")},
		"assets/app-1.css": &fstest.MapFile{Data: []byte("body{color:#000}")},
		"favicon.ico":      &fstest.MapFile{Data: []byte("icon")},
		"nested/page.html": &fstest.MapFile{Data: []byte("nested")},
		"nested/data.json": &fstest.MapFile{Data: []byte("{}")},
	}
}

// doRequest 用给定方法和路径执行 handler 请求。
func doRequest(t *testing.T, handler http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// TestRootServesIndex 验证根路径返回 index 且带 no-cache。
func TestRootServesIndex(t *testing.T) {
	rec := doRequest(t, HandlerFor(newTestFS()), http.MethodGet, "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "CFData") {
		t.Fatalf("响应体 = %q", rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "text/html") {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", got)
	}
}

// TestStaticAsset 验证静态资源可访问且带长缓存。
func TestStaticAsset(t *testing.T) {
	rec := doRequest(t, HandlerFor(newTestFS()), http.MethodGet, "/assets/app-1.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "cfdata") {
		t.Fatalf("响应体 = %q", rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "javascript") {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

// TestSPAFallback 验证无扩展名未知路径回退 index。
func TestSPAFallback(t *testing.T) {
	rec := doRequest(t, HandlerFor(newTestFS()), http.MethodGet, "/settings/profile")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "CFData") {
		t.Fatalf("未回退 index: %q", rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

// TestUnknownAssetNotFound 验证带扩展名的未知资源返回 404。
func TestUnknownAssetNotFound(t *testing.T) {
	rec := doRequest(t, HandlerFor(newTestFS()), http.MethodGet, "/missing.png")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("状态 = %d, want 404", rec.Code)
	}
}

// TestTraversalRejected 验证含 ".." 的路径被拒绝。
func TestTraversalRejected(t *testing.T) {
	fsys := newTestFS()
	fsys["secret.txt"] = &fstest.MapFile{Data: []byte("secret")}
	h := HandlerFor(fsys)
	for _, target := range []string{
		"/../secret.txt",
		"/assets/../../secret.txt",
		"/nested/../secret.txt",
		// 编码穿越：net/url 会解码 Path，sanitizePath 必须基于解码结果拒绝。
		"/%2e%2e/secret.txt",
		"/assets%2f..%2f..%2fsecret.txt",
	} {
		rec := doRequest(t, h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s 状态 = %d, want 404", target, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("%s 泄漏了受保护文件内容", target)
		}
	}
}

// TestHeadNoBody 验证 HEAD 返回 200 且无响应体。
func TestHeadNoBody(t *testing.T) {
	rec := doRequest(t, HandlerFor(newTestFS()), http.MethodHead, "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD 响应体长度 = %d, want 0", rec.Body.Len())
	}
}

// TestMethodNotAllowed 验证非 GET/HEAD 返回 405。
func TestMethodNotAllowed(t *testing.T) {
	rec := doRequest(t, HandlerFor(newTestFS()), http.MethodPost, "/")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("状态 = %d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("Allow = %q", got)
	}
}

// TestEmptyDist 验证只有占位文件时根路径返回可读 404 而非 panic。
func TestEmptyDist(t *testing.T) {
	rec := doRequest(t, HandlerFor(fstest.MapFS{}), http.MethodGet, "/")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("状态 = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "尚未构建") {
		t.Fatalf("响应体 = %q", rec.Body.String())
	}
}

// TestNestedFile 验证嵌套的普通文件可直接访问。
func TestNestedFile(t *testing.T) {
	rec := doRequest(t, HandlerFor(newTestFS()), http.MethodGet, "/nested/data.json")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "json") {
		t.Fatalf("Content-Type = %q", got)
	}
}

// TestEmbeddedFS 验证 //go:embed 生效：dist 根目录（含 .gitkeep）可打开。
func TestEmbeddedFS(t *testing.T) {
	fsys := FS()
	if fsys == nil {
		t.Fatal("FS() 返回 nil")
	}
	dir, err := fsys.Open(".")
	if err != nil {
		t.Fatalf("打开 dist 根目录失败: %v", err)
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		t.Fatalf("dist 根目录 Stat 失败: %v", err)
	}
	if !info.IsDir() {
		t.Fatal("dist 根应为目录")
	}
}

// TestIndexVersionInjection 验证版本占位符按需替换且转义，未注入时保持原样。
func TestIndexVersionInjection(t *testing.T) {
	const placeholder = "__CFDATA_VERSION__"
	fsys := fstest.MapFS{
		"index.html": &fstest.MapFile{
			Data: []byte(`<meta name="cfdata-version" content="` + placeholder + `" />`),
		},
	}

	// 注入普通版本号：占位符被替换。
	rec := doRequest(t, handlerFor(fsys, "v1.2.3"), http.MethodGet, "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "v1.2.3") || strings.Contains(body, placeholder) {
		t.Fatalf("版本替换失败: %q", body)
	}

	// 注入含 HTML 字符的版本号：必须转义，避免属性注入。
	rec = doRequest(t, handlerFor(fsys, `v1<2>`), http.MethodGet, "/")
	if body := rec.Body.String(); !strings.Contains(body, "v1&lt;2&gt;") || strings.Contains(body, "<2>") {
		t.Fatalf("版本未转义: %q", body)
	}

	// 未注入版本：占位符原样保留。
	rec = doRequest(t, handlerFor(fsys, ""), http.MethodGet, "/")
	if body := rec.Body.String(); !strings.Contains(body, placeholder) {
		t.Fatalf("未注入时不应替换占位符: %q", body)
	}
}

// TestSanitizePath 覆盖路径清理与拒绝的边界情况。
func TestSanitizePath(t *testing.T) {
	okCases := map[string]string{
		"":            "",
		"/":           "",
		"/index.html": "index.html",
		"//assets//x": "assets/x",
		"/a/./b":      "a/b",
	}
	for input, want := range okCases {
		got, ok := sanitizePath(input)
		if !ok || got != want {
			t.Fatalf("sanitizePath(%q) = (%q,%v), want (%q,true)", input, got, ok, want)
		}
	}
	for _, input := range []string{"/..", "/a/../b", "..", "/assets/../../x"} {
		if got, ok := sanitizePath(input); ok {
			t.Fatalf("sanitizePath(%q) = (%q,true), want 拒绝", input, got)
		}
	}
}
