package remote

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// edgeCapture 收集 EdgeTunnel 请求信息（互斥保护以兼容 -race）。
type edgeCapture struct {
	mu     sync.Mutex
	login  string
	body   string
	cookie string
	writes int
	reads  int
}

// loginOK 处理登录成功并设置 cookie。
func (c *edgeCapture) loginOK(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.login = r.Form.Get("password")
	c.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

// writeOK 记录上传正文并返回 success=true。
func (c *edgeCapture) writeOK(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.writes++
	c.body = string(body)
	if cookie, err := r.Cookie("session"); err == nil {
		c.cookie = cookie.Value
	}
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"success":true}`)
}

// snapshot 返回加锁快照。
func (c *edgeCapture) snapshot() (login, body, cookie string, writes, reads int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.login, c.body, c.cookie, c.writes, c.reads
}

// TestUploadEdgeTunnelOverwrite 验证覆盖上传：登录表单、cookie、POST 正文与状态顺序。
func TestUploadEdgeTunnelOverwrite(t *testing.T) {
	var cap edgeCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/x-www-form-urlencoded") {
				t.Errorf("登录 Content-Type = %q", ct)
			}
			cap.loginOK(w, r)
		case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodGet:
			t.Error("overwrite 模式不应读取远程文件")
			w.WriteHeader(http.StatusInternalServerError)
		case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodPost:
			if ct := r.Header.Get("Content-Type"); ct != "text/plain" {
				t.Errorf("上传 Content-Type = %q", ct)
			}
			cap.writeOK(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var statuses []string
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p@ss", Content: "hello", Mode: "overwrite",
		Client:   srv.Client(),
		OnStatus: func(s string) { statuses = append(statuses, s) },
	})
	if err != nil {
		t.Fatalf("UploadEdgeTunnel 失败: %v", err)
	}
	login, body, cookie, writes, _ := cap.snapshot()
	if login != "p@ss" || body != "hello" || cookie != "abc" || writes != 1 {
		t.Fatalf("login/body/cookie/writes = %q/%q/%q/%d", login, body, cookie, writes)
	}
	want := []string{"正在登录...", "正在上传..."}
	if len(statuses) != len(want) || statuses[0] != want[0] || statuses[1] != want[1] {
		t.Fatalf("状态序列 = %v, want %v", statuses, want)
	}
}

// TestUploadEdgeTunnelKeepsContentVerbatim 验证上传正文按原字节发送，不被 TrimSpace 改写。
func TestUploadEdgeTunnelKeepsContentVerbatim(t *testing.T) {
	srv, cap := edgeAppendServer(t, "")
	defer srv.Close()

	content := "  header\nbody\n\n"
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p", Content: content, Mode: "overwrite",
		Client: srv.Client(),
	})
	if err != nil {
		t.Fatalf("UploadEdgeTunnel 失败: %v", err)
	}
	_, body, _, writes, _ := cap.snapshot()
	if body != content || writes != 1 {
		t.Fatalf("上传正文被改写: got=%q want=%q writes=%d", body, content, writes)
	}
}

// edgeAppendServer 构造 append 场景的服务器；remote 为 GET 返回内容。
func edgeAppendServer(t *testing.T, remote string) (*httptest.Server, *edgeCapture) {
	t.Helper()
	var cap edgeCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			cap.loginOK(w, r)
		case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodGet:
			cap.mu.Lock()
			cap.reads++
			cap.mu.Unlock()
			if got := r.Header.Get("Cache-Control"); got != "no-cache, no-store, must-revalidate" {
				t.Errorf("Cache-Control = %q", got)
			}
			if _, err := r.Cookie("session"); err != nil {
				t.Errorf("读取缺少 cookie: %v", err)
			}
			_, _ = io.WriteString(w, remote)
		case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodPost:
			cap.writeOK(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv, &cap
}

// TestUploadEdgeTunnelAppend 验证 append 时前置远程内容，且状态顺序正确。
func TestUploadEdgeTunnelAppend(t *testing.T) {
	srv, cap := edgeAppendServer(t, "remote-line")
	defer srv.Close()

	var statuses []string
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p", Content: "hello", Mode: "append",
		Client:   srv.Client(),
		OnStatus: func(s string) { statuses = append(statuses, s) },
	})
	if err != nil {
		t.Fatalf("UploadEdgeTunnel 失败: %v", err)
	}
	_, body, _, writes, reads := cap.snapshot()
	if body != "remote-line\nhello" || writes != 1 || reads != 1 {
		t.Fatalf("body/writes/reads = %q/%d/%d", body, writes, reads)
	}
	want := []string{"正在登录...", "正在读取远程文件...", "正在上传..."}
	if len(statuses) != len(want) {
		t.Fatalf("状态序列 = %v", statuses)
	}
	for i := range want {
		if statuses[i] != want[i] {
			t.Fatalf("状态序列 = %v, want %v", statuses, want)
		}
	}
}

// TestUploadEdgeTunnelAppendNull 验证远程内容为 "null" 时仅上传本地内容。
func TestUploadEdgeTunnelAppendNull(t *testing.T) {
	srv, cap := edgeAppendServer(t, "null")
	defer srv.Close()

	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p", Content: "hello", Mode: "append", Client: srv.Client(),
	})
	if err != nil {
		t.Fatalf("UploadEdgeTunnel 失败: %v", err)
	}
	if _, body, _, _, _ := cap.snapshot(); body != "hello" {
		t.Fatalf("body = %q, want hello", body)
	}
}

// failGetTransport 让 append 读取请求在传输层失败，其余请求正常。
type failGetTransport struct {
	rt http.RoundTripper
}

// RoundTrip 对 GET /admin/ADD.txt 返回错误。
func (t failGetTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/admin/ADD.txt") {
		return nil, errors.New("read boom")
	}
	return t.rt.RoundTrip(r)
}

// TestUploadEdgeTunnelAppendReadFailure 验证读取失败回调并继续覆盖上传。
func TestUploadEdgeTunnelAppendReadFailure(t *testing.T) {
	var cap edgeCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			cap.loginOK(w, r)
		case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodPost:
			cap.writeOK(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	rt := srv.Client().Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	var statuses []string
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p", Content: "hello", Mode: "append",
		Client:   &http.Client{Transport: failGetTransport{rt: rt}},
		OnStatus: func(s string) { statuses = append(statuses, s) },
	})
	if err != nil {
		t.Fatalf("UploadEdgeTunnel 失败: %v", err)
	}
	_, body, _, _, _ := cap.snapshot()
	if body != "hello" {
		t.Fatalf("读取失败后应覆盖上传 hello, got %q", body)
	}
	found := false
	for _, s := range statuses {
		if s == "读取远程文件失败，将覆盖上传" {
			found = true
		}
	}
	if !found {
		t.Fatalf("缺少读取失败回调: %v", statuses)
	}
}

// TestUploadEdgeTunnelLoginErrors 验证登录非 200、密码错误与无 cookie。
func TestUploadEdgeTunnelLoginErrors(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{
			name: "non-200",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, "bad creds")
			},
			want: "登录失败 401",
		},
		{
			name: "html-password",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = io.WriteString(w, "<html></html>")
			},
			want: "密码错误",
		},
		{
			name: "no-cookie",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ok":true}`)
			},
			want: "登录成功但未获取到 cookie",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
				Host: srv.URL, Password: "p", Content: "c", Client: srv.Client(),
			})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("错误 = %v, want 含 %q", err, tt.want)
			}
		})
	}
}

// TestUploadEdgeTunnelWriteErrors 验证写入非 200、success=false 与非法 JSON。
func TestUploadEdgeTunnelWriteErrors(t *testing.T) {
	tests := []struct {
		name  string
		write http.HandlerFunc
		want  string
	}{
		{
			name: "non-200",
			write: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, "nope")
			},
			want: "上传失败 500",
		},
		{
			name: "success-false",
			write: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"success":false}`)
			},
			want: "上传返回异常",
		},
		{
			name: "bad-json",
			write: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "not-json")
			},
			want: "上传返回异常",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/login" && r.Method == http.MethodPost:
					http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"ok":true}`)
				case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodPost:
					tt.write(w, r)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
				Host: srv.URL, Password: "p", Content: "c", Client: srv.Client(),
			})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("错误 = %v, want 含 %q", err, tt.want)
			}
		})
	}
}

// TestUploadEdgeTunnelValidation 验证空字段校验文案。
func TestUploadEdgeTunnelValidation(t *testing.T) {
	tests := []struct {
		name string
		opts EdgeTunnelOptions
		want string
	}{
		{"host", EdgeTunnelOptions{Password: "p", Content: "c"}, "host 不能为空"},
		{"password", EdgeTunnelOptions{Host: "h", Content: "c"}, "密码不能为空"},
		{"content", EdgeTunnelOptions{Host: "h", Password: "p", Content: "   "}, "上传内容不能为空"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := UploadEdgeTunnel(t.Context(), tt.opts)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("错误 = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestNormalizeEdgeTunnelHost 验证 host 规范化。
func TestNormalizeEdgeTunnelHost(t *testing.T) {
	tests := map[string]string{
		"":                 "",
		"  example.com/  ": "https://example.com",
		"http://a.com///":  "http://a.com",
		"https://b.com/":   "https://b.com",
	}
	for in, want := range tests {
		if got := normalizeEdgeTunnelHost(in); got != want {
			t.Fatalf("normalizeEdgeTunnelHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestUploadEdgeTunnelAutoSchema 验证无 scheme 的 TLS host 自动补 https 并能成功上传。
func TestUploadEdgeTunnelAutoSchema(t *testing.T) {
	var cap edgeCapture
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			cap.loginOK(w, r)
		case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodPost:
			cap.writeOK(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "https://") + "///"
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: host, Password: "p", Content: "c", Client: srv.Client(),
	})
	if err != nil {
		t.Fatalf("UploadEdgeTunnel 失败: %v", err)
	}
	if _, body, _, writes, _ := cap.snapshot(); body != "c" || writes != 1 {
		t.Fatalf("body/writes = %q/%d", body, writes)
	}
}

// transportOf 返回 client 的 transport，nil 时回退到默认实现。
func transportOf(client *http.Client) http.RoundTripper {
	if client != nil && client.Transport != nil {
		return client.Transport
	}
	return http.DefaultTransport
}

// errBody 是读取必失败的响应体。
type errBody struct{}

// Read 恒返回错误。
func (errBody) Read([]byte) (int, error) { return 0, errors.New("body boom") }

// Close 无操作。
func (errBody) Close() error { return nil }

// edgeBodyError 让 append 读取请求返回读取报错的响应体，其余请求正常。
type edgeBodyError struct {
	rt http.RoundTripper
}

// RoundTrip 对 GET ADD.txt 返回带错误 body 的响应。
func (t edgeBodyError) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/admin/ADD.txt") {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       errBody{},
		}, nil
	}
	return t.rt.RoundTrip(req)
}

// edgeWriteError 让写入请求在传输层失败，其余请求正常。
type edgeWriteError struct {
	rt  http.RoundTripper
	err error
}

// RoundTrip 对 POST ADD.txt 返回固定错误。
func (t edgeWriteError) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && strings.Contains(req.URL.Path, "/admin/ADD.txt") {
		return nil, t.err
	}
	return t.rt.RoundTrip(req)
}

// TestUploadEdgeTunnelLoginTransportError 验证登录传输层错误被返回。
func TestUploadEdgeTunnelLoginTransportError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	sentinel := errors.New("login boom")
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p", Content: "c",
		Client: &http.Client{Transport: errorTransport{err: sentinel}},
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("错误 = %v, want sentinel", err)
	}
}

// TestUploadEdgeTunnelReadBodyError 验证读取响应体失败时回调并覆盖上传。
func TestUploadEdgeTunnelReadBodyError(t *testing.T) {
	var cap edgeCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			cap.loginOK(w, r)
		case r.URL.Path == "/admin/ADD.txt" && r.Method == http.MethodPost:
			cap.writeOK(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var statuses []string
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p", Content: "hello", Mode: "append",
		Client:   &http.Client{Transport: edgeBodyError{rt: transportOf(srv.Client())}},
		OnStatus: func(s string) { statuses = append(statuses, s) },
	})
	if err != nil {
		t.Fatalf("UploadEdgeTunnel 失败: %v", err)
	}
	if _, body, _, _, _ := cap.snapshot(); body != "hello" {
		t.Fatalf("读取失败后应覆盖上传 hello, got %q", body)
	}
	found := false
	for _, s := range statuses {
		if s == "读取远程文件失败，将覆盖上传" {
			found = true
		}
	}
	if !found {
		t.Fatalf("缺少读取失败回调: %v", statuses)
	}
}

// TestUploadEdgeTunnelWriteTransportError 验证写入传输层错误被返回。
func TestUploadEdgeTunnelWriteTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" && r.Method == http.MethodPost {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	sentinel := errors.New("write boom")
	err := UploadEdgeTunnel(t.Context(), EdgeTunnelOptions{
		Host: srv.URL, Password: "p", Content: "c",
		Client: &http.Client{Transport: edgeWriteError{rt: transportOf(srv.Client()), err: sentinel}},
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("错误 = %v, want sentinel", err)
	}
}
