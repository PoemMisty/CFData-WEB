package remote

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// rewriteTransport 把发往硬编码主机的请求重写到 httptest 服务器。
type rewriteTransport struct {
	base *url.URL
	rt   http.RoundTripper
}

// RoundTrip 克隆请求并替换协议与主机，保留路径/查询/头。
func (t *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = t.base.Scheme
	clone.URL.Host = t.base.Host
	return t.rt.RoundTrip(clone)
}

// redirectClient 构造把 api.github.com 重写到 srv 的 client。
func redirectClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("解析测试服务器地址失败: %v", err)
	}
	rt := srv.Client().Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &http.Client{Transport: &rewriteTransport{base: base, rt: rt}}
}

// ghCapture 串行收集 GitHub 请求信息（用互斥保护以兼容 -race）。
type ghCapture struct {
	mu         sync.Mutex
	gets       int
	puts       int
	ref        string
	getPath    string
	putPath    string
	putHeaders http.Header
	putPayload map[string]any
}

// record 在处理器入口记录请求。
func (c *ghCapture) record(r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		c.gets++
		c.ref = r.URL.Query().Get("ref")
		c.getPath = r.URL.EscapedPath()
	case http.MethodPut:
		c.puts++
		c.putPath = r.URL.EscapedPath()
		c.putHeaders = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		c.putPayload = payload
	}
}

// snapshot 返回请求计数。
func (c *ghCapture) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gets, c.puts
}

// ghSnapshot 是请求信息的加锁快照。
type ghSnapshot struct {
	gets, puts            int
	ref, getPath, putPath string
	headers               http.Header
	payload               map[string]any
}

// snapshot 在锁内返回请求信息快照，避免与处理器并发读写。
func (c *ghCapture) snapshot() ghSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	var headers http.Header
	if c.putHeaders != nil {
		headers = c.putHeaders.Clone()
	}
	return ghSnapshot{
		gets: c.gets, puts: c.puts,
		ref: c.ref, getPath: c.getPath, putPath: c.putPath,
		headers: headers, payload: c.putPayload,
	}
}

// TestUploadGitHubSuccess 验证首次成功：GET ref、sha 写入 PUT、base64、请求头与 raw URL。
func TestUploadGitHubSuccess(t *testing.T) {
	var cap ghCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.record(r)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"sha":"abc123"}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	separatorContent := "hello\n 世界"
	raw, err := UploadGitHub(t.Context(), GitHubOptions{
		Token: "tok-secret", Owner: "own", Repo: "rep", Branch: "dev",
		Path: "/dir/a b.txt/", Content: separatorContent,
		Client: redirectClient(t, srv), MaxAttempts: 1,
	})
	if err != nil {
		t.Fatalf("UploadGitHub 失败: %v", err)
	}

	snap := cap.snapshot()
	if snap.gets != 1 || snap.puts != 1 {
		t.Fatalf("GET/PUT 次数 = %d/%d, want 1/1", snap.gets, snap.puts)
	}
	if snap.ref != "dev" {
		t.Fatalf("ref = %q, want dev", snap.ref)
	}
	wantPath := "/repos/own/rep/contents/dir/a%20b.txt"
	if snap.getPath != wantPath || snap.putPath != wantPath {
		t.Fatalf("路径 = %q/%q, want %q", snap.getPath, snap.putPath, wantPath)
	}
	if got := snap.headers.Get("Authorization"); got != "Bearer tok-secret" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := snap.headers.Get("User-Agent"); got != "cfdata" {
		t.Fatalf("User-Agent = %q", got)
	}
	if got := snap.headers.Get("Accept"); got != "application/vnd.github+json" {
		t.Fatalf("Accept = %q", got)
	}
	if got := snap.headers.Get("X-GitHub-Api-Version"); got != "2022-11-28" {
		t.Fatalf("X-GitHub-Api-Version = %q", got)
	}
	if got := snap.payload["sha"]; got != "abc123" {
		t.Fatalf("payload sha = %v, want abc123", got)
	}
	if got := snap.payload["branch"]; got != "dev" {
		t.Fatalf("payload branch = %v, want dev", got)
	}
	if got := snap.payload["message"]; got != githubDefaultMessage {
		t.Fatalf("payload message = %v", got)
	}
	if got := snap.payload["content"]; got != base64.StdEncoding.EncodeToString([]byte(separatorContent)) {
		t.Fatalf("payload content 不匹配")
	}
	wantRaw := "https://raw.githubusercontent.com/own/rep/refs/heads/dev/dir/a%20b.txt"
	if raw != wantRaw {
		t.Fatalf("raw URL = %q, want %q", raw, wantRaw)
	}
}

// TestUploadGitHubNewFile 验证 GET 404 时 PUT 不含 sha。
func TestUploadGitHubNewFile(t *testing.T) {
	var cap ghCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.record(r)
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	if _, err := UploadGitHub(t.Context(), GitHubOptions{
		Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
		Client: redirectClient(t, srv), MaxAttempts: 1,
	}); err != nil {
		t.Fatalf("UploadGitHub 失败: %v", err)
	}
	snap := cap.snapshot()
	if _, ok := snap.payload["sha"]; ok {
		t.Fatalf("新文件不应带 sha: %+v", snap.payload)
	}
}

// TestUploadGitHubRetry 验证首次 PUT 失败后重试成功，OnAttempt 序列正确。
func TestUploadGitHubRetry(t *testing.T) {
	var cap ghCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.record(r)
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, puts := cap.counts()
		if puts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "boom")
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	type event struct {
		attempt int
		total   int
		failed  bool
	}
	var events []event
	raw, err := UploadGitHub(t.Context(), GitHubOptions{
		Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
		Client: redirectClient(t, srv), MaxAttempts: 3,
		RetryDelay: func(int) time.Duration { return 0 },
		OnAttempt: func(attempt, total int, err error) {
			events = append(events, event{attempt: attempt, total: total, failed: err != nil})
		},
	})
	if err != nil {
		t.Fatalf("UploadGitHub 失败: %v", err)
	}
	if raw == "" {
		t.Fatal("成功应返回 raw URL")
	}
	want := []event{
		{attempt: 1, total: 3, failed: false},
		{attempt: 1, total: 3, failed: true},
		{attempt: 2, total: 3, failed: false},
	}
	if len(events) != len(want) {
		t.Fatalf("OnAttempt 事件 = %+v, want %+v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("OnAttempt[%d] = %+v, want %+v", i, events[i], want[i])
		}
	}
}

// TestUploadGitHubAllFail 验证全部失败返回最后一次错误且包含状态与响应体。
func TestUploadGitHubAllFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "server down")
	}))
	defer srv.Close()

	_, err := UploadGitHub(t.Context(), GitHubOptions{
		Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
		Client: redirectClient(t, srv), MaxAttempts: 2,
		RetryDelay: func(int) time.Duration { return 0 },
	})
	if err == nil {
		t.Fatal("全部失败应返回错误")
	}
	if !strings.Contains(err.Error(), "GitHub API 返回 502") || !strings.Contains(err.Error(), "server down") {
		t.Fatalf("错误文本 = %q", err.Error())
	}
}

// TestUploadGitHubDefaultMaxAttempts 验证 MaxAttempts 缺省（0）时恰好重试 3 次。
func TestUploadGitHubDefaultMaxAttempts(t *testing.T) {
	var cap ghCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.record(r)
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "boom")
	}))
	defer srv.Close()

	attempts := 0
	_, err := UploadGitHub(t.Context(), GitHubOptions{
		Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
		Client:     redirectClient(t, srv),
		RetryDelay: func(int) time.Duration { return 0 },
		OnAttempt: func(attempt, total int, err error) {
			if total != 3 {
				t.Fatalf("缺省总次数 = %d, want 3", total)
			}
			if err != nil {
				attempts++
			}
		},
	})
	if err == nil {
		t.Fatal("全部失败应返回错误")
	}
	_, puts := cap.counts()
	if puts != 3 || attempts != 3 {
		t.Fatalf("缺省重试次数 puts=%d attempts=%d, want 3/3", puts, attempts)
	}
}

// TestUploadGitHubValidationAndDefaults 验证空字段校验、默认 branch/message 与 Path 去斜杠。
func TestUploadGitHubValidationAndDefaults(t *testing.T) {
	for _, opts := range []GitHubOptions{
		{Owner: "o", Repo: "r", Path: "p", Content: "c"},
		{Token: "t", Repo: "r", Path: "p", Content: "c"},
		{Token: "t", Owner: "o", Path: "p", Content: "c"},
		{Token: "t", Owner: "o", Repo: "r", Content: "c"},
		{Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "   "},
	} {
		if _, err := UploadGitHub(t.Context(), opts); err == nil ||
			err.Error() != "token、仓库、路径和内容不能为空" {
			t.Fatalf("空字段错误 = %v", err)
		}
	}

	var cap ghCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.record(r)
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	raw, err := UploadGitHub(t.Context(), GitHubOptions{
		Token: "t", Owner: "o", Repo: "r", Path: "/x/y/", Content: "c",
		Client: redirectClient(t, srv), MaxAttempts: 1,
	})
	if err != nil {
		t.Fatalf("UploadGitHub 失败: %v", err)
	}
	snap := cap.snapshot()
	if snap.ref != "main" {
		t.Fatalf("默认 ref = %q, want main", snap.ref)
	}
	if snap.payload["message"] != githubDefaultMessage || snap.payload["branch"] != "main" {
		t.Fatalf("默认 message/branch 错误: %+v", snap.payload)
	}
	if strings.Contains(snap.putPath, "//") || snap.putPath != "/repos/o/r/contents/x/y" {
		t.Fatalf("Path 去斜杠错误: %q", snap.putPath)
	}
	if !strings.HasSuffix(raw, "/refs/heads/main/x/y") {
		t.Fatalf("raw URL = %q", raw)
	}
}

// TestUploadGitHubContextCancel 验证退避期间 ctx 取消返回 context.Canceled。
func TestUploadGitHubContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := UploadGitHub(ctx, GitHubOptions{
		Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
		Client: redirectClient(t, srv), MaxAttempts: 3,
		RetryDelay: func(int) time.Duration { return 0 },
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
}

// TestUploadGitHubNoTokenLeak 验证错误串不包含 token。
func TestUploadGitHubNoTokenLeak(t *testing.T) {
	const secret = "TOPSECRET-TOKEN"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "boom")
	}))
	defer srv.Close()

	_, err := UploadGitHub(t.Context(), GitHubOptions{
		Token: secret, Owner: "o", Repo: "r", Path: "p", Content: "c",
		Client: redirectClient(t, srv), MaxAttempts: 1,
	})
	if err == nil {
		t.Fatal("应返回错误")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(fmt.Sprint(err), secret) {
		t.Fatalf("错误串泄漏 token: %q", err.Error())
	}
}

// errorTransport 对所有请求返回固定错误。
type errorTransport struct {
	err error
}

// RoundTrip 直接返回错误。
func (t errorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, t.err
}

// methodErrorTransport 对指定方法返回错误，其余请求重写到测试服务器。
type methodErrorTransport struct {
	base   *url.URL
	rt     http.RoundTripper
	method string
	err    error
}

// RoundTrip 按方法分流。
func (t methodErrorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == t.method {
		return nil, t.err
	}
	clone := req.Clone(req.Context())
	clone.URL.Scheme = t.base.Scheme
	clone.URL.Host = t.base.Host
	return t.rt.RoundTrip(clone)
}

// TestDefaults 验证 DefaultClient 与 defaultRetryDelay。
func TestDefaults(t *testing.T) {
	c1 := DefaultClient()
	c2 := DefaultClient()
	if c1 == nil || c1.Timeout != 20*time.Second {
		t.Fatalf("DefaultClient 超时 = %v", c1.Timeout)
	}
	if c1 == c2 {
		t.Fatal("DefaultClient 应每次返回新实例")
	}
	if got := defaultRetryDelay(3); got != 3*time.Second {
		t.Fatalf("defaultRetryDelay(3) = %v", got)
	}
}

// TestGitHubRawURLDefaultBranch 验证空分支时 raw URL 使用 main。
func TestGitHubRawURLDefaultBranch(t *testing.T) {
	got := githubRawURL(GitHubOptions{Owner: "o", Repo: "r", Path: "/p/"})
	want := "https://raw.githubusercontent.com/o/r/refs/heads/main/p"
	if got != want {
		t.Fatalf("raw URL = %q, want %q", got, want)
	}
}

// TestGitHubGetSHAErrors 覆盖 GET 非 2xx、JSON 解码失败与传输层错误。
func TestGitHubGetSHAErrors(t *testing.T) {
	t.Run("non-2xx", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "sha fail")
		}))
		defer srv.Close()
		_, err := UploadGitHub(t.Context(), GitHubOptions{
			Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
			Client: redirectClient(t, srv), MaxAttempts: 1,
		})
		if err == nil || !strings.Contains(err.Error(), "查询 GitHub 文件失败 500") ||
			!strings.Contains(err.Error(), "sha fail") {
			t.Fatalf("错误 = %v", err)
		}
	})

	t.Run("decode", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "not-json")
		}))
		defer srv.Close()
		if _, err := UploadGitHub(t.Context(), GitHubOptions{
			Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
			Client: redirectClient(t, srv), MaxAttempts: 1,
		}); err == nil {
			t.Fatal("解码失败应返回错误")
		}
	})

	t.Run("transport", func(t *testing.T) {
		sentinel := errors.New("dial fail")
		_, err := UploadGitHub(t.Context(), GitHubOptions{
			Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
			Client: &http.Client{Transport: errorTransport{err: sentinel}}, MaxAttempts: 1,
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("错误 = %v, want sentinel", err)
		}
	})
}

// TestGitHubPutTransportError 验证 GET 成功后 PUT 的传输层错误被返回。
func TestGitHubPutTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("PUT 应由注入的 transport 拦截")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"sha":"abc"}`)
	}))
	defer srv.Close()

	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("解析地址失败: %v", err)
	}
	sentinel := errors.New("put fail")
	rt := srv.Client().Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	client := &http.Client{Transport: methodErrorTransport{
		base: base, rt: rt, method: http.MethodPut, err: sentinel,
	}}
	_, err = UploadGitHub(t.Context(), GitHubOptions{
		Token: "t", Owner: "o", Repo: "r", Path: "p", Content: "c",
		Client: client, MaxAttempts: 1,
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("错误 = %v, want sentinel", err)
	}
}
