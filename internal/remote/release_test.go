package remote

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestFetchLatestReleaseAt 验证解析 tag、页面地址与资产列表，并过滤不完整资产。
func TestFetchLatestReleaseAt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": " v2.1.0 ",
			"html_url": "https://github.com/PoemMisty/CFData-WEB/releases/tag/v2.1.0",
			"assets": [
				{"name": "cfdata-linux-amd64", "browser_download_url": "https://example.test/cfdata-linux-amd64", "size": 123},
				{"name": "cfdata-linux-amd64.sha256", "browser_download_url": "https://example.test/cfdata-linux-amd64.sha256", "size": 64},
				{"name": "", "browser_download_url": "https://example.test/empty-name"},
				{"name": "missing-url", "browser_download_url": "   "}
			]
		}`))
	}))
	defer server.Close()

	release, err := fetchLatestReleaseAt(context.Background(), server.Client(), server.URL)
	if err != nil {
		t.Fatalf("解析 release 失败: %v", err)
	}
	if release.Tag != "v2.1.0" {
		t.Fatalf("Tag = %q，期望 v2.1.0", release.Tag)
	}
	if !strings.HasSuffix(release.URL, "/releases/tag/v2.1.0") {
		t.Fatalf("URL 异常: %q", release.URL)
	}
	if len(release.Assets) != 2 {
		t.Fatalf("应过滤不完整资产，实际 %d 个: %+v", len(release.Assets), release.Assets)
	}
	asset, ok := release.Asset("cfdata-linux-amd64")
	if !ok || asset.DownloadURL != "https://example.test/cfdata-linux-amd64" || asset.Size != 123 {
		t.Fatalf("资产查找异常: %+v ok=%t", asset, ok)
	}
	if _, ok := release.Asset("不存在"); ok {
		t.Fatal("不存在的资产不应返回 ok")
	}
}

// TestFetchLatestReleaseAtErrors 验证非 200、非法 JSON 与缺少 tag 均返回脱敏错误。
func TestFetchLatestReleaseAtErrors(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantText string
	}{
		{name: "非200", status: http.StatusInternalServerError, body: `{"token":"topsecret"}`, wantText: "GitHub releases 返回 HTTP 500"},
		{name: "非法JSON", status: http.StatusOK, body: `{not-json`, wantText: "解析 GitHub releases 响应失败"},
		{name: "缺少tag", status: http.StatusOK, body: `{"tag_name":"  "}`, wantText: "缺少版本标签"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			_, err := fetchLatestReleaseAt(context.Background(), server.Client(), server.URL)
			if err == nil {
				t.Fatal("期望错误，实际为 nil")
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("错误文案应包含 %q，实际: %v", tc.wantText, err)
			}
			if strings.Contains(err.Error(), "topsecret") || strings.Contains(err.Error(), server.URL) {
				t.Fatalf("错误泄露敏感内容: %v", err)
			}
		})
	}
}

// TestFetchLatestReleaseAtCanceled 验证上下文取消透传为取消错误。
func TestFetchLatestReleaseAtCanceled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := r.Context()
		<-t.Done()
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := fetchLatestReleaseAt(ctx, server.Client(), server.URL)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("上下文取消应返回 context.Canceled，实际: %v", err)
	}
}

// TestFetchLatestReleaseAtDeadlineExceeded 验证上下文超时透传为超时错误。
func TestFetchLatestReleaseAtDeadlineExceeded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := r.Context()
		<-t.Done()
	}))
	defer server.Close()

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := fetchLatestReleaseAt(ctx, server.Client(), server.URL)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("上下文超时应返回 context.DeadlineExceeded，实际: %v", err)
	}
}

// decodeErrorBody 先返回部分 JSON，后续 Read 返回 wait() 的错误，用于模拟响应体
// 读取/解码中途取消或超时。
type decodeErrorBody struct {
	// partial 是首次 Read 返回的部分响应体。
	partial []byte
	// done 标记首次部分数据已返回。
	done bool
	// wait 在后续 Read 时返回取消/超时错误（可含副作用如触发 cancel）。
	wait func() error
}

// Read 首次返回部分 JSON，之后返回 wait() 的结果。
func (b *decodeErrorBody) Read(p []byte) (int, error) {
	if !b.done {
		b.done = true
		return copy(p, b.partial), nil
	}
	return 0, b.wait()
}

// Close 实现 io.Closer。
func (b *decodeErrorBody) Close() error { return nil }

// fetchLatestReleaseWithBody 用固定 200 响应与给定 body 调用 fetchLatestReleaseAt。
func fetchLatestReleaseWithBody(t *testing.T, ctx context.Context, body *decodeErrorBody) error {
	t.Helper()
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       body,
			Request:    req,
		}, nil
	})}
	_, err := fetchLatestReleaseAt(ctx, client, "https://example.test/releases/latest")
	return err
}

// TestFetchLatestReleaseAtDecodeCanceled 验证响应体读取/解码中途取消时保留取消错误。
func TestFetchLatestReleaseAtDecodeCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &decodeErrorBody{
		partial: []byte(`{"tag_name":`),
		wait: func() error {
			cancel()
			return ctx.Err()
		},
	}
	err := fetchLatestReleaseWithBody(t, ctx, body)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("解码中途取消应返回 context.Canceled，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "解析 GitHub releases 响应失败") {
		t.Fatalf("应保留解析失败上下文: %v", err)
	}
	if strings.Contains(err.Error(), "example.test") || strings.Contains(err.Error(), "tag_name") {
		t.Fatalf("错误泄露敏感内容: %v", err)
	}
}

// TestFetchLatestReleaseAtDecodeDeadlineExceeded 验证响应体解码中途超时保留超时错误。
func TestFetchLatestReleaseAtDecodeDeadlineExceeded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	body := &decodeErrorBody{
		partial: []byte(`{"tag_name":`),
		wait: func() error {
			<-ctx.Done()
			return ctx.Err()
		},
	}
	err := fetchLatestReleaseWithBody(t, ctx, body)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("解码中途超时应返回 context.DeadlineExceeded，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "解析 GitHub releases 响应失败") {
		t.Fatalf("应保留解析失败上下文: %v", err)
	}
}

// TestVersionHelpers 验证开发版与规范化版本比较辅助函数。
func TestVersionHelpers(t *testing.T) {
	for _, v := range []string{"", "  ", "dev", "DEV"} {
		if !IsDevVersion(v) {
			t.Fatalf("IsDevVersion(%q) 应为 true", v)
		}
	}
	for _, v := range []string{"v1.2.3", "1.2.3", "v2.0.0-rc.1"} {
		if IsDevVersion(v) {
			t.Fatalf("IsDevVersion(%q) 应为 false", v)
		}
	}
	if !SameVersion("1.2.3", "v1.2.3") {
		t.Fatal("1.2.3 与 v1.2.3 应视为同版本")
	}
	if SameVersion("v1.2.3", "v1.2.4") {
		t.Fatal("不同版本不应视为同版本")
	}
	if hasUpdate("dev", "v9.9.9") {
		t.Fatal("开发版版本检查不应提示有更新")
	}
	if !hasUpdate("v1.0.0", "v1.0.1") {
		t.Fatal("不同版本应提示有更新")
	}
}
