package remote

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestFormatVersion 覆盖版本展示格式化的各分支。
func TestFormatVersion(t *testing.T) {
	cases := map[string]string{
		"":         "dev",
		"dev":      "dev",
		" dev ":    "dev",
		"DEV":      "dev",
		"Dev":      "dev",
		"1.2.3":    "v1.2.3",
		" 1.2.3 ":  "v1.2.3",
		"v1.2.3":   "v1.2.3",
		"V1.2.3":   "V1.2.3",
		" V1.2.3 ": "V1.2.3",
		"v":        "v",
		"release":  "vrelease",
	}
	for input, want := range cases {
		if got := FormatVersion(input); got != want {
			t.Fatalf("FormatVersion(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestCheckLatestSuccess 验证成功解析 tag/html_url、设置请求头并判断更新。
func TestCheckLatestSuccess(t *testing.T) {
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":" v1.2.3 ","html_url":"https://example.com/release"}`))
	}))
	defer srv.Close()

	info, err := checkLatestAt(context.Background(), srv.Client(), srv.URL, "1.2.3")
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if info.Current != "1.2.3" || info.Latest != "v1.2.3" {
		t.Fatalf("版本字段异常: %+v", info)
	}
	if info.HasUpdate {
		t.Fatalf("1.2.3 与 v1.2.3 应视为同一版本: %+v", info)
	}
	if info.URL != "https://example.com/release" {
		t.Fatalf("URL = %q", info.URL)
	}
	if got := gotHeaders.Get("Accept"); got != "application/vnd.github+json" {
		t.Fatalf("Accept = %q", got)
	}
	if got := gotHeaders.Get("User-Agent"); got != githubDefaultUserAgent {
		t.Fatalf("User-Agent = %q", got)
	}
	if got := gotHeaders.Get("X-GitHub-Api-Version"); got != githubAPIVersion {
		t.Fatalf("X-GitHub-Api-Version = %q", got)
	}
}

// TestCheckLatestUpdateFlag 覆盖 dev/空版本与有更新/无更新的判断。
func TestCheckLatestUpdateFlag(t *testing.T) {
	cases := []struct {
		current   string
		latest    string
		hasUpdate bool
	}{
		{current: "", latest: "v1.2.3", hasUpdate: false},
		{current: "dev", latest: "v1.2.3", hasUpdate: false},
		{current: " DEV ", latest: "v1.2.3", hasUpdate: false},
		{current: "1.2.3", latest: "v1.2.4", hasUpdate: true},
		{current: "v1.2.3", latest: "1.2.3", hasUpdate: false},
		{current: " v1.2.3 ", latest: "V1.2.3", hasUpdate: false},
		{current: " V1.2.3 ", latest: "1.2.3", hasUpdate: false},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"tag_name":"` + tc.latest + `","html_url":"https://example.com"}`))
		}))
		info, err := checkLatestAt(context.Background(), srv.Client(), srv.URL, tc.current)
		srv.Close()
		if err != nil {
			t.Fatalf("current=%q 检查失败: %v", tc.current, err)
		}
		if info.HasUpdate != tc.hasUpdate {
			t.Fatalf("current=%q latest=%q HasUpdate = %v, want %v",
				tc.current, tc.latest, info.HasUpdate, tc.hasUpdate)
		}
	}
}

// TestCheckLatestHTTPErrorSanitized 验证非 200 只报状态码，不泄露响应体或 URL。
func TestCheckLatestHTTPErrorSanitized(t *testing.T) {
	const secret = "topsecret-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"` + secret + `"}`))
	}))
	defer srv.Close()

	_, err := checkLatestAt(context.Background(), srv.Client(), srv.URL, "1.0.0")
	if err == nil {
		t.Fatal("非 200 应返回错误")
	}
	if got, want := err.Error(), "GitHub releases 返回 HTTP 403"; got != want {
		t.Fatalf("错误 = %q, want %q", got, want)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("错误泄露响应体或 URL: %q", err.Error())
	}
}

// TestCheckLatestNetworkErrorSanitized 验证网络错误被替换为固定文案，不含 URL。
func TestCheckLatestNetworkErrorSanitized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	endpoint := srv.URL
	srv.Close()

	_, err := checkLatestAt(context.Background(), srv.Client(), endpoint, "1.0.0")
	if err == nil {
		t.Fatal("连接失败应返回错误")
	}
	if strings.Contains(err.Error(), endpoint) {
		t.Fatalf("错误泄露目标 URL: %q", err.Error())
	}
}

// roundTripFunc 把函数适配为 http.RoundTripper，便于注入固定响应。
type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip 实现 http.RoundTripper。
func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// countingReader 包住底层 reader 并累计实际读取的字节数。
type countingReader struct {
	reader io.Reader
	read   int64
}

// Read 读取数据并累加字节数。
func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.read += int64(n)
	return n, err
}

// TestCheckLatestBodyReadLimit 验证响应体读取被 versionBodyLimit 截断。
//
// 响应体长度超过上限且内容为纯空白，解码必然失败；关键是断言实际读取字节数
// 不超过上限——若删除 io.LimitReader，底层 reader 会被读满并触发失败。
func TestCheckLatestBodyReadLimit(t *testing.T) {
	body := strings.Repeat(" ", versionBodyLimit+1024)
	reader := &countingReader{reader: strings.NewReader(body)}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(reader),
			Request:    req,
		}, nil
	})}

	_, err := checkLatestAt(
		context.Background(), client, "https://example.invalid/releases/latest", "1.0.0")
	if err == nil {
		t.Fatal("超限响应体应返回解码错误")
	}
	if reader.read == 0 {
		t.Fatal("未读取响应体")
	}
	if reader.read > versionBodyLimit {
		t.Fatalf("实际读取 %d 字节，超过上限 %d", reader.read, versionBodyLimit)
	}
}

// TestCheckLatestInvalidResponses 覆盖空 tag、非法 JSON 与超限响应。
func TestCheckLatestInvalidResponses(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "空 tag", body: `{"tag_name":"   ","html_url":"https://example.com"}`},
		{name: "缺失 tag", body: `{"html_url":"https://example.com"}`},
		{name: "非法 JSON", body: `not-json`},
		// 超过 versionBodyLimit 的响应被 LimitReader 截断，解码必然失败。
		{name: "超限响应体", body: strings.Repeat(" ", versionBodyLimit+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := checkLatestAt(context.Background(), srv.Client(), srv.URL, "1.0.0")
			if err == nil {
				t.Fatal("非法响应应返回错误")
			}
			if strings.Contains(err.Error(), srv.URL) || strings.Contains(err.Error(), tc.body) {
				t.Fatalf("错误泄露响应体或 URL: %q", err.Error())
			}
		})
	}
}

// TestCheckLatestNilClient 验证 client 为 nil 时走 DefaultClient 分支。
//
// 使用已取消的上下文，使底层请求在发起前即失败；这样无需真实网络即可覆盖
// clientOrClose(nil) 分支，并确认取消上下文会触发错误。
func TestCheckLatestNilClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CheckLatest(ctx, nil, "1.0.0"); err == nil {
		t.Fatal("取消的上下文应返回错误")
	}
}
