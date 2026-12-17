package ws

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// roundTripFunc 把函数适配为 http.RoundTripper，便于注入请求/读取失败。
type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip 实现 http.RoundTripper。
func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// errorReader 是读取时始终返回错误的 io.Reader。
type errorReader struct{}

// Read 返回固定读取错误。
func (errorReader) Read([]byte) (int, error) {
	return 0, errors.New("read boom")
}

// TestOfficialSource 验证 v4/v6/非法类型都返回带缓存的文件优先来源。
func TestOfficialSource(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// ipType 是输入类型。
		ipType int
		// wantFile 是期望本地文件。
		wantFile string
		// wantURL 是期望下载地址。
		wantURL string
	}{
		{name: "v4", ipType: 4, wantFile: officialIPsV4File, wantURL: officialIPsV4URL},
		{name: "v6", ipType: 6, wantFile: officialIPsV6File, wantURL: officialIPsV6URL},
		{name: "非法回退 v4", ipType: 9, wantFile: officialIPsV4File, wantURL: officialIPsV4URL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src, ok := officialSource(tc.ipType).(scan.FileOrURLSource)
			if !ok {
				t.Fatalf("来源类型 = %T，期望 scan.FileOrURLSource", officialSource(tc.ipType))
			}
			if src.LocalPath != tc.wantFile || src.URL != tc.wantURL || !src.Cache {
				t.Fatalf("来源字段异常: %+v", src)
			}
		})
	}
}

// TestOfficialSourceWithClient 验证官方来源按入参注入 HTTP 客户端。
func TestOfficialSourceWithClient(t *testing.T) {
	sentinel := &http.Client{Timeout: time.Second}
	src, ok := officialSourceWithClient(4, sentinel).(scan.FileOrURLSource)
	if !ok {
		t.Fatalf("来源类型 = %T，期望 scan.FileOrURLSource", officialSourceWithClient(4, sentinel))
	}
	if src.Client != sentinel {
		t.Fatal("来源应注入传入的 HTTP 客户端")
	}
}

// unwrapSourceWithClient 解包 sourceWithClient 并返回内部 FileOrURLSource 与 client。
func unwrapSourceWithClient(t *testing.T, src scan.Source) (scan.FileOrURLSource, *http.Client) {
	t.Helper()
	wrapped, ok := src.(sourceWithClient)
	if !ok {
		t.Fatalf("来源类型 = %T，期望 sourceWithClient", src)
	}
	inner, ok := wrapped.inner.(scan.FileOrURLSource)
	if !ok {
		t.Fatalf("内部来源类型 = %T，期望 scan.FileOrURLSource", wrapped.inner)
	}
	return inner, wrapped.client
}

// TestOfficialHandlerSourceUsesManagementClient 验证默认 sourceFor 注入管理面 client。
func TestOfficialHandlerSourceUsesManagementClient(t *testing.T) {
	h := newOfficialHandlers(nil, nil, nil, nil, nil)
	inner, client := unwrapSourceWithClient(t, h.sourceFor(4))
	if inner.Client == nil || client == nil {
		t.Fatal("处理器默认来源应注入管理面 HTTP 客户端")
	}
	if inner.Client != client {
		t.Fatal("内部来源与包装器应共享同一 client 以便关闭空闲连接")
	}
}

// closeTrackingTransport 是统计 CloseIdleConnections 调用的测试 Transport。
type closeTrackingTransport struct {
	// closed 记录 CloseIdleConnections 被调用次数；测试为单 goroutine，无需加锁。
	closed int
}

// RoundTrip 实现 http.RoundTripper；本测试不发起真实请求。
func (t *closeTrackingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not used")
}

// CloseIdleConnections 记录一次关闭调用。
func (t *closeTrackingTransport) CloseIdleConnections() {
	t.closed++
}

// TestSourceWithClientClosesIdleConnections 验证 Load 后释放 client 空闲连接。
func TestSourceWithClientClosesIdleConnections(t *testing.T) {
	spy := &closeTrackingTransport{}
	src := sourceWithClient{
		inner:  scan.BytesSource([]byte("payload")),
		client: &http.Client{Transport: spy},
	}
	data, err := src.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if string(data) != "payload" {
		t.Fatalf("内容 = %q，期望 payload", data)
	}
	if spy.closed != 1 {
		t.Fatalf("CloseIdleConnections 调用次数 = %d，期望 1", spy.closed)
	}

	// 失败路径同样应释放连接。
	spy.closed = 0
	failSrc := sourceWithClient{
		inner:  scan.FileOrURLSource{LocalPath: filepath.Join(t.TempDir(), "missing.txt")},
		client: &http.Client{Transport: spy},
	}
	if _, err := failSrc.Load(context.Background()); err == nil {
		t.Fatal("缺失文件且无 URL 应返回错误")
	}
	if spy.closed != 1 {
		t.Fatalf("失败路径 CloseIdleConnections 调用次数 = %d，期望 1", spy.closed)
	}
}

// TestLoadLocationsWithManagerUsesProxy 验证位置数据下载经运行期代理且失败降级。
func TestLoadLocationsWithManagerUsesProxy(t *testing.T) {
	cleanupRuntimeFile(t, locationsAssetPath)
	cleanupRuntimeFile(t, locationsCachePath)
	var hits int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		// 对 CONNECT/普通请求统一返回 500，触发下载失败降级。
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer proxy.Close()

	mgr := &proxycfg.Manager{}
	if err := mgr.Set(proxy.URL); err != nil {
		t.Fatalf("设置代理失败: %v", err)
	}
	if loc := loadLocationsWithManager(context.Background(), mgr, nil); loc != nil {
		t.Fatalf("下载失败应返回 nil，实际 %+v", loc)
	}
	if hits == 0 {
		t.Fatal("位置数据下载应经代理（代理未收到请求）")
	}
}

// TestDialerFor 验证自定义 DNS 规范化与空列表回退内置默认 DNS。
func TestDialerFor(t *testing.T) {
	cfg := config.Default()
	cfg.Network.DNS = "1.1.1.1, 8.8.8.8"
	dialer := dialerFor(cfg)
	if dialer == nil || dialer.Resolver == nil {
		t.Fatal("非空 DNS 应构造 resolver")
	}

	// 空/全空白 DNS 应回退内置强制默认 DNS，且不再依赖任何日志回调。
	cfg.Network.DNS = "   "
	cfg.Network.DNSForced = true
	dialer = dialerFor(cfg)
	if dialer == nil || dialer.Resolver == nil {
		t.Fatalf("空 DNS 应回退内置强制默认 DNS: %+v", dialer)
	}

	cfg.Network.DNSForced = false
	if dialer := dialerFor(cfg); dialer == nil || dialer.Resolver == nil {
		t.Fatal("非强制空 DNS 仍应使用内置强制默认 DNS")
	}
	if _, ok := any(netx.NewDialer(0, nil)).(*netx.Dialer); !ok {
		t.Fatal("netx.NewDialer 类型断言失败")
	}
}

// TestLoadLocationsAssetSuccess 验证运行基准目录下的资产优先读取。
func TestLoadLocationsAssetSuccess(t *testing.T) {
	writeRuntimeFile(t, locationsAssetPath, []byte(`[{"iata":"HKG","city":"Hong Kong"}]`), 0o644)
	loc := loadLocations(context.Background(), nil)
	if loc == nil {
		t.Fatal("入库 assets/locations.json 应可加载")
	}
	if _, ok := loc.Lookup("HKG"); !ok {
		t.Fatal("入库位置表应包含 HKG")
	}
}

// TestLoadLocationsAssetParseError 验证资产存在但解析失败时降级为 nil 并记日志。
func TestLoadLocationsAssetParseError(t *testing.T) {
	writeRuntimeFile(t, locationsAssetPath, []byte("{bad"), 0o644)
	logf, logCh := newLogSink(4)
	if loc := loadLocationsWith(context.Background(), logf, func(context.Context, string) ([]byte, error) {
		t.Fatal("资产解析失败不应触发下载")
		return nil, nil
	}); loc != nil {
		t.Fatalf("解析失败应返回 nil，实际 %+v", loc)
	}
	assertLocationLog(t, logCh)
}

// TestLoadLocationsDownloadSuccess 验证资产缺失时下载并缓存到运行基准目录。
func TestLoadLocationsDownloadSuccess(t *testing.T) {
	cleanupRuntimeFile(t, locationsCachePath)
	cleanupRuntimeFile(t, locationsAssetPath)
	const body = `[{"iata":"HKG","city":"Hong Kong"}]`
	loc := loadLocationsWith(context.Background(), nil, func(_ context.Context, url string) ([]byte, error) {
		if url != geo.DefaultLocationsURL {
			t.Fatalf("fetch 应使用 geo 默认 URL，实际 %q", url)
		}
		return []byte(body), nil
	})
	if loc == nil {
		t.Fatal("下载成功应返回位置表")
	}
	if _, ok := loc.Lookup("HKG"); !ok {
		t.Fatal("下载的位置表应包含 HKG")
	}
	cached, err := os.ReadFile(runtimepath.Resolve(locationsCachePath))
	if err != nil {
		t.Fatalf("下载成功后应缓存 locations.json: %v", err)
	}
	if string(cached) != body {
		t.Fatalf("缓存内容 = %q，期望 %q", cached, body)
	}
}

// TestLoadLocationsDownloadFailure 验证下载失败/无 fetch 时降级为 nil 并记日志。
func TestLoadLocationsDownloadFailure(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// fetch 是注入的下载函数。
		fetch func(context.Context, string) ([]byte, error)
	}{
		{name: "下载错误", fetch: func(context.Context, string) ([]byte, error) { return nil, errors.New("boom") }},
		{name: "fetch 为 nil", fetch: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cleanupRuntimeFile(t, locationsAssetPath)
			cleanupRuntimeFile(t, locationsCachePath)
			logf, logCh := newLogSink(4)
			if loc := loadLocationsWith(context.Background(), logf, tc.fetch); loc != nil {
				t.Fatalf("下载失败应返回 nil，实际 %+v", loc)
			}
			assertLocationLog(t, logCh)
		})
	}
}

// assertLocationLog 断言位置数据失败日志已写入且已脱敏（无真实换行）。
func assertLocationLog(t *testing.T, logCh <-chan string) {
	t.Helper()
	select {
	case line := <-logCh:
		if !strings.Contains(line, "位置数据失败") {
			t.Fatalf("日志缺少固定说明: %q", line)
		}
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("日志含未转义换行: %q", line)
		}
	default:
		t.Fatal("位置数据失败应写日志")
	}
}

// TestLogLocationsFailureNilLogf 验证 nil logf 时安全返回。
func TestLogLocationsFailureNilLogf(t *testing.T) {
	logLocationsFailure(nil, "读取", errors.New("boom"))
}

// TestFetchLocations 覆盖请求构造/状态码/网络/读取失败与成功。
func TestFetchLocations(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("locations"))
	}))
	defer server.Close()

	data, err := fetchLocations(context.Background(), http.DefaultClient, server.URL)
	if err != nil || string(data) != "locations" {
		t.Fatalf("成功下载异常: data=%q err=%v", data, err)
	}

	if _, err := fetchLocations(context.Background(), http.DefaultClient, "://bad"); err == nil {
		t.Fatal("非法 URL 应报错")
	}

	failStatus := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("x"))}, nil
	})}
	if _, err := fetchLocations(context.Background(), failStatus, "http://example"); err == nil {
		t.Fatal("非 2xx 应报错")
	}

	netErr := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial boom")
	})}
	if _, err := fetchLocations(context.Background(), netErr, "http://example"); err == nil {
		t.Fatal("请求失败应报错")
	}

	readErr := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(errorReader{})}, nil
	})}
	if _, err := fetchLocations(context.Background(), readErr, "http://example"); err == nil {
		t.Fatal("读取失败应报错")
	}
}

// TestFetchLocationsOversize 验证响应体超过 locationsMaxBytes 时返回错误。
func TestFetchLocationsOversize(t *testing.T) {
	body := strings.Repeat("a", locationsMaxBytes+1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	if _, err := fetchLocations(context.Background(), http.DefaultClient, server.URL); err == nil {
		t.Fatal("超过大小上限应报错")
	}
}

// TestDefaultLocationsFetch 验证默认下载函数使用本地 HTTP 服务。
func TestDefaultLocationsFetch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()
	data, err := defaultLocationsFetch(context.Background(), server.URL)
	if err != nil || string(data) != "[]" {
		t.Fatalf("默认下载失败: data=%q err=%v", data, err)
	}
}
