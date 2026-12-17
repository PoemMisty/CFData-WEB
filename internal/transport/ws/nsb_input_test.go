package ws

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// nsbTestConfig 构造仅设置非标输入字段的配置。
func nsbTestConfig(file, sourceURL, mixed string, tls bool, fallbackPort int) config.File {
	cfg := config.Default()
	cfg.NSB.File = file
	cfg.NSB.SourceURL = sourceURL
	cfg.NSB.Mixed = mixed
	cfg.NSB.TLS = tls
	cfg.NSB.FallbackPort = fallbackPort
	return cfg
}

// fakeNSBReader 返回固定的读取/下载实现。
//
// files 按路径返回内容或错误；urls 按 URL 返回内容或错误。未命中的 key 返回空
// 内容，便于只关心调用参数的用例。
type fakeNSBReader struct {
	files     map[string][]byte
	fileErrs  map[string]error
	urls      map[string][]byte
	urlErrs   map[string]error
	fileCalls []string
	urlCalls  []string
}

// readFile 实现 readFile seam。
func (f *fakeNSBReader) readFile(path string) ([]byte, error) {
	f.fileCalls = append(f.fileCalls, path)
	if err := f.fileErrs[path]; err != nil {
		return nil, err
	}
	return f.files[path], nil
}

// fetch 实现 fetch seam。
func (f *fakeNSBReader) fetch(_ context.Context, rawURL string) ([]byte, error) {
	f.urlCalls = append(f.urlCalls, rawURL)
	if err := f.urlErrs[rawURL]; err != nil {
		return nil, err
	}
	return f.urls[rawURL], nil
}

// assertNSBEndpoints 比较端点主机与端口序列（忽略 OriginalInput 细节）。
func assertNSBEndpoints(t *testing.T, got []scan.Endpoint, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("端点数 = %d, want %d: got=%+v", len(got), len(want), got)
	}
	for i, host := range want {
		if got[i].Host != host {
			t.Fatalf("端点[%d].Host = %q, want %q (got=%+v)", i, got[i].Host, host, got)
		}
	}
}

// TestLoadNSBEndpointsMixedMergeOrder 验证混合输入、File、SourceURL 的合并顺序与去重。
func TestLoadNSBEndpointsMixedMergeOrder(t *testing.T) {
	fake := &fakeNSBReader{
		files: map[string][]byte{
			"/server/list.txt":   []byte("4.4.4.4"),
			"/server/direct.txt": []byte("5.5.5.5"),
		},
		urls: map[string][]byte{
			"https://list.example/a": []byte("3.3.3.3\n1.1.1.1:443"),
			"https://list.example/b": []byte("6.6.6.6\n1.1.1.1"),
		},
	}
	mixed := "1.1.1.1\n# 注释行\n\nhttps://list.example/a\n2.2.2.2:2053\n/server/list.txt\n"
	cfg := nsbTestConfig("/server/direct.txt", "https://list.example/b", mixed, true, 0)

	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{
		"1.1.1.1", "3.3.3.3", "2.2.2.2", "4.4.4.4", "5.5.5.5", "6.6.6.6",
	})
	// 手动文本在前、文件内容随后：2.2.2.2 位于混合 URL 之后、混合文件之前。
	if got[2].Port != 2053 {
		t.Fatalf("2.2.2.2 端口 = %d, want 2053", got[2].Port)
	}
	if got[0].Port != 443 || got[3].Port != 443 {
		t.Fatalf("缺省端口应按 TLS 取 443: %+v", got)
	}
}

// TestLoadNSBEndpointsFallbackPort 验证 fallbackPort=0 时按 TLS 取 443/80，非 0 用原值。
func TestLoadNSBEndpointsFallbackPort(t *testing.T) {
	cases := []struct {
		name string
		tls  bool
		port int
		want int
	}{
		{name: "TLS 缺省 443", tls: true, port: 0, want: 443},
		{name: "明文缺省 80", tls: false, port: 0, want: 80},
		{name: "显式端口", tls: true, port: 8443, want: 8443},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nsbTestConfig("", "", "1.1.1.1", tc.tls, tc.port)
			got, err := loadNSBEndpoints(context.Background(), cfg, nil, nil)
			if err != nil {
				t.Fatalf("loadNSBEndpoints 失败: %v", err)
			}
			if len(got) != 1 || got[0].Port != tc.want {
				t.Fatalf("端口 = %+v, want %d", got, tc.want)
			}
		})
	}
}

// TestLoadNSBEndpointsFileForms 验证 file://、~/、相对路径与 Windows 盘符的归一化。
func TestLoadNSBEndpointsFileForms(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("无法获取用户主目录，跳过 ~ 展开断言")
	}
	fake := &fakeNSBReader{}
	mixed := strings.Join([]string{
		"file:///tmp/a.txt",
		"~/b.txt",
		"./c.txt",
		"../d.txt",
		`C:\e.txt`,
	}, "\n")
	cfg := nsbTestConfig("", "", mixed, true, 0)
	if _, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile); err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	want := []string{"/tmp/a.txt", strings.TrimRight(home, "/") + "/b.txt", "./c.txt", "../d.txt", `C:\e.txt`}
	if len(fake.fileCalls) != len(want) {
		t.Fatalf("文件读取次数 = %d, want %d: %v", len(fake.fileCalls), len(want), fake.fileCalls)
	}
	for i := range want {
		if fake.fileCalls[i] != want[i] {
			t.Fatalf("文件路径[%d] = %q, want %q", i, fake.fileCalls[i], want[i])
		}
	}
}

// TestLoadNSBEndpointsSizeLimit 验证 URL 与文件内容超过上限时报错。
func TestLoadNSBEndpointsSizeLimit(t *testing.T) {
	oversized := make([]byte, nsbInputMaxBytes+1)
	t.Run("URL 超限", func(t *testing.T) {
		fake := &fakeNSBReader{urls: map[string][]byte{"https://big.example/list": oversized}}
		cfg := nsbTestConfig("", "https://big.example/list", "", true, 0)
		if _, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile); err == nil ||
			!strings.Contains(err.Error(), "上限") {
			t.Fatalf("URL 超限应报错，实际 %v", err)
		}
	})
	t.Run("文件超限", func(t *testing.T) {
		fake := &fakeNSBReader{files: map[string][]byte{"/big.txt": oversized}}
		cfg := nsbTestConfig("", "", "/big.txt", true, 0)
		if _, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile); err == nil ||
			!strings.Contains(err.Error(), "上限") {
			t.Fatalf("文件超限应报错，实际 %v", err)
		}
	})
}

// TestLoadNSBEndpointsErrors 验证读取失败带上下文、ctx 取消优先返回取消错误。
func TestLoadNSBEndpointsErrors(t *testing.T) {
	t.Run("混合 URL 失败", func(t *testing.T) {
		fake := &fakeNSBReader{urlErrs: map[string]error{"https://bad.example/list": errors.New("网络错误")}}
		cfg := nsbTestConfig("", "", "https://bad.example/list", true, 0)
		_, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
		if err == nil || !strings.Contains(err.Error(), "URL") || !strings.Contains(err.Error(), "网络错误") {
			t.Fatalf("错误缺少上下文: %v", err)
		}
	})
	t.Run("文件失败", func(t *testing.T) {
		fake := &fakeNSBReader{fileErrs: map[string]error{"/missing.txt": os.ErrNotExist}}
		cfg := nsbTestConfig("", "", "/missing.txt", true, 0)
		_, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
		if err == nil || !strings.Contains(err.Error(), "文件") {
			t.Fatalf("错误缺少上下文: %v", err)
		}
	})
	t.Run("ctx 取消", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		cfg := nsbTestConfig("", "", "1.1.1.1", true, 0)
		_, err := loadNSBEndpoints(ctx, cfg, nil, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

// TestLoadNSBEndpointsEmpty 验证仅注释/空行时返回空切片而非错误。
func TestLoadNSBEndpointsEmpty(t *testing.T) {
	cfg := nsbTestConfig("", "", "\n# 只有注释\n   \n", true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, nil, nil)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("应返回空切片，实际 %+v", got)
	}
}

// TestDefaultNSBReadFileRejectsNonRegular 验证默认读取实现拒绝目录。
func TestDefaultNSBReadFileRejectsNonRegular(t *testing.T) {
	if _, err := defaultNSBReadFile(t.TempDir()); err == nil {
		t.Fatal("读取目录应返回错误")
	}
}

// TestLoadNSBEndpointsBOMCRLF 验证文件/URL 内容去 BOM 并把 CRLF 统一为 LF。
func TestLoadNSBEndpointsBOMCRLF(t *testing.T) {
	content := []byte("\ufeff1.1.1.1\r\n2.2.2.2:2053\r\n# 注释\r\n")
	fake := &fakeNSBReader{urls: map[string][]byte{"https://list.example/crlf": content}}
	cfg := nsbTestConfig("", "https://list.example/crlf", "", true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"1.1.1.1", "2.2.2.2"})
	if got[0].Port != 443 || got[1].Port != 2053 {
		t.Fatalf("端口解析异常: %+v", got)
	}
}

// TestLoadNSBEndpointsSeparators 验证混合行支持多种分隔符与格式。
func TestLoadNSBEndpointsSeparators(t *testing.T) {
	mixed := strings.Join([]string{
		"1.1.1.1 443",
		"2.2.2.2:2053",
		"[2606:4700::1]:443",
		"3.3.3.3：8443",
		"4.4.4.4，9053",
		"5.5.5.5＃3080",
		"visa.cn",
		"2001:db8::1",
	}, "\n")
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, nil, nil)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{
		"1.1.1.1", "2.2.2.2", "2606:4700::1", "3.3.3.3", "4.4.4.4", "5.5.5.5", "visa.cn", "2001:db8::1",
	})
	ports := []int{443, 2053, 443, 8443, 9053, 3080, 443, 443}
	for i, port := range ports {
		if got[i].Port != port {
			t.Fatalf("端点[%d] 端口 = %d, want %d", i, got[i].Port, port)
		}
	}
}

// TestLoadNSBEndpointsFullWidthSpace 验证全角空格 U+3000 分隔 host/port（含行首尾与多处）。
func TestLoadNSBEndpointsFullWidthSpace(t *testing.T) {
	mixed := strings.Join([]string{
		"1.1.1.1　443",
		"　2.2.2.2　2053　",
		"visa.cn　8443 extra",
	}, "\n")
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, nil, nil)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"1.1.1.1", "2.2.2.2", "visa.cn"})
	ports := []int{443, 2053, 8443}
	for i, port := range ports {
		if got[i].Port != port {
			t.Fatalf("端点[%d] 端口 = %d, want %d", i, got[i].Port, port)
		}
	}
}

// TestLoadNSBEndpointsFullWidthComment 验证全角 ＃ 行首注释与行内 host＃port 分隔。
func TestLoadNSBEndpointsFullWidthComment(t *testing.T) {
	mixed := strings.Join([]string{
		"＃ 整行注释",
		"  ＃ 带前导空白的注释",
		"1.1.1.1＃443",
		"2.2.2.2",
	}, "\n")
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, nil, nil)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"1.1.1.1", "2.2.2.2"})
	if got[0].Port != 443 {
		t.Fatalf("行内全角 ＃ 应作为 host:port 分隔符，端口 = %d", got[0].Port)
	}
}

// TestLoadNSBEndpointsFileCommentsSkipped 验证文件内容行首 `#`/`＃` 注释整行跳过。
func TestLoadNSBEndpointsFileCommentsSkipped(t *testing.T) {
	fake := &fakeNSBReader{files: map[string][]byte{
		"/comments.txt": []byte("# 1.1.1.1\n＃2.2.2.2\n  # 9.9.9.9\n3.3.3.3\n"),
	}}
	cfg := nsbTestConfig("/comments.txt", "", "", true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"3.3.3.3"})
}

// TestLoadNSBEndpointsURLCommentsSkipped 验证 URL 下载内容行首注释同样跳过。
func TestLoadNSBEndpointsURLCommentsSkipped(t *testing.T) {
	fake := &fakeNSBReader{urls: map[string][]byte{
		"https://list.example/comments": []byte("1.1.1.1\n# 2.2.2.2\n"),
	}}
	cfg := nsbTestConfig("", "https://list.example/comments", "", true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"1.1.1.1"})
}

// TestLoadNSBEndpointsMixedSubSourceCommentsSkipped 验证 mixed 内 file:// 与服务端路径
// 子源中的行首注释同样跳过，且行内 `＃` 仍作为 host#port 分隔符。
func TestLoadNSBEndpointsMixedSubSourceCommentsSkipped(t *testing.T) {
	fake := &fakeNSBReader{files: map[string][]byte{
		"/mixed-comments.txt": []byte("# 5.5.5.5\n6.6.6.6\n"),
	}}
	mixed := strings.Join([]string{
		"file:///mixed-comments.txt",
		"/mixed-comments.txt",
		"# 7.7.7.7",
		"1.1.1.1＃443",
	}, "\n")
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	// file:// 与路径子源均读到 6.6.6.6，跨来源去重后只保留一个。
	assertNSBEndpoints(t, got, []string{"6.6.6.6", "1.1.1.1"})
	if got[0].Port != 443 || got[1].Port != 443 {
		t.Fatalf("端口解析异常: %+v", got)
	}
}

// TestLoadNSBContentCommentsNotCountedInvalid 验证纯注释内容不产生无效行计数。
func TestLoadNSBContentCommentsNotCountedInvalid(t *testing.T) {
	content := []byte("# 1.1.1.1\n＃2.2.2.2\n")
	endpoints, skipped, err := loadNSBContent(context.Background(), "文件", "/list", 443, func() ([]byte, error) {
		return content, nil
	})
	if err != nil {
		t.Fatalf("loadNSBContent 失败: %v", err)
	}
	if len(endpoints) != 0 {
		t.Fatalf("注释行不应解析出端点: %+v", endpoints)
	}
	if skipped != 0 {
		t.Fatalf("注释行不应计为无效行: skipped = %d", skipped)
	}
}

// TestRedactNSBUserinfo 验证 URL userinfo 被剥离而不影响其它文本。
func TestRedactNSBUserinfo(t *testing.T) {
	cases := map[string]string{
		`Get "https://user:pass@example.com/a": dial tcp`: `Get "https://example.com/a": dial tcp`,
		"https://example.com/list":                        "https://example.com/list",
		"读取失败":                                            "读取失败",
		"http://u:p@1.2.3.4:8080/x":                       "http://1.2.3.4:8080/x",
	}
	for input, want := range cases {
		if got := redactNSBUserinfo(input); got != want {
			t.Fatalf("redactNSBUserinfo(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestLoadNSBEndpointsURLUserinfoRedacted 验证下载错误中的 URL 凭据被脱敏。
func TestLoadNSBEndpointsURLUserinfoRedacted(t *testing.T) {
	withSecret := "https://user:secret@list.example/a"
	fake := &fakeNSBReader{urlErrs: map[string]error{
		withSecret: errors.New(`Get "https://user:secret@list.example/a": dial boom`),
	}}
	cfg := nsbTestConfig("", "", withSecret, true, 0)
	_, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err == nil {
		t.Fatal("下载失败应报错")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("错误文案泄漏凭据: %v", err)
	}
}

// TestLoadNSBContentInvalidLineCount 验证整段无效内容逐行计数、注释与空行不计。
func TestLoadNSBContentInvalidLineCount(t *testing.T) {
	content := []byte("foo bar\nnot-an-ip\n# 注释\n\n1.2.3.4/24\n")
	endpoints, skipped, err := loadNSBContent(context.Background(), "文件", "/list", 443, func() ([]byte, error) {
		return content, nil
	})
	if err != nil {
		t.Fatalf("loadNSBContent 失败: %v", err)
	}
	if len(endpoints) != 0 {
		t.Fatalf("不应解析出端点: %+v", endpoints)
	}
	// foo bar 与 not-an-ip 各计 1；CIDR 行计 1；注释/空行不计。
	if skipped != 3 {
		t.Fatalf("skipped = %d, want 3", skipped)
	}
}

// TestLoadNSBEndpointsFileURL 验证 file:// 只允许空主机/localhost 并解码百分号。
func TestLoadNSBEndpointsFileURL(t *testing.T) {
	fake := &fakeNSBReader{}
	cfg := nsbTestConfig("", "", "file://localhost/tmp/a%20b.txt", true, 0)
	if _, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile); err != nil {
		t.Fatalf("file://localhost 应成功: %v", err)
	}
	if len(fake.fileCalls) != 1 || fake.fileCalls[0] != "/tmp/a b.txt" {
		t.Fatalf("路径解码异常: %v", fake.fileCalls)
	}

	cfg = nsbTestConfig("", "", "file://evil.example/tmp/a.txt", true, 0)
	if _, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile); err == nil {
		t.Fatal("file:// 非本机主机应报错")
	}
}

// TestLoadNSBEndpointsUNC 验证 UNC 路径按服务端文件读取。
func TestLoadNSBEndpointsUNC(t *testing.T) {
	fake := &fakeNSBReader{}
	cfg := nsbTestConfig("", "", `\\server\share\list.txt`, true, 0)
	if _, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile); err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.fileCalls) != 1 || fake.fileCalls[0] != `\\server\share\list.txt` {
		t.Fatalf("UNC 路径异常: %v", fake.fileCalls)
	}
}

// TestLoadNSBEndpointsCIDRSkipAndLog 验证 CIDR/无效行跳过并汇总记录，不中断加载。
func TestLoadNSBEndpointsCIDRSkipAndLog(t *testing.T) {
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, format)
	}
	mixed := "1.2.3.4/24\n# 注释\n1.1.1.1\nfoo bar\nfd00::/8\n"
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpointsWithLog(context.Background(), cfg, nil, nil, logf)
	if err != nil {
		t.Fatalf("loadNSBEndpointsWithLog 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"1.1.1.1"})
	if len(logs) != 1 || !strings.Contains(logs[0], "跳过") {
		t.Fatalf("缺少跳过汇总日志: %v", logs)
	}
}

// TestLoadNSBEndpointsURLTargets 验证根路径 URL 作为扫描目标且不触发下载。
func TestLoadNSBEndpointsURLTargets(t *testing.T) {
	mixed := strings.Join([]string{
		"https://1.2.3.4",
		"https://1.2.3.4:2053",
		"http://example.com",
		"HTTPS://[2606:4700::1]",
		"https://ex.com/",
		"https://ex.com/?x=1",
		"https://ex.com/#frag",
	}, "\n")
	fake := &fakeNSBReader{}
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.urlCalls) != 0 {
		t.Fatalf("根路径 URL 不应下载，实际调用 %v", fake.urlCalls)
	}
	assertNSBEndpoints(t, got, []string{"1.2.3.4", "1.2.3.4", "example.com", "2606:4700::1", "ex.com"})
	ports := []int{443, 2053, 80, 443, 443}
	for i, port := range ports {
		if got[i].Port != port {
			t.Fatalf("端点[%d] 端口 = %d, want %d", i, got[i].Port, port)
		}
	}
	if got[0].OriginalInput != "https://1.2.3.4" {
		t.Fatalf("OriginalInput = %q, want 原始行", got[0].OriginalInput)
	}
}

// TestLoadNSBEndpointsURLDownload 验证非根路径 URL 触发下载并按内容解析。
func TestLoadNSBEndpointsURLDownload(t *testing.T) {
	fake := &fakeNSBReader{urls: map[string][]byte{
		"https://example.com/list.txt":    []byte("9.9.9.9\n8.8.8.8"),
		"https://1.2.3.4/list":            []byte("9.9.9.9\n"),
		"https://example.com/%6cist2.txt": []byte("7.7.7.7\n"),
	}}
	mixed := strings.Join([]string{
		"https://example.com/list.txt",
		"https://1.2.3.4/list",
		"https://example.com/%6cist2.txt",
	}, "\n")
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.urlCalls) != 3 {
		t.Fatalf("下载调用次数 = %d, want 3: %v", len(fake.urlCalls), fake.urlCalls)
	}
	assertNSBEndpoints(t, got, []string{"9.9.9.9", "8.8.8.8", "7.7.7.7"})
}

// TestLoadNSBEndpointsURLInvalid 验证非法 URL（空主机/越界端口）按无效行跳过。
func TestLoadNSBEndpointsURLInvalid(t *testing.T) {
	mixed := "https://ex.com:99999\nhttps:///path\n1.1.1.1\n"
	fake := &fakeNSBReader{}
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.urlCalls) != 0 {
		t.Fatalf("非法 URL 不应下载: %v", fake.urlCalls)
	}
	assertNSBEndpoints(t, got, []string{"1.1.1.1"})
}

// TestLoadNSBEndpointsURLFirstMulticolumnCSV 验证首列为 URL 的多列 CSV 不触发
// 下载，而是回退解析字段提取全部合法 host:port。
func TestLoadNSBEndpointsURLFirstMulticolumnCSV(t *testing.T) {
	line := "https://out.asources.com,211.72.203.65,443,https,,asources.com,CN,Taipei,https://out.asources.com,Data"
	fake := &fakeNSBReader{}
	cfg := nsbTestConfig("", "", line, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.urlCalls) != 0 {
		t.Fatalf("首列为 URL 的多列 CSV 不应下载: %v", fake.urlCalls)
	}
	assertNSBEndpoints(t, got, []string{"211.72.203.65", "out.asources.com"})
	for _, ep := range got {
		if ep.Port != 443 {
			t.Fatalf("端点 %+v 端口应为 443", ep)
		}
	}
}

// TestLoadNSBEndpointsURLCheckDoesNotAbort 验证非法主机 URL 与无法提取端点的
// URL 行只跳过、不触发下载也不中断整个混合输入加载。
func TestLoadNSBEndpointsURLCheckDoesNotAbort(t *testing.T) {
	mixed := "https://bad_host/path\nhttps:///path\nhttps://1.2.3.4/list\n1.1.1.1\n"
	fake := &fakeNSBReader{urls: map[string][]byte{"https://1.2.3.4/list": []byte("9.9.9.9")}}
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.urlCalls) != 1 || fake.urlCalls[0] != "https://1.2.3.4/list" {
		t.Fatalf("仅合法非根 URL 应下载，实际 %v", fake.urlCalls)
	}
	assertNSBEndpoints(t, got, []string{"9.9.9.9", "1.1.1.1"})
}

// TestLoadNSBEndpointsIPv6URLForms 验证非规范 IPv6（展开/前导零/大写）URL 的
// 根路径仍作扫描目标、非根路径仍触发下载，且输出 canonical IPv6。
func TestLoadNSBEndpointsIPv6URLForms(t *testing.T) {
	root := "https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/"
	scanURL := "https://[2001:0db8:0:0:0:0:0:1]"
	downloadURL := "https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:8443/list"
	fake := &fakeNSBReader{urls: map[string][]byte{
		downloadURL: []byte("[2001:db8::2]:8443\n"),
	}}
	mixed := strings.Join([]string{root, scanURL, downloadURL}, "\n")
	cfg := nsbTestConfig("", "", mixed, true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.urlCalls) != 1 || fake.urlCalls[0] != downloadURL {
		t.Fatalf("非规范 IPv6 下载 URL 应触发下载，实际 %v", fake.urlCalls)
	}
	assertNSBEndpoints(t, got, []string{"2001:db8::1", "2001:db8::2"})
	for _, ep := range got {
		if ep.Port != 443 && ep.Port != 8443 {
			t.Fatalf("IPv6 端点端口异常: %+v", ep)
		}
	}
}

// TestParseNSBURLLineDownloadHostValidation 直接覆盖下载源与根路径目标的主机
// 校验差异：下载源接受单标签内网主机与合法 IP/非规范 IPv6，拒绝伪主机字符；
// 根路径目标仍按扫描主机规则要求完整域名或 IP。
func TestParseNSBURLLineDownloadHostValidation(t *testing.T) {
	tests := []struct {
		name         string
		line         string
		wantOK       bool
		wantDownload bool
		wantHost     string
		wantPort     int
	}{
		{name: "localhost 下载", line: "http://localhost:8080/list.txt", wantOK: true, wantDownload: true},
		{name: "单标签主机下载", line: "http://myserver:8080/list.txt", wantOK: true, wantDownload: true},
		{name: "单标签主机缺省端口下载", line: "https://myserver/list", wantOK: true, wantDownload: true},
		{name: "结尾点主机下载", line: "http://myserver./list", wantOK: true, wantDownload: true},
		{name: "localhost 根路径拒绝", line: "http://localhost:8080/", wantOK: false},
		{name: "myserver 裸根路径拒绝", line: "http://myserver", wantOK: false},
		{name: "完整域名根路径接受", line: "https://example.com/", wantOK: true, wantHost: "example.com", wantPort: 443},
		{name: "逗号伪主机拒绝", line: "https://example.com,9.9.9.9/list.txt", wantOK: false},
		{name: "空格伪主机拒绝", line: "https://bad host/list.txt", wantOK: false},
		{name: "下划线主机拒绝", line: "https://bad_host/list.txt", wantOK: false},
		{name: "控制字符主机拒绝", line: "https://bad\x01host/list.txt", wantOK: false},
		{name: "非法端口拒绝", line: "http://localhost:99999/list.txt", wantOK: false},
		{name: "百分号伪主机拒绝", line: "http://bad%host/list.txt", wantOK: false},
		{name: "非 IP 主机带 zone 拒绝", line: "http://myserver%25eth0/list.txt", wantOK: false},
		{name: "带 zone 的 link-local IPv6 下载", line: "http://[fe80::1%25eth0]:8080/list", wantOK: true, wantDownload: true},
		{name: "非规范 IPv6 下载", line: "https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:8443/list", wantOK: true, wantDownload: true},
		{name: "IPv6 根路径规范化", line: "https://[2001:0db8:0:0:0:0:0:1]/", wantOK: true, wantHost: "2001:db8::1", wantPort: 443},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep, download, ok := parseNSBURLLine(tt.line)
			if ok != tt.wantOK || download != tt.wantDownload {
				t.Fatalf("parseNSBURLLine(%q) = (ok=%v, download=%v)，期望 (ok=%v, download=%v)",
					tt.line, ok, download, tt.wantOK, tt.wantDownload)
			}
			if !ok || download {
				return
			}
			if ep.Host != tt.wantHost || ep.Port != tt.wantPort {
				t.Fatalf("根路径端点 = %+v，期望 host=%q port=%d", ep, tt.wantHost, tt.wantPort)
			}
		})
	}
}

// TestLoadNSBMixedDownloadSingleLabelHosts 验证 loadNSBMixed/mixed 加载中单标签
// 内网主机下载 URL 走下载分支，根路径单标签仍被跳过，伪主机不触发下载，CSV
// 首列 URL 仍回退提取行内 host:port。
func TestLoadNSBMixedDownloadSingleLabelHosts(t *testing.T) {
	fake := &fakeNSBReader{urls: map[string][]byte{
		"http://localhost:8080/list.txt":        []byte("9.9.9.9\n"),
		"http://myserver:8080/list.txt":         []byte("8.8.8.8\n"),
		"http://[fe80::1%25eth0]:8080/list.txt": []byte("6.6.6.6\n"),
	}}
	csvLine := "https://out.asources.com,211.72.203.65,443,https,,asources.com,CN"
	pseudoComma := "https://127.0.0.1,7.7.7.7/list.txt"
	lines := []string{
		"http://localhost:8080/list.txt",
		"http://myserver:8080/list.txt",
		"http://[fe80::1%25eth0]:8080/list.txt",
		"http://localhost:8080/",
		"http://myserver",
		"https://bad host/list.txt",
		pseudoComma,
		csvLine,
	}
	fallback := 443
	var got []scan.Endpoint
	add := func(endpoints []scan.Endpoint) { got = append(got, endpoints...) }
	skipped, err := loadNSBMixed(context.Background(), strings.Join(lines, "\n"), fallback, fake.fetch, fake.readFile, add)
	if err != nil {
		t.Fatalf("loadNSBMixed 失败: %v", err)
	}
	wantCalls := []string{
		"http://localhost:8080/list.txt",
		"http://myserver:8080/list.txt",
		"http://[fe80::1%25eth0]:8080/list.txt",
	}
	if len(fake.urlCalls) != len(wantCalls) {
		t.Fatalf("下载调用 = %v，期望仅 %v", fake.urlCalls, wantCalls)
	}
	for i := range wantCalls {
		if fake.urlCalls[i] != wantCalls[i] {
			t.Fatalf("下载调用[%d] = %q，期望 %q", i, fake.urlCalls[i], wantCalls[i])
		}
	}
	hosts := make(map[string]bool, len(got))
	for _, ep := range got {
		hosts[ep.Host] = true
	}
	for _, wantHost := range []string{"9.9.9.9", "8.8.8.8", "6.6.6.6", "211.72.203.65", "out.asources.com"} {
		if !hosts[wantHost] {
			t.Fatalf("缺少端点 %q，got=%+v", wantHost, got)
		}
	}
	if skipped == 0 {
		t.Fatal("根路径单标签/空白伪主机等无效行应计入跳过")
	}
}

// TestLoadNSBEndpointsURLQuery 验证 URL 查询串原样参与下载。
func TestLoadNSBEndpointsURLQuery(t *testing.T) {
	fake := &fakeNSBReader{urls: map[string][]byte{"https://example.com/list.txt?a=1&b=2": []byte("1.1.1.1")}}
	cfg := nsbTestConfig("", "", "https://example.com/list.txt?a=1&b=2", true, 0)
	if _, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile); err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	if len(fake.urlCalls) != 1 || fake.urlCalls[0] != "https://example.com/list.txt?a=1&b=2" {
		t.Fatalf("URL 未原样下载: %v", fake.urlCalls)
	}
}

// TestLoadNSBEndpointsDedupeAcrossSources 验证域名大小写/尾点差异跨来源去重。
func TestLoadNSBEndpointsDedupeAcrossSources(t *testing.T) {
	fake := &fakeNSBReader{files: map[string][]byte{"/list.txt": []byte("example.com.\nexample.com:443")}}
	cfg := nsbTestConfig("/list.txt", "", "EXAMPLE.com", true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"example.com"})
}

// TestLoadNSBEndpointsCIDRInFile 验证文件内容中的 CIDR 行被剔除。
func TestLoadNSBEndpointsCIDRInFile(t *testing.T) {
	fake := &fakeNSBReader{files: map[string][]byte{"/list.txt": []byte("1.2.3.4/24\n1.1.1.1\n")}}
	cfg := nsbTestConfig("/list.txt", "", "", true, 0)
	got, err := loadNSBEndpoints(context.Background(), cfg, fake.fetch, fake.readFile)
	if err != nil {
		t.Fatalf("loadNSBEndpoints 失败: %v", err)
	}
	assertNSBEndpoints(t, got, []string{"1.1.1.1"})
}

// TestDefaultNSBFetchNon2xx 验证默认下载实现拒绝非 2xx。
func TestDefaultNSBFetchNon2xx(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	if _, err := defaultNSBFetch(context.Background(), server.URL); err == nil ||
		!strings.Contains(err.Error(), "非 2xx") {
		t.Fatalf("非 2xx 应报错，实际 %v", err)
	}
}

// TestDefaultNSBReadFileSizeLimit 验证默认文件读取实现限制 8 MiB。
func TestDefaultNSBReadFileSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.txt")
	if err := os.WriteFile(path, make([]byte, nsbInputMaxBytes+1), 0o600); err != nil {
		t.Fatalf("写入大文件失败: %v", err)
	}
	if _, err := defaultNSBReadFile(path); err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("超限文件应报错，实际 %v", err)
	}
}
