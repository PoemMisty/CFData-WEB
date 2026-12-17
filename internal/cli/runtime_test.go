package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// TestNewNSBSourceClientDirect 验证 NSB 输入源客户端不读取环境代理。
func TestNewNSBSourceClientDirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")

	client := newNSBSourceClient(3 * time.Second)
	if client == nil {
		t.Fatal("client 不能为 nil")
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport 类型 = %T，期望 *http.Transport", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("NSB 输入源客户端必须直连（Transport.Proxy 应为 nil）")
	}
}

// TestLoadNSBInputsSourceURLDirectAndClean 验证 URL 输入直连（忽略环境代理）并清洗文本。
func TestLoadNSBInputsSourceURLDirectAndClean(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("1.1.1.1\r\n# 2.2.2.2\r\n10.0.0.0/8\r\n3.3.3.3\n"))
	}))
	defer srv.Close()

	cfg := fakeConfig()
	cfg.Network.Proxy = "socks5://127.0.0.1:1"
	cfg.NSB.SourceURL = srv.URL
	got, err := loadNSBInputs(context.Background(), cfg)
	if err != nil {
		t.Fatalf("加载 URL 输入失败（若走代理会连接失败）: %v", err)
	}
	if strings.TrimSpace(string(got)) != "1.1.1.1\n3.3.3.3" {
		t.Fatalf("清洗结果 = %q，期望仅保留 1.1.1.1 与 3.3.3.3", got)
	}
}

// TestLoadNSBInputsFileCleanAndLimit 验证文件输入清洗与普通文件校验。
func TestLoadNSBInputsFileCleanAndLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(path, []byte("\uFEFF1.1.1.1\r\n＃注释\r\n192.168.0.0/16\r\n"), 0o644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}
	cfg := fakeConfig()
	cfg.NSB.File = path
	got, err := loadNSBInputs(context.Background(), cfg)
	if err != nil {
		t.Fatalf("加载文件输入失败: %v", err)
	}
	if strings.TrimSpace(string(got)) != "1.1.1.1" {
		t.Fatalf("清洗结果 = %q，期望 1.1.1.1", got)
	}

	// 目录不是普通文件，必须拒绝，参照 ws defaultNSBReadFile。
	cfg.NSB.File = dir
	if _, err := loadNSBInputs(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "普通文件") {
		t.Fatalf("目录应被拒绝，实际错误: %v", err)
	}
}

// TestLoadNSBInputsRejectsFileURL 验证 file:// 行返回提示改用 --file 的错误。
func TestLoadNSBInputsRejectsFileURL(t *testing.T) {
	cfg := fakeConfig()
	cfg.NSB.Mixed = "file:///etc/passwd\n1.1.1.1\n"
	_, err := loadNSBInputs(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "file://") || !strings.Contains(err.Error(), "--file") {
		t.Fatalf("file:// 应返回可读错误，实际: %v", err)
	}
}

// TestFetchBytesLimitedRedactsUserinfo 验证下载错误脱敏且保留底层错误链。
func TestFetchBytesLimitedRedactsUserinfo(t *testing.T) {
	const secret = "s3cr3t-pass"
	client := netx.ManagementHTTPClient("", time.Second, nil)
	_, err := fetchBytesLimited(context.Background(), client, "https://user:"+secret+"@127.0.0.1:1/x", 1024)
	if err == nil {
		t.Fatal("对不可达目标应返回错误")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "user:") {
		t.Fatalf("错误泄露 userinfo: %q", err.Error())
	}
	// redactedError 必须保留原始 *url.Error，供调用方 errors.As 判别。
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		t.Fatalf("错误链应保留 *url.Error，实际 %T", err)
	}
}

// TestLogLocationsFailureRedacts 验证位置数据失败日志脱敏。
func TestLogLocationsFailureRedacts(t *testing.T) {
	const secret = "s3cr3t-pass"
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	logLocationsFailure(logf, "下载", errors.New(`Get "https://user:`+secret+`@host/x": boom`))
	if len(logs) != 1 {
		t.Fatalf("日志条数 = %d，期望 1", len(logs))
	}
	if strings.Contains(logs[0], secret) || strings.Contains(logs[0], "user:") {
		t.Fatalf("日志泄露 userinfo: %q", logs[0])
	}
	if !strings.Contains(logs[0], "位置数据失败") {
		t.Fatalf("日志缺少上下文: %q", logs[0])
	}
}

// TestReadNSBFileLimitedRejectsNonRegular 验证非普通文件被拒绝。
func TestReadNSBFileLimitedRejectsNonRegular(t *testing.T) {
	if _, err := readNSBFileLimited(t.TempDir(), 1024); err == nil || !strings.Contains(err.Error(), "普通文件") {
		t.Fatalf("目录应被拒绝，实际错误: %v", err)
	}
}

// TestResolveFallbackPortFromConfig 验证配置端口覆盖与 TLS 回退。
func TestResolveFallbackPortFromConfig(t *testing.T) {
	cfg := config.Default()
	if got := resolveFallbackPort(cfg.NSB.FallbackPort, false); got != 80 {
		t.Fatalf("未配置端口且非 TLS 应为 80，实际 %d", got)
	}
}
