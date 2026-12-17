package cli

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/proxycheck"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// proxyCheckFixture 记录检测 seam 的调用情况。
type proxyCheckFixture struct {
	// calls 是 detectProxyCountry 被调用次数。
	calls int
	// proxy 是构造管理面客户端时传入的代理地址。
	proxy string
	// det 是检测返回值。
	det proxycheck.Detection
	// clientUsed 表示 detect 收到的 client 是否非 nil。
	clientUsed bool
	// ua 是 detect 收到的 User-Agent。
	ua string
}

// installProxyCheck 用确定性 seam 替换检测与 HTTP 客户端构造。
func installProxyCheck(a *app, det proxycheck.Detection) *proxyCheckFixture {
	fx := &proxyCheckFixture{det: det}
	a.deps.newHTTPClient = func(cfg config.File, _ time.Duration, _ func(string, ...any)) *http.Client {
		fx.proxy = cfg.Network.Proxy
		return &http.Client{}
	}
	a.deps.detectProxyCountry = func(_ context.Context, client *http.Client, ua string) proxycheck.Detection {
		fx.calls++
		fx.clientUsed = client != nil
		fx.ua = ua
		return fx.det
	}
	return fx
}

// TestEnsureProxyCountrySkipGeo 验证 skipGeo 打印跳过提示且不发起检测。
func TestEnsureProxyCountrySkipGeo(t *testing.T) {
	a, out, _ := newTestApp()
	fx := installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	cfg := fakeConfig()
	cfg.Runtime.SkipGeo = true
	if err := a.ensureProxyCountry(context.Background(), cfg); err != nil {
		t.Fatalf("skipGeo 应放行: %v", err)
	}
	if fx.calls != 0 {
		t.Fatalf("skipGeo 不应调用检测，实际 %d 次", fx.calls)
	}
	if !strings.Contains(out.String(), "跳过地区/代理环境验证") {
		t.Fatalf("缺少跳过提示: %q", out.String())
	}
}

// TestEnsureProxyCountryAllowed 验证 CN/XX/T1 标签静默放行且使用管理面代理。
func TestEnsureProxyCountryAllowed(t *testing.T) {
	a, out, _ := newTestApp()
	fx := installProxyCheck(a, proxycheck.Detection{Country: "CN", OK: true})
	cfg := fakeConfig()
	cfg.Network.Proxy = "socks5://127.0.0.1:1080"
	if err := a.ensureProxyCountry(context.Background(), cfg); err != nil {
		t.Fatalf("CN 应放行: %v", err)
	}
	if fx.proxy != cfg.Network.Proxy {
		t.Fatalf("代理 = %q，期望 %q", fx.proxy, cfg.Network.Proxy)
	}
	if !fx.clientUsed {
		t.Fatal("检测应收到非 nil HTTP 客户端")
	}
	if !strings.HasPrefix(fx.ua, "CFData-WEB/") {
		t.Fatalf("User-Agent 异常: %q", fx.ua)
	}
	if out.Len() != 0 {
		t.Fatalf("允许标签不应有输出，实际 %q", out.String())
	}
}

// TestEnsureProxyCountryWarningCancel 验证告警时默认取消并返回标签错误。
func TestEnsureProxyCountryWarningCancel(t *testing.T) {
	a, _, _ := newTestApp()
	installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	a.isTerminal = func() bool { return true }
	a.in = strings.NewReader("n\n")
	err := a.ensureProxyCountry(context.Background(), fakeConfig())
	if err == nil || !strings.Contains(err.Error(), "已取消") || !strings.Contains(err.Error(), "HK") {
		t.Fatalf("取消错误异常: %v", err)
	}
}

// TestEnsureProxyCountryWarningContinue 验证输入 y 时继续。
func TestEnsureProxyCountryWarningContinue(t *testing.T) {
	a, _, _ := newTestApp()
	installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	a.isTerminal = func() bool { return true }
	a.in = strings.NewReader("y\n")
	if err := a.ensureProxyCountry(context.Background(), fakeConfig()); err != nil {
		t.Fatalf("输入 y 应继续: %v", err)
	}
}

// TestEnsureProxyCountryNonTTYNoInputCancels 验证非 TTY 直接按取消处理并打印运维提示。
func TestEnsureProxyCountryNonTTYNoInputCancels(t *testing.T) {
	a, out, _ := newTestApp()
	installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	a.isTerminal = func() bool { return false }
	a.in = strings.NewReader("y\n") // 非 TTY 即使有输入也不读取，按取消处理
	err := a.ensureProxyCountry(context.Background(), fakeConfig())
	if err == nil || !strings.Contains(err.Error(), "已取消") {
		t.Fatalf("非 TTY 应取消，实际: %v", err)
	}
	if !strings.Contains(out.String(), "非交互环境无法确认代理警告") {
		t.Fatalf("缺少非 TTY 提示: %q", out.String())
	}
	if !strings.Contains(out.String(), "--skip-geo") {
		t.Fatalf("非 TTY 提示应指引 --skip-geo: %q", out.String())
	}
}

// TestEnsureProxyCountryDetectionFailureCancel 验证检测失败显示未知标签并可取消。
func TestEnsureProxyCountryDetectionFailureCancel(t *testing.T) {
	a, out, _ := newTestApp()
	installProxyCheck(a, proxycheck.Detection{Err: errors.New("boom")})
	a.isTerminal = func() bool { return true }
	a.in = strings.NewReader("n\n")
	err := a.ensureProxyCountry(context.Background(), fakeConfig())
	if err == nil || !strings.Contains(err.Error(), "未知") {
		t.Fatalf("失败取消应显示未知标签，实际: %v", err)
	}
	if !strings.Contains(out.String(), "地区验证失败") {
		t.Fatalf("缺少检测失败提示: %q", out.String())
	}
}

// TestEnsureProxyCountryDoesNotLeakError 验证底层错误（含 userinfo）不进入输出/错误。
func TestEnsureProxyCountryDoesNotLeakError(t *testing.T) {
	a, out, _ := newTestApp()
	const secret = "user:secret"
	installProxyCheck(a, proxycheck.Detection{Err: errors.New("http://" + secret + "@proxy.local/x")})
	a.isTerminal = func() bool { return true }
	a.in = strings.NewReader("n\n")
	err := a.ensureProxyCountry(context.Background(), fakeConfig())
	if err == nil {
		t.Fatal("应返回取消错误")
	}
	combined := err.Error() + out.String()
	if strings.Contains(combined, secret) {
		t.Fatalf("泄露 userinfo: %q", combined)
	}
}

// TestExecuteOfficialTriggersProxyCheckBeforeTask 验证管线入口确实先检测。
func TestExecuteOfficialTriggersProxyCheckBeforeTask(t *testing.T) {
	a, _, _ := newTestApp()
	fx := installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	a.isTerminal = func() bool { return true }
	a.in = strings.NewReader("n\n")
	cfg := fakeConfig()
	cfg.Mode = config.ModeOfficial
	// 若未在检测阶段取消，runOfficial 会被调用；这里用 nil 触发 panic 以暴露漏检。
	a.deps.runOfficial = nil
	if err := a.executeOfficial(context.Background(), cfg); err == nil {
		t.Fatal("应在代理告警处取消")
	}
	if fx.calls != 1 {
		t.Fatalf("检测调用次数 = %d，期望 1", fx.calls)
	}
}

// TestExecuteNSBCancelledBeforeTask 验证 nsb 入口先检测，取消时不调用加载 seam。
func TestExecuteNSBCancelledBeforeTask(t *testing.T) {
	a, _, _ := newTestApp()
	fx := installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	a.isTerminal = func() bool { return true }
	a.in = strings.NewReader("n\n")
	loaded := false
	a.deps.loadNSBInputs = func(context.Context, config.File) ([]byte, error) {
		loaded = true
		return nil, nil
	}
	cfg := fakeConfig()
	cfg.Mode = config.ModeNSB
	if err := a.executeNSB(context.Background(), cfg); err == nil {
		t.Fatal("应在代理告警处取消")
	}
	if fx.calls != 1 {
		t.Fatalf("检测调用次数 = %d，期望 1", fx.calls)
	}
	if loaded {
		t.Fatal("取消后不应调用非标加载 seam")
	}
}

// TestExecuteCompactSkipsProxyCheck 验证 v1 早退路径 compact 不做地区检测。
func TestExecuteCompactSkipsProxyCheck(t *testing.T) {
	a, _, _ := newTestApp()
	fx := installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	a.deps.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		return scan.CompactResult{}, nil
	}
	if err := a.executeCompact(context.Background(), fakeConfig(), newProgressReporter(a.out, false)); err != nil {
		t.Fatalf("compact 不应因检测失败: %v", err)
	}
	if fx.calls != 0 {
		t.Fatalf("compact 不应检测，调用次数 = %d", fx.calls)
	}
}

// TestExecuteRemoteSkipsProxyCheck 验证 v1 早退路径快速上传不做地区检测。
func TestExecuteRemoteSkipsProxyCheck(t *testing.T) {
	a, _, _ := newTestApp()
	fx := installProxyCheck(a, proxycheck.Detection{Country: "HK", OK: true})
	a.deps.readFile = func(string) ([]byte, error) {
		return nil, errors.New("stop after no detection")
	}
	if err := a.executeRemote(context.Background(), fakeConfig(), remoteFlags{target: "github"}); err == nil {
		t.Fatal("读取失败应返回错误")
	}
	if fx.calls != 0 {
		t.Fatalf("remote 不应检测，调用次数 = %d", fx.calls)
	}
}
