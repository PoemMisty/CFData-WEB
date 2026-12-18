package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/reallink"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// TestCombineNSBText 验证 BOM 去除、CRLF 归一、注释/CIDR 清洗、顺序拼接与 file:// 拒绝。
func TestCombineNSBText(t *testing.T) {
	got, err := combineNSBText(
		[]byte("\uFEFFfirst\r\nline"),
		[]byte("   \n"),
		[]byte("second\rthird"),
	)
	if err != nil {
		t.Fatalf("拼接失败: %v", err)
	}
	want := "first\nline\nsecond\nthird"
	if string(got) != want {
		t.Fatalf("拼接结果 = %q，期望 %q", got, want)
	}
	if empty, err := combineNSBText(nil, []byte(" \r\n")); err != nil || empty != nil {
		t.Fatalf("全空输入应返回 nil: got=%q err=%v", empty, err)
	}

	// 行首注释与纯 CIDR 行应被剔除，合法目标保留。
	cleaned, err := combineNSBText([]byte("# 1.1.1.1\n10.0.0.0/8\n2.2.2.2\n＃注释\n"))
	if err != nil {
		t.Fatalf("清洗失败: %v", err)
	}
	if strings.TrimSpace(string(cleaned)) != "2.2.2.2" {
		t.Fatalf("清洗结果 = %q，期望仅保留 2.2.2.2", cleaned)
	}

	// file:// 行必须显式报错，不能静默丢弃。
	if _, err := combineNSBText([]byte("file:///tmp/list.txt\n1.1.1.1\n")); err == nil ||
		!strings.Contains(err.Error(), "file://") || !strings.Contains(err.Error(), "--file") {
		t.Fatalf("file:// 应返回提示 --file 的错误，实际: %v", err)
	}
}

// TestResolveFallbackPort 验证缺省端口规则。
func TestResolveFallbackPort(t *testing.T) {
	if got := resolveFallbackPort(0, true); got != 443 {
		t.Fatalf("TLS 缺省端口 = %d，期望 443", got)
	}
	if got := resolveFallbackPort(0, false); got != 80 {
		t.Fatalf("明文缺省端口 = %d，期望 80", got)
	}
	if got := resolveFallbackPort(8443, false); got != 8443 {
		t.Fatalf("显式端口 = %d，期望 8443", got)
	}
}

// nsbFixture 保存一次非标管线测试的可观测状态。
type nsbFixture struct {
	// calls 记录阶段顺序。
	calls []string
	// fallbackPort 是解析输入时使用的缺省端口。
	fallbackPort int
	// maxIPs 是端点解析上限。
	maxIPs int
	// speedEnabled 是排序时的测速标记。
	speedEnabled bool
	// speedTLS 是批量测速的 TLS 选择。
	speedTLS bool
	// speedURL 是批量测速实际使用的地址（验证自动选源接线）。
	speedURL string
	// includeSpeed 是导出行是否包含速度列。
	includeSpeed bool
	// opts 是渲染选项。
	opts export.Options
	// written 是写出内容。
	written string
	// reallinkCalls 是自动链路复验调用次数。
	reallinkCalls int
	// reallinkHost 是自动复验使用的探针域名。
	reallinkHost string
	// reallinkThreads 是自动复验并发。
	reallinkThreads int
	// scanThreads 是扫描阶段实际使用的并发（应保留配置值）。
	scanThreads int
	// speedTargets 是批量测速实际接收的目标。
	speedTargets []speed.Item
}

// installNSBSeams 用确定性 fake 替换非标管线 seam。
func installNSBSeams(t *testing.T, a *app, cfg *config.File) *nsbFixture {
	t.Helper()
	fx := &nsbFixture{}
	a.deps.loadConfig = func(string) (config.File, error) { return *cfg, nil }
	a.deps.loadNSBInputs = func(context.Context, config.File) ([]byte, error) {
		fx.calls = append(fx.calls, "input")
		return []byte("1.1.1.1\n2.2.2.2"), nil
	}
	a.deps.parseNSBInputs = func(content []byte, fallbackPort int) ([]scan.Endpoint, error) {
		fx.calls = append(fx.calls, "parse")
		fx.fallbackPort = fallbackPort
		return []scan.Endpoint{{Host: "1.1.1.1", Port: 443}, {Host: "2.2.2.2", Port: 443}}, nil
	}
	a.deps.newDialer = func(config.File) *netx.Dialer { return nil }
	a.deps.resolveEndpoints = func(_ context.Context, _ *netx.Dialer, eps []scan.Endpoint, maxIPs int, _ func(done, total int)) ([]scan.Endpoint, error) {
		fx.calls = append(fx.calls, "resolve")
		fx.maxIPs = maxIPs
		return eps, nil
	}
	a.deps.loadLocations = func(context.Context, config.File, func(string, ...any)) scan.LocationLookup {
		fx.calls = append(fx.calls, "locations")
		return nil
	}
	a.deps.openASN = func(string) (*geo.ASNReader, error) { return nil, errors.New("missing asn") }
	a.deps.runNSB = func(_ context.Context, opts scan.NSBOptions) ([]model.IPTestResult, error) {
		fx.calls = append(fx.calls, "scan")
		fx.scanThreads = opts.Threads
		return []model.IPTestResult{
			{IP: "1.1.1.1", Port: 443, Latency: "10ms"},
			{IP: "2.2.2.2", Port: 443, Latency: "20ms"},
		}, nil
	}
	a.deps.runSpeedBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		fx.calls = append(fx.calls, "speed")
		fx.speedTLS = opts.EnableTLS
		fx.speedURL = opts.URL
		fx.speedTargets = append([]speed.Item(nil), opts.Items...)
		return speed.BatchResult{Measurements: []speed.Measurement{
			{IP: "1.1.1.1", Port: 443, Tested: true, Text: "8.00MB/s", MBps: 8},
		}}, nil
	}
	// 默认链路复验 fake：记录调用并原样保留，避免单测触发真实外网；需要特定
	// 行为（剔除/报错/自定义域名断言）的用例在此基础上覆盖。
	a.deps.filterReallink = func(_ context.Context, results []model.IPTestResult, opts reallink.Options) (reallink.Result, error) {
		fx.calls = append(fx.calls, "reallink")
		fx.reallinkCalls++
		fx.reallinkHost = opts.Host
		fx.reallinkThreads = opts.Threads
		return reallink.Result{Kept: results}, nil
	}
	a.deps.sortNSBResults = func(results []model.IPTestResult, speedEnabled bool) {
		fx.calls = append(fx.calls, "sort")
		fx.speedEnabled = speedEnabled
		if results[0].SpeedText != "8.00MB/s" {
			t.Fatalf("测速结果未合并: %+v", results)
		}
	}
	a.deps.exportNSBRows = func(results []model.IPTestResult, mode string, includeSpeed bool) []export.Row {
		fx.calls = append(fx.calls, "rows")
		fx.includeSpeed = includeSpeed
		return export.NSBRows(results, mode, includeSpeed)
	}
	a.deps.renderExport = func(rows []export.Row, opts export.Options) (string, error) {
		fx.calls = append(fx.calls, "render")
		fx.opts = opts
		return "nsb-rendered", nil
	}
	a.deps.writeExportFile = func(_, _, content string) (string, error) {
		fx.calls = append(fx.calls, "write")
		fx.written = content
		return "out.txt", nil
	}
	return fx
}

// TestExecuteNSBPipeline 验证输入、解析、扫描、测速、排序与导出顺序。
func TestExecuteNSBPipeline(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	cfg.NSB.Speed.Threads = 2
	cfg.NSB.Speed.Limit = 2
	fx := installNSBSeams(t, a, &cfg)
	args := []string{
		"nsb",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--speed-limit", "2",
		"--speed-threads", "2",
	}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("nsb 执行失败: %v", err)
	}
	want := []string{"input", "parse", "resolve", "locations", "scan", "reallink", "speed", "sort", "rows", "render", "write"}
	if strings.Join(fx.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("阶段顺序 = %v，期望 %v", fx.calls, want)
	}
	if fx.fallbackPort != 443 {
		t.Fatalf("缺省端口 = %d，期望 443", fx.fallbackPort)
	}
	if fx.maxIPs != 0 {
		t.Fatalf("端点解析上限 = %d，期望 0（不限制每域名 IP）", fx.maxIPs)
	}
	if !fx.speedEnabled || !fx.includeSpeed || !fx.speedTLS {
		t.Fatalf("测速标记异常: sort=%t include=%t tls=%t", fx.speedEnabled, fx.includeSpeed, fx.speedTLS)
	}
	if fx.written != "nsb-rendered" {
		t.Fatalf("写出内容 = %q", fx.written)
	}
}

// TestExecuteNSBDefaultSpeedEnabled 验证默认配置（Speed.Threads=0）仍触发测速。
func TestExecuteNSBDefaultSpeedEnabled(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	if cfg.NSB.Speed.Threads != 0 || cfg.NSB.Speed.Limit <= 0 {
		t.Fatalf("前提不符: threads=%d limit=%d", cfg.NSB.Speed.Threads, cfg.NSB.Speed.Limit)
	}
	fx := installNSBSeams(t, a, &cfg)
	if err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("nsb 执行失败: %v", err)
	}
	if !containsCall(fx.calls, "speed") {
		t.Fatalf("默认配置应触发测速，阶段: %v", fx.calls)
	}
	if !fx.speedTLS {
		t.Fatal("默认 nsb.tls=true 时测速应启用 TLS")
	}
	// 默认 auto 地址应经可用性自动选源解析（探测失败时两者均不可用，回退 CF 官方源）。
	if fx.speedURL != speed.DefaultURL {
		t.Fatalf("auto 测速地址应解析为 CF，实际 %q", fx.speedURL)
	}
}

// TestExecuteNSBNonTLS 验证 --tls=false 时批量测速关闭 TLS。
func TestExecuteNSBNonTLS(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	fx := installNSBSeams(t, a, &cfg)
	args := []string{
		"nsb",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--tls=false",
	}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("nsb 执行失败: %v", err)
	}
	if fx.speedTLS {
		t.Fatal("--tls=false 时测速不应启用 TLS")
	}
}

// containsCall 报告阶段列表是否包含指定调用。
func containsCall(calls []string, want string) bool {
	for _, call := range calls {
		if call == want {
			return true
		}
	}
	return false
}

// callIndex 返回阶段在调用列表中的首个下标；不存在返回 -1。
func callIndex(calls []string, want string) int {
	for i, call := range calls {
		if call == want {
			return i
		}
	}
	return -1
}

// TestNSBReallinkFiltersBeforeSpeed 验证 relink 启用时在测速前复验并替换结果。
func TestNSBReallinkFiltersBeforeSpeed(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	cfg.NSB.RelinkHost = "probe.custom.example"
	fx := installNSBSeams(t, a, &cfg)
	// 复验只保留首项，验证后续测速目标来自过滤后结果。
	a.deps.filterReallink = func(_ context.Context, results []model.IPTestResult, opts reallink.Options) (reallink.Result, error) {
		fx.calls = append(fx.calls, "reallink")
		fx.reallinkCalls++
		fx.reallinkHost = opts.Host
		fx.reallinkThreads = opts.Threads
		return reallink.Result{Kept: []model.IPTestResult{results[0]}, Removed: results[1:]}, nil
	}
	if err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("nsb 执行失败: %v", err)
	}
	if fx.reallinkCalls != 1 {
		t.Fatalf("复验调用次数 = %d，期望 1", fx.reallinkCalls)
	}
	if fx.reallinkHost != "probe.custom.example" {
		t.Fatalf("复验探针 = %q，期望自定义域名", fx.reallinkHost)
	}
	// 复验并发固定为 reallink.DefaultThreads（10），有意不复用 cfg.NSB.Threads（100）。
	if cfg.NSB.Threads == reallink.DefaultThreads {
		t.Fatalf("测试前提不符：配置并发应与固定值不同，实际 %d", cfg.NSB.Threads)
	}
	if fx.reallinkThreads != reallink.DefaultThreads {
		t.Fatalf("复验并发 = %d，期望固定 %d", fx.reallinkThreads, reallink.DefaultThreads)
	}
	// 扫描阶段仍应使用配置的并发数，不受复验固定值影响。
	if fx.scanThreads != cfg.NSB.Threads {
		t.Fatalf("扫描并发 = %d，期望配置值 %d", fx.scanThreads, cfg.NSB.Threads)
	}
	// 阶段顺序必须为 scan → reallink → speed。
	scanIdx, relIdx, speedIdx := callIndex(fx.calls, "scan"), callIndex(fx.calls, "reallink"), callIndex(fx.calls, "speed")
	if scanIdx < 0 || relIdx <= scanIdx || speedIdx <= relIdx {
		t.Fatalf("阶段顺序异常: %v", fx.calls)
	}
	if len(fx.speedTargets) != 1 || fx.speedTargets[0].IP != "1.1.1.1" {
		t.Fatalf("测速目标应来自复验保留项，实际 %+v", fx.speedTargets)
	}
}

// TestNSBReallinkDisabledSkips 验证 relink 关闭时不复验。
func TestNSBReallinkDisabledSkips(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = false
	fx := installNSBSeams(t, a, &cfg)
	if err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("nsb 执行失败: %v", err)
	}
	if fx.reallinkCalls != 0 || containsCall(fx.calls, "reallink") {
		t.Fatalf("relink 关闭不应复验: %v", fx.calls)
	}
}

// TestNSBReallinkEmptyHostNormalized 验证空探针域名归一化为内置默认。
func TestNSBReallinkEmptyHostNormalized(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	cfg.NSB.RelinkHost = "   "
	fx := installNSBSeams(t, a, &cfg)
	if err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("nsb 执行失败: %v", err)
	}
	if fx.reallinkHost != config.DefaultRelinkHost {
		t.Fatalf("空探针应归一化为 %q，实际 %q", config.DefaultRelinkHost, fx.reallinkHost)
	}
}

// TestNSBReallinkAutoHostResolved 验证代号 auto 解析为实际内置探针域名，
// 旧字面内置域名兼容识别，自定义域名保留。
func TestNSBReallinkAutoHostResolved(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "代号 auto", raw: config.AutoRelinkHost, want: config.DefaultRelinkHost},
		{name: "代号 auto 大小写空白", raw: " AUTO ", want: config.DefaultRelinkHost},
		{name: "旧字面内置域名", raw: config.DefaultRelinkHost, want: config.DefaultRelinkHost},
		{name: "自定义域名", raw: " probe.custom.example ", want: "probe.custom.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := newTestApp()
			cfg := fakeConfig()
			cfg.NSB.Relink = true
			cfg.NSB.RelinkHost = tc.raw
			fx := installNSBSeams(t, a, &cfg)
			if err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
				t.Fatalf("nsb 执行失败: %v", err)
			}
			if fx.reallinkHost != tc.want {
				t.Fatalf("探针解析 = %q，期望 %q", fx.reallinkHost, tc.want)
			}
		})
	}
}

// TestNSBReallinkEmptyResultErrors 验证过滤为空时以固定文案报错且不测速。
func TestNSBReallinkEmptyResultErrors(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	fx := installNSBSeams(t, a, &cfg)
	a.deps.filterReallink = func(_ context.Context, results []model.IPTestResult, _ reallink.Options) (reallink.Result, error) {
		fx.calls = append(fx.calls, "reallink")
		return reallink.Result{Removed: results}, nil
	}
	err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if err == nil || !strings.Contains(err.Error(), "链路复验后未发现可用 IP") {
		t.Fatalf("错误 = %v，期望复验为空提示", err)
	}
	if containsCall(fx.calls, "speed") {
		t.Fatalf("复验为空不应测速: %v", fx.calls)
	}
}

// TestNSBReallinkRateLimitedWithPartialKeptErrors 验证触发 429 限流且部分 Kept 非空时
// 仍以明确限流错误中止：不打印复验完成、不进入测速、不写导出。
func TestNSBReallinkRateLimitedWithPartialKeptErrors(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	fx := installNSBSeams(t, a, &cfg)
	a.deps.filterReallink = func(_ context.Context, results []model.IPTestResult, _ reallink.Options) (reallink.Result, error) {
		fx.calls = append(fx.calls, "reallink")
		return reallink.Result{
			Kept:           []model.IPTestResult{results[0]},
			Removed:        []model.IPTestResult{results[1]},
			Failures:       []reallink.Failure{{IP: results[1].IP, Port: results[1].Port, Reason: "rate_limited"}},
			RateLimited:    true,
			RateLimitCount: 3,
		}, nil
	}
	err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if err == nil {
		t.Fatal("限流且部分 Kept 非空应返回错误")
	}
	for _, want := range []string{"速率限制", "429", "限流 3 次", "未复验项", "请稍后重试或更换网络环境"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("限流错误缺少 %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "链路复验后未发现可用 IP") {
		t.Fatalf("限流错误不应退化为空结果提示: %v", err)
	}
	if len(fx.speedTargets) != 0 || containsCall(fx.calls, "speed") {
		t.Fatalf("限流后不应进入测速: %v", fx.calls)
	}
	if containsCall(fx.calls, "write") {
		t.Fatalf("限流后不应导出: %v", fx.calls)
	}
}

// TestNSBReallinkRateLimitedEmptyKeptErrors 验证触发 429 限流且 Kept 为空时返回
// 限流错误而非“未发现可用 IP”。
func TestNSBReallinkRateLimitedEmptyKeptErrors(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	fx := installNSBSeams(t, a, &cfg)
	a.deps.filterReallink = func(_ context.Context, results []model.IPTestResult, _ reallink.Options) (reallink.Result, error) {
		fx.calls = append(fx.calls, "reallink")
		return reallink.Result{
			Removed:        results,
			RateLimited:    true,
			RateLimitCount: 3,
		}, nil
	}
	err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if err == nil {
		t.Fatal("限流且 Kept 为空应返回错误")
	}
	if !strings.Contains(err.Error(), "速率限制") || !strings.Contains(err.Error(), "429") {
		t.Fatalf("错误应含明确限流提示: %v", err)
	}
	if strings.Contains(err.Error(), "未发现可用 IP") {
		t.Fatalf("限流时不应返回空结果提示: %v", err)
	}
	if containsCall(fx.calls, "speed") || containsCall(fx.calls, "write") {
		t.Fatalf("限流后不应测速或导出: %v", fx.calls)
	}
}

// TestNSBReallinkFilterErrorNoPanic 验证复验报错时不 panic 且中止后续阶段。
func TestNSBReallinkFilterErrorNoPanic(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	fx := installNSBSeams(t, a, &cfg)
	a.deps.filterReallink = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		fx.calls = append(fx.calls, "reallink")
		return reallink.Result{}, errors.New("boom")
	}
	err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if err == nil || !strings.Contains(err.Error(), "链路复验失败") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("错误 = %v，期望包装复验失败", err)
	}
	if containsCall(fx.calls, "speed") {
		t.Fatalf("复验失败不应测速: %v", fx.calls)
	}
}

// TestExecuteNSBNoInput 验证无端点时返回错误且不进入扫描。
func TestExecuteNSBNoInput(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	fx := installNSBSeams(t, a, &cfg)
	a.deps.parseNSBInputs = func([]byte, int) ([]scan.Endpoint, error) {
		fx.calls = append(fx.calls, "parse")
		return nil, nil
	}
	err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if err == nil || !strings.Contains(err.Error(), "没有可用的非标输入目标") {
		t.Fatalf("错误 = %v，期望缺少输入提示", err)
	}
}

// TestMergeNSBMeasurements 验证 ip:port 优先、IP 回退与合格重算。
func TestMergeNSBMeasurements(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 80},
		{IP: "3.3.3.3", Port: 80},
	}
	measurements := []speed.Measurement{
		{IP: "1.1.1.1", Port: 443, Tested: true, Text: "5.00MB/s", MBps: 5},
		{IP: "2.2.2.2", Port: 999, Tested: true, Text: "0.05MB/s", MBps: 0.05},
		{IP: "3.3.3.3", Port: 80, Tested: false, Text: "ignored"},
	}
	got := mergeNSBMeasurements(results, measurements, 0.1)
	if got[0].SpeedText != "5.00MB/s" || !got[0].SpeedTested || !got[0].SpeedQualified {
		t.Fatalf("ip:port 命中异常: %+v", got[0])
	}
	if got[1].SpeedText != "0.05MB/s" || got[1].SpeedQualified {
		t.Fatalf("IP 回退/合格判定异常: %+v", got[1])
	}
	if got[2].SpeedTested {
		t.Fatalf("未测速项不应合并: %+v", got[2])
	}
}

// TestNSBIncludeSpeed 验证仅已测速结果触发速度列。
func TestNSBIncludeSpeed(t *testing.T) {
	if nsbIncludeSpeed([]model.IPTestResult{{IP: "1.1.1.1"}}) {
		t.Fatal("未测速不应包含速度列")
	}
	if !nsbIncludeSpeed([]model.IPTestResult{{IP: "1.1.1.1", SpeedTested: true}}) {
		t.Fatal("已测速应包含速度列")
	}
}

// TestOpenASNWithFallbackLogsOnce 验证两个候选路径都损坏/非缺失失败时只打印一条 ASN 汇总告警。
func TestOpenASNWithFallbackLogsOnce(t *testing.T) {
	a, _, _ := newTestApp()
	var logs []string
	a.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	calls := 0
	a.deps.openASN = func(string) (*geo.ASNReader, error) {
		calls++
		return nil, errors.New("missing asn")
	}
	downloads := 0
	a.deps.ensureASN = func(context.Context, string, func(context.Context, string) ([]byte, error)) error {
		downloads++
		return nil
	}
	reader, closeFn := a.openASNWithFallback(context.Background(), fakeConfig())
	closeFn()
	if reader != nil {
		t.Fatal("两个候选都失败时应返回 nil")
	}
	if calls != 2 {
		t.Fatalf("应尝试两个候选路径，实际 %d", calls)
	}
	if downloads != 0 {
		t.Fatalf("非缺失错误不应触发下载，实际 %d", downloads)
	}
	if len(logs) != 1 {
		t.Fatalf("ASN 失败应只打印一条汇总告警，实际 %d 条: %v", len(logs), logs)
	}
	if !strings.Contains(logs[0], "assets/") || !strings.Contains(logs[0], geo.DefaultASNFilename) {
		t.Fatalf("汇总告警应包含两个候选路径: %q", logs[0])
	}
}

// TestOpenASNWithFallbackDownloadsWhenCacheMissing 验证缓存缺失时下载成功并打开缓存文件。
func TestOpenASNWithFallbackDownloadsWhenCacheMissing(t *testing.T) {
	a, _, _ := newTestApp()
	var logs []string
	a.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	assetPath := runtimepath.Resolve(asnAssetPath)
	cachePath := runtimepath.Resolve(asnCachePath)
	downloaded := false
	var opened []string
	a.deps.openASN = func(path string) (*geo.ASNReader, error) {
		opened = append(opened, path)
		if path == cachePath && downloaded {
			return &geo.ASNReader{}, nil
		}
		return nil, fmt.Errorf("不存在: %w", os.ErrNotExist)
	}
	var ensurePath string
	var downloadedURL string
	a.deps.ensureASN = func(ctx context.Context, path string, fetch func(context.Context, string) ([]byte, error)) error {
		ensurePath = path
		data, err := fetch(ctx, geo.DefaultASNDownloadURL)
		if err != nil {
			return err
		}
		if len(data) == 0 {
			return errors.New("empty")
		}
		downloaded = true
		return nil
	}
	a.deps.fetchASN = func(_ context.Context, _ config.File, url string) ([]byte, error) {
		downloadedURL = url
		return []byte("fake-mmdb"), nil
	}
	reader, closeFn := a.openASNWithFallback(context.Background(), fakeConfig())
	closeFn()
	if reader == nil {
		t.Fatal("下载成功后应返回非 nil reader")
	}
	if ensurePath != asnCachePath {
		t.Fatalf("下载目标 = %q，期望缓存常量 %q", ensurePath, asnCachePath)
	}
	if downloadedURL != geo.DefaultASNDownloadURL {
		t.Fatalf("下载 URL = %q，期望 %q", downloadedURL, geo.DefaultASNDownloadURL)
	}
	if len(opened) != 3 || opened[0] != assetPath || opened[1] != cachePath || opened[2] != cachePath {
		t.Fatalf("打开路径顺序异常: %v", opened)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "不存在") || !strings.Contains(logs[0], "正在下载") {
		t.Fatalf("下载前应输出一条清晰提示: %v", logs)
	}
}

// TestOpenASNWithFallbackDownloadFailureRedacted 验证下载失败降级 nil、汇总脱敏且不泄露凭据。
func TestOpenASNWithFallbackDownloadFailureRedacted(t *testing.T) {
	a, _, _ := newTestApp()
	var logs []string
	a.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	a.deps.openASN = func(string) (*geo.ASNReader, error) {
		return nil, fmt.Errorf("不存在: %w", os.ErrNotExist)
	}
	a.deps.ensureASN = func(ctx context.Context, _ string, fetch func(context.Context, string) ([]byte, error)) error {
		_, err := fetch(ctx, geo.DefaultASNDownloadURL)
		return err
	}
	a.deps.fetchASN = func(context.Context, config.File, string) ([]byte, error) {
		return nil, errors.New("下载失败 https://user:secret@proxy.example/x")
	}
	reader, closeFn := a.openASNWithFallback(context.Background(), fakeConfig())
	closeFn()
	if reader != nil {
		t.Fatal("下载失败应降级为 nil")
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "自动下载失败") || !strings.Contains(joined, "候选") {
		t.Fatalf("应包含下载失败与候选路径汇总: %q", joined)
	}
	for _, secret := range []string{"user:secret", "secret@"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("日志泄露 userinfo %q: %q", secret, joined)
		}
	}
}

// TestOpenASNWithFallbackCacheExistsNoDownload 验证缓存已存在但损坏时不重下、不覆盖。
func TestOpenASNWithFallbackCacheExistsNoDownload(t *testing.T) {
	a, _, _ := newTestApp()
	var logs []string
	a.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	a.deps.openASN = func(string) (*geo.ASNReader, error) {
		return nil, errors.New("invalid mmdb")
	}
	a.deps.ensureASN = func(context.Context, string, func(context.Context, string) ([]byte, error)) error {
		t.Fatal("缓存损坏时不应触发下载")
		return nil
	}
	reader, closeFn := a.openASNWithFallback(context.Background(), fakeConfig())
	closeFn()
	if reader != nil {
		t.Fatal("缓存损坏应返回 nil")
	}
	if len(logs) != 1 || strings.Contains(logs[0], "正在下载") {
		t.Fatalf("损坏缓存应仅输出一条汇总告警: %v", logs)
	}
}

// TestOpenASNWithFallbackDownloadCanceled 验证 ctx 取消可中止下载并降级 nil。
func TestOpenASNWithFallbackDownloadCanceled(t *testing.T) {
	a, _, _ := newTestApp()
	a.deps.openASN = func(string) (*geo.ASNReader, error) {
		return nil, fmt.Errorf("不存在: %w", os.ErrNotExist)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sawCanceled := false
	a.deps.ensureASN = func(ctx context.Context, _ string, fetch func(context.Context, string) ([]byte, error)) error {
		_, err := fetch(ctx, geo.DefaultASNDownloadURL)
		return err
	}
	a.deps.fetchASN = func(ctx context.Context, _ config.File, _ string) ([]byte, error) {
		select {
		case <-ctx.Done():
			sawCanceled = true
			return nil, ctx.Err()
		default:
			return []byte("unexpected"), nil
		}
	}
	reader, closeFn := a.openASNWithFallback(ctx, fakeConfig())
	closeFn()
	if reader != nil {
		t.Fatal("取消下载应降级为 nil")
	}
	if !sawCanceled {
		t.Fatal("fetch 应观察到已取消的 ctx")
	}
}

// TestExecuteNSBProgressStages 验证非标管线各阶段文案统一为 `[模块：阶段]`，且解析
// 域名阶段按 done/total 输出进度。
func TestExecuteNSBProgressStages(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.NSB.Relink = true
	cfg.Runtime.Progress = true
	fx := installNSBSeams(t, a, &cfg)
	a.deps.resolveEndpoints = func(_ context.Context, _ *netx.Dialer, eps []scan.Endpoint, _ int, onProgress func(done, total int)) ([]scan.Endpoint, error) {
		fx.calls = append(fx.calls, "resolve")
		if onProgress != nil {
			onProgress(1, len(eps))
			onProgress(len(eps), len(eps))
		}
		return eps, nil
	}
	if err := a.runContext(context.Background(), []string{"nsb", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("nsb 执行失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"[非标扫描：加载输入与位置数据]\n",
		"[非标扫描：解析域名]\n",
		"[非标扫描：解析域名] 1/2 (50%)\n",
		"[非标扫描：解析域名] 2/2 (100%)\n",
		"[非标扫描：扫描中]\n",
		"[非标链路复验]\n",
		"[非标测速]\n",
		"[非标导出与上传]\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("缺少阶段 %q:\n%s", want, text)
		}
	}
}
