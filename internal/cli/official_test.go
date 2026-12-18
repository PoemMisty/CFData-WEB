package cli

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// officialFixture 保存一次官方管线测试的可观测状态。
type officialFixture struct {
	// calls 记录阶段顺序。
	calls []string
	// rows 是最终导出行。
	rows []export.Row
	// opts 是渲染选项。
	opts export.Options
	// writePath 是写出路径。
	writePath string
	// writeFormat 是写出格式。
	writeFormat string
	// written 是写出内容。
	written string
	// uploaded 是 GitHub 上传参数。
	uploaded *remote.GitHubOptions
	// speedTLS 是批量测速的 TLS 选择。
	speedTLS bool
}

// installOfficialSeams 用确定性 fake 替换官方管线 seam。
func installOfficialSeams(t *testing.T, a *app, cfg *config.File) *officialFixture {
	t.Helper()
	fx := &officialFixture{}
	a.deps.loadConfig = func(string) (config.File, error) { return *cfg, nil }
	a.deps.newDialer = func(config.File) *netx.Dialer { return nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.loadLocations = func(context.Context, config.File, func(string, ...any)) scan.LocationLookup {
		fx.calls = append(fx.calls, "locations")
		return nil
	}
	a.deps.officialSource = func(int, *http.Client) scan.Source { return nil }
	a.deps.runOfficial = func(_ context.Context, opts scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
		fx.calls = append(fx.calls, "official")
		if opts.Threads != 25 || opts.ScanMode != model.ScanModeHTTPing {
			t.Fatalf("官方扫描参数异常: threads=%d mode=%s", opts.Threads, opts.ScanMode)
		}
		return []model.ScanResult{{IP: "1.1.1.1", Port: 443, DataCenter: "LAX"}}, []model.DataCenterInfo{
			{DataCenter: "HKG", MinLatency: 10},
			{DataCenter: "LAX", MinLatency: 30},
		}, nil
	}
	a.deps.runDetailed = func(_ context.Context, opts scan.DetailedOptions) ([]model.TestResult, error) {
		fx.calls = append(fx.calls, "detailed")
		if opts.DC != "HKG" {
			t.Fatalf("未选择最小延迟 DC: %q", opts.DC)
		}
		return []model.TestResult{{IP: "1.1.1.1", Port: 443, AvgLatency: 20}}, nil
	}
	a.deps.runSpeedBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		fx.calls = append(fx.calls, "speed")
		fx.speedTLS = opts.EnableTLS
		return speed.BatchResult{Measurements: []speed.Measurement{
			{IP: "1.1.1.1", Port: 443, Tested: true, Text: "10.00MB/s", MBps: 10},
		}}, nil
	}
	a.deps.exportOfficialRows = func(scans []model.ScanResult, tests []model.TestResult, mode string) []export.Row {
		fx.calls = append(fx.calls, "rows")
		fx.rows = export.OfficialRows(scans, tests, mode)
		return fx.rows
	}
	a.deps.renderExport = func(rows []export.Row, opts export.Options) (string, error) {
		fx.calls = append(fx.calls, "render")
		fx.opts = opts
		return "rendered", nil
	}
	a.deps.writeExportFile = func(path, format, content string) (string, error) {
		fx.calls = append(fx.calls, "write")
		fx.writePath, fx.writeFormat, fx.written = path, format, content
		return path, nil
	}
	a.deps.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		fx.calls = append(fx.calls, "upload")
		fx.uploaded = &opts
		return "https://example.invalid/raw", nil
	}
	return fx
}

// TestExecuteOfficialPipeline 验证管线顺序、DC 选择、测速合并与导出参数。
func TestExecuteOfficialPipeline(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Scan.Mode = model.ScanModeHTTPing
	fx := installOfficialSeams(t, a, &cfg)
	args := []string{
		"official",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--threads", "25",
		"--scan-mode", "httping",
		"--speed-limit", "2",
		"--speed-threads", "2",
		"--speed-min", "0.5",
		"--start-row", "2",
		"--end-row", "5",
	}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("official 执行失败: %v", err)
	}
	want := []string{"locations", "official", "detailed", "speed", "rows", "render", "write"}
	if strings.Join(fx.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("阶段顺序 = %v，期望 %v", fx.calls, want)
	}
	if fx.opts.StartRow != 2 || fx.opts.EndRow != 5 || fx.opts.QualifiedSpeedMin != 0.5 {
		t.Fatalf("导出参数未透传: %+v", fx.opts)
	}
	if fx.writePath != "cfdata-results" || fx.writeFormat != "txt" || fx.written != "rendered" {
		t.Fatalf("写出参数异常: path=%q format=%q content=%q", fx.writePath, fx.writeFormat, fx.written)
	}
	if len(fx.rows) == 0 || fx.rows[0]["speed"] != "10.00MB/s" {
		t.Fatalf("导出行缺少合并速度: %+v", fx.rows)
	}
	if !fx.speedTLS {
		t.Fatal("official.port=443 时批量测速应启用 TLS")
	}
}

// TestExecuteOfficialSpeedTLSPort 验证官方批量测速 TLS 按 official.port 判定。
func TestExecuteOfficialSpeedTLSPort(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	fx := installOfficialSeams(t, a, &cfg)
	args := []string{
		"official",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--threads", "25",
		"--scan-mode", "httping",
		"--port", "80",
		"--speed-limit", "2",
	}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("official 执行失败: %v", err)
	}
	if fx.speedTLS {
		t.Fatal("official.port=80 时批量测速不应启用 TLS")
	}
}

// TestExecuteOfficialRejectsNonOfficialPort 验证 CLI --port 经配置校验限制为 13 个官方端口。
func TestExecuteOfficialRejectsNonOfficialPort(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	installOfficialSeams(t, a, &cfg)
	err := a.runContext(context.Background(), []string{
		"official",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--port", "8444",
	}, "test")
	if err == nil || !strings.Contains(err.Error(), "official.port 仅支持") {
		t.Fatalf("非官方端口应被配置校验拒绝，实际: %v", err)
	}
}

// TestExecuteOfficialNoResult 验证无命中返回错误且不进入详细测试。
func TestExecuteOfficialNoResult(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	_ = installOfficialSeams(t, a, &cfg)
	a.deps.runOfficial = func(context.Context, scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
		return nil, nil, nil
	}
	err := a.runContext(context.Background(), []string{"official", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if err == nil || !strings.Contains(err.Error(), "无结果") {
		t.Fatalf("错误 = %v，期望包含无结果", err)
	}
}

// TestExecuteOfficialCancel 验证取消错误可被 errors.Is 识别。
func TestExecuteOfficialCancel(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	_ = installOfficialSeams(t, a, &cfg)
	a.deps.runOfficial = func(ctx context.Context, _ scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
		return nil, nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := a.runContext(ctx, []string{"official", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v，期望包含 context.Canceled", err)
	}
}

// TestExecuteOfficialUpload 验证 --upload github 启用上传并保持 token 脱敏。
func TestExecuteOfficialUpload(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Output.GitHub.Repo = "owner/repo"
	cfg.Output.GitHub.Path = "cfdata.txt"
	cfg.Output.GitHub.Token = "secret-token"
	fx := installOfficialSeams(t, a, &cfg)
	args := []string{
		"official",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--threads", "25",
		"--scan-mode", "httping",
		"--speed-limit", "0",
		"--upload", "github",
	}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("official 上传执行失败: %v", err)
	}
	if fx.uploaded == nil {
		t.Fatal("未调用 GitHub 上传")
	}
	if fx.uploaded.Token != "secret-token" || fx.uploaded.Owner != "owner" || fx.uploaded.Repo != "repo" {
		t.Fatalf("上传参数异常: %+v", *fx.uploaded)
	}
	if strings.Contains(out.String(), "secret-token") {
		t.Fatalf("输出泄露 token: %q", out.String())
	}
}

// TestExecuteOfficialProgressStages 验证官方管线各阶段文案统一为 `[模块：阶段]`。
func TestExecuteOfficialProgressStages(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Runtime.Progress = true
	installOfficialSeams(t, a, &cfg)
	args := []string{
		"official",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--threads", "25",
		"--scan-mode", "httping",
	}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("official 执行失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"[官方扫描：扫描中]\n",
		"[自动选择数据中心：HKG]\n",
		"[官方详细测试：数据中心 HKG]\n",
		"[官方测速]\n",
		"[官方导出与上传]\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("缺少阶段 %q:\n%s", want, text)
		}
	}
}

// TestExecuteOfficialDetailAutoDCLabel 验证未自动选中 DC 时详细测试阶段使用「自动」。
func TestExecuteOfficialDetailAutoDCLabel(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Runtime.Progress = true
	installOfficialSeams(t, a, &cfg)
	a.deps.runOfficial = func(context.Context, scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
		return []model.ScanResult{{IP: "1.1.1.1", Port: 443}}, nil, nil
	}
	a.deps.runDetailed = func(context.Context, scan.DetailedOptions) ([]model.TestResult, error) {
		return []model.TestResult{{IP: "1.1.1.1", Port: 443}}, nil
	}
	args := []string{
		"official",
		"--config", filepath.Join(t.TempDir(), "c.json"),
		"--threads", "25",
		"--scan-mode", "httping",
	}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("official 执行失败: %v", err)
	}
	if !strings.Contains(out.String(), "[官方详细测试：数据中心 自动]\n") {
		t.Fatalf("DC 为空时应显示「自动」:\n%s", out.String())
	}
}
