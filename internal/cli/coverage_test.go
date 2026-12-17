package cli

import (
	"context"
	"errors"
	"flag"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// TestRunVersion 覆盖 Run/newApp 顶层版本输出路径。
func TestRunVersion(t *testing.T) {
	if err := Run([]string{"--version"}, "v-test"); err != nil {
		t.Fatalf("Run --version 失败: %v", err)
	}
}

// TestApplyGlobalConfigAll 覆盖全部显式全局参数与 debugValue。
func TestApplyGlobalConfigAll(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var g globalFlags
	registerGlobalFlags(fs, &g)
	args := []string{"--debug", "--no-color", "--skip-geo", "--progress=false", "--dns", "1.1.1.1", "--proxy", "socks5://127.0.0.1:1080"}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	cfg := fakeConfig()
	applyGlobalConfig(&cfg, fs, &g)
	if cfg.Runtime.Debug != "true" || !cfg.Runtime.NoColor || !cfg.Runtime.SkipGeo || cfg.Runtime.Progress {
		t.Fatalf("运行期开关未生效: %+v", cfg.Runtime)
	}
	if cfg.Network.DNS != "1.1.1.1" || !cfg.Network.DNSForced || cfg.Network.Proxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("网络覆盖未生效: %+v", cfg.Network)
	}
	if debugValue(false, "all") != "false" {
		t.Fatal("debugValue(false, all) 应为 false")
	}
}

// TestParseCommandFlagsBranches 覆盖 ErrHelp、解析错误与子命令 --version。
func TestParseCommandFlagsBranches(t *testing.T) {
	a, out, _ := newTestApp()

	fs := a.newFlagSet("x")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	if done, err := a.parseCommandFlags(fs, []string{"-h"}, &g, "v1"); !done || err != nil {
		t.Fatalf("-h 应视为帮助完成: done=%t err=%v", done, err)
	}

	fs2 := a.newFlagSet("x")
	var g2 globalFlags
	registerGlobalFlags(fs2, &g2)
	if done, err := a.parseCommandFlags(fs2, []string{"--bogus"}, &g2, "v1"); !done || err == nil {
		t.Fatalf("未知参数应返回错误: done=%t err=%v", done, err)
	}

	fs3 := a.newFlagSet("x")
	var g3 globalFlags
	registerGlobalFlags(fs3, &g3)
	if done, err := a.parseCommandFlags(fs3, []string{"--version"}, &g3, "v-flag"); !done || err != nil {
		t.Fatalf("子命令 --version 失败: done=%t err=%v", done, err)
	}
	if !strings.Contains(out.String(), "v-flag") {
		t.Fatalf("版本输出缺失: %q", out.String())
	}
}

// TestApplyUploadFlagsAll 覆盖上传/EdgeTunnel 全字段与 none/edgetunnel 切换。
func TestApplyUploadFlagsAll(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var f uploadFlags
	registerUploadFlags(fs, &f)
	args := []string{
		"--upload", "edgetunnel", "--token-file", "tf", "--repo", "o/r", "--branch", "dev",
		"--path", "p", "--message", "msg", "--et-host", "h", "--et-password", "pw", "--et-mode", "append",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	out := config.Default().Output
	if err := applyUploadFlags(&out, newFlagVisitor(fs), f); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if out.GitHub.Enabled || !out.EdgeTunnel.Enabled {
		t.Fatalf("edgetunnel 切换异常: %+v", out)
	}
	if out.GitHub.TokenFile != "tf" || out.GitHub.Repo != "o/r" || out.GitHub.Branch != "dev" ||
		out.GitHub.Path != "p" || out.GitHub.Message != "msg" {
		t.Fatalf("GitHub 字段异常: %+v", out.GitHub)
	}
	if out.EdgeTunnel.Host != "h" || out.EdgeTunnel.Password != "pw" || out.EdgeTunnel.Mode != "append" {
		t.Fatalf("EdgeTunnel 字段异常: %+v", out.EdgeTunnel)
	}

	fs2 := flag.NewFlagSet("test", flag.ContinueOnError)
	var f2 uploadFlags
	registerUploadFlags(fs2, &f2)
	if err := fs2.Parse([]string{"--upload", "none"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	out2 := config.Default().Output
	out2.GitHub.Enabled, out2.EdgeTunnel.Enabled = true, true
	if err := applyUploadFlags(&out2, newFlagVisitor(fs2), f2); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if out2.GitHub.Enabled || out2.EdgeTunnel.Enabled {
		t.Fatal("none 应关闭两个目标")
	}
}

// TestUploadResultsBothTargets 覆盖 GitHub+EdgeTunnel 同时上传与状态回调。
func TestUploadResultsBothTargets(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Output.GitHub.Enabled = true
	cfg.Output.GitHub.Repo = "owner/repo"
	cfg.Output.GitHub.Path = "x"
	cfg.Output.GitHub.Token = "tok"
	cfg.Output.EdgeTunnel.Enabled = true
	cfg.Output.EdgeTunnel.Host = "h"
	a.deps.newHTTPClient = noHTTPClient
	a.deps.uploadGitHub = func(context.Context, remote.GitHubOptions) (string, error) {
		return "https://example.invalid/raw", nil
	}
	edgeCalled := false
	a.deps.uploadEdgeTunnel = func(_ context.Context, opts remote.EdgeTunnelOptions) error {
		edgeCalled = true
		opts.OnStatus("done")
		return nil
	}
	if err := a.uploadResults(context.Background(), cfg, "body"); err != nil {
		t.Fatalf("上传失败: %v", err)
	}
	if !edgeCalled {
		t.Fatal("未调用 EdgeTunnel 上传")
	}
	if !strings.Contains(out.String(), "EdgeTunnel") {
		t.Fatalf("缺少 EdgeTunnel 状态输出: %q", out.String())
	}
}

// TestExportResultsErrors 覆盖渲染与写出失败分支。
func TestExportResultsErrors(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	a.deps.renderExport = func([]export.Row, export.Options) (string, error) {
		return "", errors.New("boom")
	}
	if err := a.exportResults(context.Background(), cfg, nil, 0); err == nil || !strings.Contains(err.Error(), "导出渲染失败") {
		t.Fatalf("渲染失败应返回错误，实际: %v", err)
	}

	a.deps.renderExport = func([]export.Row, export.Options) (string, error) { return "content", nil }
	a.deps.writeExportFile = func(string, string, string) (string, error) { return "", errors.New("disk") }
	if err := a.exportResults(context.Background(), cfg, nil, 0); err == nil || !strings.Contains(err.Error(), "写出导出文件失败") {
		t.Fatalf("写出失败应返回错误，实际: %v", err)
	}
}

// TestRunSpeedStageError 覆盖批量测速失败分支。
func TestRunSpeedStageError(t *testing.T) {
	a, _, _ := newTestApp()
	a.deps.runSpeedBatch = func(context.Context, speed.BatchOptions) (speed.BatchResult, error) {
		return speed.BatchResult{}, errors.New("boom")
	}
	if _, err := a.runSpeedStage(context.Background(), speedStageOptions{
		speed:    config.Default().Official.Speed,
		reporter: newProgressReporter(a.out, false),
		tls:      true,
		stage:    "官方测速",
	}); err == nil || !strings.Contains(err.Error(), "测速失败") {
		t.Fatalf("测速失败应返回错误，实际: %v", err)
	}
}

// TestRunSpeedStageRateLimitedNotice 验证批量测速触发连续 429 时仍返回既有测量结果
// （成功语义不变），并输出固定中文限流提示。
func TestRunSpeedStageRateLimitedNotice(t *testing.T) {
	a, out, _ := newTestApp()
	a.deps.runSpeedBatch = func(context.Context, speed.BatchOptions) (speed.BatchResult, error) {
		return speed.BatchResult{
			Measurements: []speed.Measurement{{IP: "1.1.1.1", Port: 443, Tested: true, Text: "1.00MB/s"}},
			RateLimited:  true,
		}, nil
	}
	measurements, err := a.runSpeedStage(context.Background(), speedStageOptions{
		speed:    config.Default().Official.Speed,
		items:    []speed.Item{{IP: "1.1.1.1", Port: 443}},
		reporter: newProgressReporter(a.out, false),
		tls:      true,
		stage:    "官方测速",
	})
	if err != nil {
		t.Fatalf("限流提前停止不应返回错误: %v", err)
	}
	if len(measurements) != 1 {
		t.Fatalf("应保留已完成的测量结果，实际 %d 条", len(measurements))
	}
	if !strings.Contains(out.String(), speedRateLimitNotice) {
		t.Fatalf("缺少限流提示: %q", out.String())
	}
}

// TestCommandsRejectExtraArgs 覆盖各子命令的多余位置参数校验。
func TestCommandsRejectExtraArgs(t *testing.T) {
	for _, command := range []string{"official", "nsb", "compact", "remote", "cli"} {
		t.Run(command, func(t *testing.T) {
			a, _, _ := newTestApp()
			a.deps.loadConfig = func(string) (config.File, error) { return fakeConfig(), nil }
			err := a.runContext(context.Background(), []string{command, "extra"}, "test")
			if err == nil || !strings.Contains(err.Error(), "不接受") {
				t.Fatalf("%s 多余参数应报错，实际: %v", command, err)
			}
		})
	}
}

// TestRunCLICommandLoadError 覆盖 cli 读取配置失败分支。
func TestRunCLICommandLoadError(t *testing.T) {
	a, _, _ := newTestApp()
	a.deps.loadConfig = func(string) (config.File, error) { return config.File{}, errors.New("boom") }
	err := a.runContext(context.Background(), []string{"cli"}, "test")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("配置读取失败应返回错误，实际: %v", err)
	}
}

// TestApplyNSBAllFlags 覆盖 nsb 全字段覆盖逻辑。
func TestApplyNSBAllFlags(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var f nsbFlags
	registerNSBFlags(fs, &f)
	args := []string{
		"--file", "f", "--source-url", "u", "--mixed", "m", "--fallback-port", "8443",
		"--threads", "7", "--tls=false", "--delay", "100", "--dc", "LAX", "--result-limit", "50",
		"--compact=true", "--speed-url", "su", "--speed-threads", "3", "--speed-min", "1.5",
		"--speed-limit", "4", "--out", "o", "--format", "csv", "--fields", "ipport",
		"--custom", "a:b", "--export-ip-type", "ipv4", "--qualified", "qualified",
		"--separator", " ", "--start-row", "2", "--end-row", "9", "--upload", "github",
		"--token-file", "tf", "--repo", "o/r", "--branch", "dev", "--path", "p",
		"--message", "msg", "--et-host", "h", "--et-password", "pw", "--et-mode", "append",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	cfg := fakeConfig()
	if err := applyNSBFlags(&cfg, fs, f); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if cfg.NSB.File != "f" || cfg.NSB.SourceURL != "u" || cfg.NSB.Mixed != "m" || cfg.NSB.FallbackPort != 8443 {
		t.Fatalf("NSB 输入字段异常: %+v", cfg.NSB)
	}
	if cfg.NSB.Threads != 7 || cfg.NSB.TLS || cfg.NSB.Delay != 100 || cfg.NSB.DC != "LAX" || cfg.NSB.ResultLimit != 50 || !cfg.NSB.Compact {
		t.Fatalf("NSB 扫描字段异常: %+v", cfg.NSB)
	}
	if cfg.NSB.Speed.URL != "su" || cfg.NSB.Speed.Threads != 3 || cfg.NSB.Speed.MinMB != 1.5 || cfg.NSB.Speed.Limit != 4 {
		t.Fatalf("NSB 测速字段异常: %+v", cfg.NSB.Speed)
	}
	if cfg.Output.Export.File != "o" || cfg.Output.Export.Format != "csv" || cfg.Output.Export.Fields != "ipport" {
		t.Fatalf("导出字段异常: %+v", cfg.Output.Export)
	}
	if !cfg.Output.GitHub.Enabled || cfg.Output.EdgeTunnel.Enabled {
		t.Fatalf("上传目标异常: %+v", cfg.Output)
	}
}

// TestApplyOfficialAllFlags 覆盖 official 全字段覆盖逻辑。
func TestApplyOfficialAllFlags(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var f officialFlags
	registerOfficialFlags(fs, &f)
	args := []string{
		"--ip-type", "6", "--threads", "9", "--port", "2053", "--delay", "120", "--dc", "HKG",
		"--scan-mode", "httping", "--speed-url", "su", "--speed-threads", "4", "--speed-min", "2.5",
		"--speed-limit", "3", "--out", "o", "--format", "txt", "--fields", "all",
		"--upload", "both",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	cfg := fakeConfig()
	if err := applyOfficialFlags(&cfg, fs, f); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if cfg.Official.IPType != 6 || cfg.Official.Threads != 9 || cfg.Official.Port != 2053 || cfg.Official.Delay != 120 || cfg.Official.DC != "HKG" {
		t.Fatalf("官方字段异常: %+v", cfg.Official)
	}
	if cfg.Scan.Mode != "httping" || cfg.Official.Speed.URL != "su" || cfg.Official.Speed.Limit != 3 {
		t.Fatalf("扫描/测速字段异常: mode=%s speed=%+v", cfg.Scan.Mode, cfg.Official.Speed)
	}
	if !cfg.Output.GitHub.Enabled || !cfg.Output.EdgeTunnel.Enabled {
		t.Fatalf("both 应启用两个上传目标: %+v", cfg.Output)
	}
}
