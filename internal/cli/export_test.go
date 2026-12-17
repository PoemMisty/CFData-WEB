package cli

import (
	"context"
	"flag"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// TestMergeOfficialSpeed 验证 ip:port 优先与 IP 回退。
func TestMergeOfficialSpeed(t *testing.T) {
	tests := []model.TestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 80},
		{IP: "3.3.3.3", Port: 80},
	}
	measurements := []speed.Measurement{
		{IP: "1.1.1.1", Port: 443, Tested: true, Text: "9.00MB/s"},
		{IP: "2.2.2.2", Port: 999, Tested: true, Text: "4.00MB/s"},
		{IP: "3.3.3.3", Port: 80, Tested: false, Text: "ignored"},
	}
	got := mergeOfficialSpeed(tests, measurements)
	if got[0].Speed != "9.00MB/s" {
		t.Fatalf("ip:port 命中失败: %+v", got[0])
	}
	if got[1].Speed != "4.00MB/s" {
		t.Fatalf("IP 回退失败: %+v", got[1])
	}
	if got[2].Speed != "" {
		t.Fatalf("未测速项不应合并: %+v", got[2])
	}
	if tests[0].Speed != "" {
		t.Fatal("不应修改入参切片")
	}
}

// TestApplyExportFlags 验证仅显式参数覆盖导出配置。
func TestApplyExportFlags(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var f exportFlags
	registerExportFlags(fs, &f)
	if err := fs.Parse([]string{"--out", "custom", "--format", "csv", "--start-row", "3"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	target := config.Default().Output.Export
	applyExportFlags(&target, newFlagVisitor(fs), f)
	if target.File != "custom" || target.Format != "csv" || target.StartRow != 3 {
		t.Fatalf("显式覆盖失败: %+v", target)
	}
	if target.EndRow != 20 {
		t.Fatalf("未显式设置的 endRow 被改动: %d", target.EndRow)
	}
}

// TestApplyUploadFlags 验证上传目标切换与非法值。
func TestApplyUploadFlags(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var f uploadFlags
	registerUploadFlags(fs, &f)
	if err := fs.Parse([]string{"--upload", "both"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	out := config.Default().Output
	if err := applyUploadFlags(&out, newFlagVisitor(fs), f); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if !out.GitHub.Enabled || !out.EdgeTunnel.Enabled {
		t.Fatalf("both 未启用两个目标: %+v", out)
	}

	fs2 := flag.NewFlagSet("test", flag.ContinueOnError)
	var f2 uploadFlags
	registerUploadFlags(fs2, &f2)
	if err := fs2.Parse([]string{"--upload", "bogus"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	out2 := config.Default().Output
	if err := applyUploadFlags(&out2, newFlagVisitor(fs2), f2); err == nil {
		t.Fatal("非法 upload 应报错")
	}
}

// TestExportOptionsFor 验证导出分节映射与数值过滤阈值。
func TestExportOptionsFor(t *testing.T) {
	cfg := fakeConfig()
	cfg.Output.Export.StartRow = 2
	cfg.Output.Export.EndRow = 4
	latency := 120
	loss := 5.5
	speed := 2.5
	cfg.Output.Export.LatencyMax = &latency
	cfg.Output.Export.LossMax = &loss
	cfg.Output.Export.SpeedMin = &speed
	opts := exportOptionsFor(cfg, 0.7)
	if opts.StartRow != 2 || opts.EndRow != 4 || opts.QualifiedSpeedMin != 0.7 {
		t.Fatalf("映射异常: %+v", opts)
	}
	if opts.LatencyMax == nil || *opts.LatencyMax != 120 {
		t.Fatalf("LatencyMax 映射异常: %+v", opts.LatencyMax)
	}
	if opts.LossMax == nil || *opts.LossMax != 5.5 {
		t.Fatalf("LossMax 映射异常: %+v", opts.LossMax)
	}
	if opts.SpeedMin == nil || *opts.SpeedMin != 2.5 {
		t.Fatalf("SpeedMin 映射异常: %+v", opts.SpeedMin)
	}
}

// TestSplitGitHubRepo 验证 owner/repo 解析。
func TestSplitGitHubRepo(t *testing.T) {
	owner, repo, err := splitGitHubRepo(" owner / repo ")
	if err != nil || owner != "owner" || repo != "repo" {
		t.Fatalf("解析异常: owner=%q repo=%q err=%v", owner, repo, err)
	}
	for _, bad := range []string{"", "owner", "a/b/c", "/repo", "owner/"} {
		if _, _, err := splitGitHubRepo(bad); err == nil {
			t.Fatalf("%q 应报错", bad)
		}
	}
}

// TestApplyNSBCompactMapsFields 验证 --compact 双向映射导出字段且显式 --fields 优先。
func TestApplyNSBCompactMapsFields(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var f nsbFlags
	registerNSBFlags(fs, &f)
	if err := fs.Parse([]string{"--compact=true"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	cfg := config.Default()
	cfg.Output.Export.Fields = "all"
	if err := applyNSBFlags(&cfg, fs, f); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if cfg.Output.Export.Fields != "compact" {
		t.Fatalf("--compact=true 应映射 fields=compact，实际 %q", cfg.Output.Export.Fields)
	}

	// --compact=false 必须反向映射回 all，避免残留默认精简字段。
	fsFalse := flag.NewFlagSet("test", flag.ContinueOnError)
	var fFalse nsbFlags
	registerNSBFlags(fsFalse, &fFalse)
	if err := fsFalse.Parse([]string{"--compact=false"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	cfgFalse := config.Default()
	cfgFalse.Output.Export.Fields = "compact"
	if err := applyNSBFlags(&cfgFalse, fsFalse, fFalse); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if cfgFalse.Output.Export.Fields != "all" {
		t.Fatalf("--compact=false 应映射 fields=all，实际 %q", cfgFalse.Output.Export.Fields)
	}

	fs2 := flag.NewFlagSet("test", flag.ContinueOnError)
	var f2 nsbFlags
	registerNSBFlags(fs2, &f2)
	if err := fs2.Parse([]string{"--compact=true", "--fields", "all"}); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	cfg2 := config.Default()
	if err := applyNSBFlags(&cfg2, fs2, f2); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if cfg2.Output.Export.Fields != "all" {
		t.Fatalf("显式 --fields 应优先，实际 %q", cfg2.Output.Export.Fields)
	}
}

// TestExportResultsLogsFilteredRowCount 验证导出日志使用区间过滤后的行数。
//
// renderExport 注入为与默认 export.Render 相同的 Filter 逻辑，捕获实际渲染行数；
// 两个输入行在 StartRow=1/EndRow=1 下应只导出 1 行，日志不得再报过滤前的 2 行。
func TestExportResultsLogsFilteredRowCount(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Output.Export.Format = "csv"
	cfg.Output.Export.StartRow = 1
	cfg.Output.Export.EndRow = 1
	rows := []export.Row{
		{"ipport": "1.1.1.1:443", "ip": "1.1.1.1", "port": "443"},
		{"ipport": "2.2.2.2:443", "ip": "2.2.2.2", "port": "443"},
	}
	renderedRows := -1
	a.deps.renderExport = func(r []export.Row, opts export.Options) (string, error) {
		renderedRows = len(export.Filter(r, opts))
		return "content", nil
	}
	a.deps.writeExportFile = func(string, string, string) (string, error) {
		return "/tmp/out.csv", nil
	}
	if err := a.exportResults(context.Background(), cfg, rows, 0); err != nil {
		t.Fatalf("导出失败: %v", err)
	}
	if renderedRows != 1 {
		t.Fatalf("渲染行数 = %d，期望 1", renderedRows)
	}
	if got := out.String(); !strings.Contains(got, "已导出 1 行到 /tmp/out.csv") {
		t.Fatalf("日志未使用过滤后行数: %q", got)
	}
}

// TestResolveFilename 验证导出最终文件名解析。
func TestResolveFilename(t *testing.T) {
	cases := []struct {
		// path 是输入文件名。
		path string
		// format 是导出格式。
		format string
		// want 是期望文件名。
		want string
	}{
		{path: "", format: "txt", want: "cfdata-results.txt"},
		{path: "cfdata-results", format: "txt", want: "cfdata-results.txt"},
		{path: "cfdata-results.csv", format: "txt", want: "cfdata-results.txt"},
		{path: "dir/out", format: "csv", want: "out.csv"},
	}
	for _, tc := range cases {
		got, err := export.ResolveFilename(tc.path, tc.format)
		if err != nil {
			t.Fatalf("ResolveFilename(%q,%q) 失败: %v", tc.path, tc.format, err)
		}
		if got != tc.want {
			t.Fatalf("ResolveFilename(%q,%q) = %q，期望 %q", tc.path, tc.format, got, tc.want)
		}
	}
	if _, err := export.ResolveFilename("x", "json"); err == nil {
		t.Fatal("非法格式应报错")
	}
}

// TestResolveGitHubToken 验证 token 文件优先与内联回退。
func TestResolveGitHubToken(t *testing.T) {
	a, _, _ := newTestApp()
	a.deps.readFile = func(string) ([]byte, error) { return []byte(" file-token \n"), nil }
	gh := config.GitHub{Token: "inline", TokenFile: "token.txt"}
	token, err := a.resolveGitHubToken(gh)
	if err != nil || token != "file-token" {
		t.Fatalf("文件 token 优先失败: token=%q err=%v", token, err)
	}
	gh.TokenFile = ""
	token, err = a.resolveGitHubToken(gh)
	if err != nil || token != "inline" {
		t.Fatalf("内联 token 回退失败: token=%q err=%v", token, err)
	}
	a.deps.readFile = func(string) ([]byte, error) { return []byte("   "), nil }
	if _, err := a.resolveGitHubToken(config.GitHub{TokenFile: "empty"}); err == nil {
		t.Fatal("空 token 文件应报错")
	}
}
