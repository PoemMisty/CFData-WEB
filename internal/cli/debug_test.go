package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
)

// resetDebugLog 清理运行基准目录下的默认调试日志并注册测试结束清理。
func resetDebugLog(t *testing.T) string {
	t.Helper()
	path := debuglog.DefaultPath()
	_ = os.Remove(path)
	t.Cleanup(func() { _ = os.Remove(path) })
	return path
}

// readDebugLog 读取运行基准目录下的调试日志内容。
func readDebugLog(t *testing.T, _ string) string {
	t.Helper()
	raw, err := os.ReadFile(debuglog.DefaultPath())
	if err != nil {
		t.Fatalf("读取调试日志失败: %v", err)
	}
	return string(raw)
}

// TestEnableDebugReconfigure 验证 enableDebug 可重配置：error→all 升级生效、
// all→false 停写并恢复原始 logf、false→error 可重新启用且不重复包装。
func TestEnableDebugReconfigure(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	resetDebugLog(t)

	a, _, _ := newTestApp()
	var baseMsgs []string
	a.logf = func(format string, args ...any) {
		baseMsgs = append(baseMsgs, fmt.Sprintf(format, args...))
	}

	// error 级：仅错误关键字写入文件，原始输出保持一次。
	a.enableDebug("error")
	if a.debugLogger == nil || !a.debugLogger.Active() {
		t.Fatal("error 应启用调试日志")
	}
	a.logf("普通信息")
	a.logf("任务失败")
	raw := readDebugLog(t, dir)
	if strings.Contains(raw, "普通信息") {
		t.Fatalf("error 级不应写普通日志: %q", raw)
	}
	if !strings.Contains(raw, "任务失败") {
		t.Fatalf("error 级应写错误日志: %q", raw)
	}
	if len(baseMsgs) != 2 {
		t.Fatalf("原始 logf 调用次数 = %d，期望 2（无重复包装）", len(baseMsgs))
	}

	// 升级 all：普通信息也应写入。
	a.enableDebug("all")
	a.logf("普通升级信息")
	raw = readDebugLog(t, dir)
	if !strings.Contains(raw, "普通升级信息") {
		t.Fatalf("all 级应写普通日志: %q", raw)
	}
	if len(baseMsgs) != 3 {
		t.Fatalf("原始 logf 调用次数 = %d，期望 3", len(baseMsgs))
	}

	// 关闭：恢复原始 logf、清空 logger，不再写文件，原始输出仍收到一次。
	a.enableDebug("false")
	if a.debugLogger != nil {
		t.Fatal("关闭后 debugLogger 应为 nil")
	}
	a.logf("关闭后的普通信息")
	if strings.Contains(readDebugLog(t, dir), "关闭后的普通信息") {
		t.Fatalf("关闭后不应再写调试日志: %q", readDebugLog(t, dir))
	}
	if len(baseMsgs) != 4 {
		t.Fatalf("原始 logf 调用次数 = %d，期望 4", len(baseMsgs))
	}

	// 再次启用（false→error）且不重复包装：每次调用仅执行一次 baseLogf。
	a.enableDebug("error")
	a.logf("重新启用任务失败")
	raw = readDebugLog(t, dir)
	if !strings.Contains(raw, "重新启用任务失败") {
		t.Fatalf("重新启用后应写错误日志: %q", raw)
	}
	if len(baseMsgs) != 5 {
		t.Fatalf("原始 logf 调用次数 = %d，期望 5（无重复包装）", len(baseMsgs))
	}
	if count := strings.Count(raw, "重新启用任务失败"); count != 1 {
		t.Fatalf("日志出现 %d 次，期望恰好 1 次", count)
	}
}

// TestLoadConfigPathEnablesDebugLog 验证非菜单 loadConfig 路径按 runtime.debug=all
// 启用调试日志并写入运行基准目录的 cfdata-debug.log。
func TestLoadConfigPathEnablesDebugLog(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	resetDebugLog(t)

	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Runtime.Debug = "all"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }

	fs := a.newFlagSet("test")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	if err := fs.Parse([]string{"--config", filepath.Join(dir, "cfg.json")}); err != nil {
		t.Fatalf("解析参数失败: %v", err)
	}
	got, err := a.loadConfig(fs, &g)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}
	if got.Runtime.Debug != "all" {
		t.Fatalf("debug = %q，期望 all", got.Runtime.Debug)
	}
	if a.debugLogger == nil || !a.debugLogger.Active() {
		t.Fatal("loadConfig 路径应在 runtime.debug=all 时启用调试日志")
	}
	a.logf("配置启用的普通日志")
	if !strings.Contains(readDebugLog(t, dir), "配置启用的普通日志") {
		t.Fatalf("调试日志缺少 loadConfig 路径日志: %q", readDebugLog(t, dir))
	}
}

// TestDebugFlagEnablesDebugLog 验证全局 --debug 经 loadConfig 启用日志并落盘。
func TestDebugFlagEnablesDebugLog(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	resetDebugLog(t)

	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Runtime.Debug = "false"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }

	fs := a.newFlagSet("test")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	if err := fs.Parse([]string{"--debug"}); err != nil {
		t.Fatalf("解析参数失败: %v", err)
	}
	got, err := a.loadConfig(fs, &g)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}
	if got.Runtime.Debug != "true" {
		t.Fatalf("debug = %q，期望 true", got.Runtime.Debug)
	}
	if a.debugLogger == nil || !a.debugLogger.Active() {
		t.Fatal("--debug 应启用调试日志")
	}
	// --debug 映射为 error 级：仅含错误关键字的日志落盘。
	a.logf("命令行开启任务失败")
	if !strings.Contains(readDebugLog(t, dir), "命令行开启任务失败") {
		t.Fatalf("调试日志缺少 --debug 路径日志: %q", readDebugLog(t, dir))
	}
}

// TestApplyGlobalConfigDebugOverride 验证 --debug 对配置 runtime.debug 的覆盖语义：
// 开启时保留已启用的 all（含 legacy full/全部），否则置 true（error）；关闭置 false。
func TestApplyGlobalConfigDebugOverride(t *testing.T) {
	cases := []struct {
		name    string
		current string
		enabled bool
		want    string
	}{
		{"preserve all", "all", true, "all"},
		{"preserve legacy full", "full", true, "all"},
		{"preserve legacy 全部", "全部", true, "all"},
		{"error stays error", "error", true, "true"},
		{"false enables error", "false", true, "true"},
		{"empty enables error", "", true, "true"},
		{"disable overrides all", "all", false, "false"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			var g globalFlags
			registerGlobalFlags(fs, &g)
			args := []string{"--debug=false"}
			if tt.enabled {
				args = []string{"--debug"}
			}
			if err := fs.Parse(args); err != nil {
				t.Fatalf("解析参数失败: %v", err)
			}
			cfg := fakeConfig()
			cfg.Runtime.Debug = tt.current
			applyGlobalConfig(&cfg, fs, &g)
			if cfg.Runtime.Debug != tt.want {
				t.Fatalf("debug = %q，期望 %q", cfg.Runtime.Debug, tt.want)
			}
		})
	}
}
