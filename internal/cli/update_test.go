package cli

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/banner"
	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// runMenuArgs 以 `cli --config path` 加附加全局参数进入交互菜单。
func runMenuArgs(t *testing.T, a *app, cfgPath string, extra ...string) error {
	t.Helper()
	args := append([]string{"cli", "--config", cfgPath}, extra...)
	return a.runContext(context.Background(), args, "test")
}

// runMenuVersion 以指定构建版本进入交互菜单，供横幅/更新用例复用。
func runMenuVersion(t *testing.T, a *app, cfgPath, version string) error {
	t.Helper()
	return a.runContext(context.Background(), []string{"cli", "--config", cfgPath}, version)
}

// TestMenuBannerWide 验证宽屏下显示绿色加粗块字横幅，作者与版本行保持默认色。
func TestMenuBannerWide(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "0\n")
	a.termWidth = func() int { return 120 }
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	for _, line := range banner.Lines() {
		if !strings.Contains(text, "\x1b[1;32m"+line+"\x1b[0m\n") {
			t.Fatalf("宽屏输出缺少绿色块字行 %q:\n%s", line, text)
		}
	}
	for _, want := range []string{"\n作者：PoemMisty\n", "版本: dev"} {
		if !strings.Contains(text, want) {
			t.Fatalf("宽屏输出缺少 %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b[1;32m作者：PoemMisty") {
		t.Fatalf("作者行不应着色:\n%s", text)
	}
}

// TestMenuBannerNarrow 验证窄屏回退为绿色加粗单行标题，作者与版本仍为默认色。
func TestMenuBannerNarrow(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "0\n")
	a.termWidth = func() int { return banner.Width() - 1 }
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{"\x1b[1;32mCFData-WEB\x1b[0m\n", "\n作者：PoemMisty\n", "版本: dev"} {
		if !strings.Contains(text, want) {
			t.Fatalf("窄屏输出缺少 %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, banner.Lines()[0]) {
		t.Fatalf("窄屏不应显示块字横幅:\n%s", text)
	}
}

// TestMenuBannerNoColorFromConfig 验证配置 runtime.noColor=true 时横幅不输出 ANSI。
func TestMenuBannerNoColorFromConfig(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "0\n")
	a.termWidth = func() int { return 120 }
	cfg := fakeConfig()
	cfg.Runtime.NoColor = true
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	if strings.Contains(text, "\x1b[") {
		t.Fatalf("runtime.noColor=true 不应输出 ANSI:\n%s", text)
	}
	for _, line := range banner.Lines() {
		if !strings.Contains(text, "\n"+line+"\n") {
			t.Fatalf("无色横幅缺少块字行 %q:\n%s", line, text)
		}
	}
	if !strings.Contains(text, "\n作者：PoemMisty\n") {
		t.Fatalf("无色横幅缺少作者行:\n%s", text)
	}
}

// TestMenuBannerNoColorNarrow 验证窄终端回退标题同样遵循 runtime.noColor。
func TestMenuBannerNoColorNarrow(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "0\n")
	a.termWidth = func() int { return banner.Width() - 1 }
	cfg := fakeConfig()
	cfg.Runtime.NoColor = true
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	if strings.Contains(text, "\x1b[") || !strings.Contains(text, "\nCFData-WEB\n") {
		t.Fatalf("窄屏无色回退异常:\n%s", text)
	}
}

// TestMenuBannerNoColorFlagOverridesConfig 验证显式 --no-color 与 --no-color=false 的覆盖优先级。
func TestMenuBannerNoColorFlagOverridesConfig(t *testing.T) {
	t.Run("--no-color 覆盖配置 false", func(t *testing.T) {
		a, out, cfgPath := menuTestApp(t, "0\n")
		a.termWidth = func() int { return 120 }
		cfg := fakeConfig()
		cfg.Runtime.NoColor = false
		a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
		if err := runMenuArgs(t, a, cfgPath, "--no-color"); err != nil {
			t.Fatalf("菜单执行失败: %v", err)
		}
		if strings.Contains(out.String(), "\x1b[") {
			t.Fatalf("--no-color 应禁用 ANSI:\n%s", out.String())
		}
	})
	t.Run("--no-color=false 覆盖配置 true", func(t *testing.T) {
		a, out, cfgPath := menuTestApp(t, "0\n")
		a.termWidth = func() int { return 120 }
		cfg := fakeConfig()
		cfg.Runtime.NoColor = true
		a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
		if err := runMenuArgs(t, a, cfgPath, "--no-color=false"); err != nil {
			t.Fatalf("菜单执行失败: %v", err)
		}
		if !strings.Contains(out.String(), "\x1b[1;32m") {
			t.Fatalf("--no-color=false 应覆盖配置并着色:\n%s", out.String())
		}
	})
}

// TestMenuBannerRefreshesAfterConfigSave 验证菜单内保存 no-color 后返回主菜单横幅即时刷新。
func TestMenuBannerRefreshesAfterConfigSave(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "1\n4\n18\ny\ns\nn\n0\n0\n")
	a.termWidth = func() int { return 120 }
	cfg := fakeConfig()
	cfg.Runtime.NoColor = false
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("预置配置失败: %v", err)
	}
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	first := strings.Index(text, "== 主菜单 ==")
	last := strings.LastIndex(text, "== 主菜单 ==")
	if first < 0 || first == last {
		t.Fatalf("应至少两次显示主菜单:\n%s", text)
	}
	if !strings.Contains(text[:last], "\x1b[1;32m") {
		t.Fatalf("保存前主菜单应着色:\n%s", text)
	}
	if strings.Contains(text[last:], "\x1b[") {
		t.Fatalf("保存 no-color=true 后返回主菜单不应输出 ANSI:\n%s", text[last:])
	}
	saved, err := config.Load(cfgPath)
	if err != nil || !saved.Runtime.NoColor {
		t.Fatalf("配置保存后 runtime.noColor 应为 true: cfg=%+v err=%v", saved.Runtime, err)
	}
}

// TestMenuUpdateFlow 验证「更新」先检查版本再执行数据更新 seam。
func TestMenuUpdateFlow(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "4\n0\n")
	a.termWidth = func() int { return 120 }
	cfg := fakeConfig()
	updated := false
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.checkLatest = func(context.Context, *http.Client, string) (remote.VersionInfo, error) {
		return remote.VersionInfo{Latest: "v9.9.9", HasUpdate: true, URL: "https://example/x"}, nil
	}
	a.deps.updateData = func(context.Context, config.File, func(string, ...any)) error {
		updated = true
		return nil
	}
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !updated {
		t.Fatal("未触发数据更新 seam")
	}
	text := out.String()
	for _, want := range []string{"最新版本: v9.9.9", "发现新版本", "数据已更新"} {
		if !strings.Contains(text, want) {
			t.Fatalf("更新输出缺少 %q:\n%s", want, text)
		}
	}
}

// TestMenuUpdateEnablesDebug 验证菜单「4) 更新」按 runtime.debug 启用调试日志。
//
// 更新路径不走 a.loadConfig，曾漏接 enableDebug；这里以 debug=all 跑更新流程并
// 断言 debugLogger 激活且 a.logf 写入运行基准目录的 cfdata-debug.log。
func TestMenuUpdateEnablesDebug(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	resetDebugLog(t)

	a, _, cfgPath := menuTestApp(t, "4\n0\n")
	a.termWidth = func() int { return 120 }
	cfg := fakeConfig()
	cfg.Runtime.Debug = "all"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.checkLatest = func(context.Context, *http.Client, string) (remote.VersionInfo, error) {
		return remote.VersionInfo{Latest: "v9.9.9"}, nil
	}
	a.deps.updateData = func(context.Context, config.File, func(string, ...any)) error { return nil }
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if a.debugLogger == nil || !a.debugLogger.Active() {
		t.Fatal("菜单更新路径应在 runtime.debug=all 时启用调试日志")
	}
	a.logf("菜单更新任务失败")
	raw, err := os.ReadFile(debuglog.DefaultPath())
	if err != nil {
		t.Fatalf("读取调试日志失败: %v", err)
	}
	if !strings.Contains(string(raw), "菜单更新任务失败") {
		t.Fatalf("调试日志缺少更新路径日志: %q", raw)
	}
}

// TestMenuUpdateFailureRedacted 验证版本检查与更新失败均回显固定脱敏文案。
func TestMenuUpdateFailureRedacted(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "4\n0\n")
	a.termWidth = func() int { return 120 }
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.checkLatest = func(context.Context, *http.Client, string) (remote.VersionInfo, error) {
		return remote.VersionInfo{}, errors.New("https://api.github.com?token=topsecret")
	}
	a.deps.updateData = func(context.Context, config.File, func(string, ...any)) error {
		return errors.New("download https://u:p@h/x")
	}
	if err := runMenuVersion(t, a, cfgPath, "dev"); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{"检查更新失败，请稍后重试", "数据更新失败"} {
		if !strings.Contains(text, want) {
			t.Fatalf("失败输出缺少 %q:\n%s", want, text)
		}
	}
	for _, secret := range []string{"topsecret", "u:p@"} {
		if strings.Contains(text, secret) {
			t.Fatalf("输出泄露敏感信息 %q:\n%s", secret, text)
		}
	}
}
