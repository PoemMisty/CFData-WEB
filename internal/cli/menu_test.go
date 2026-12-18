package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// menuRecorder 记录菜单触发的执行 seam 调用。
type menuRecorder struct {
	// calls 是阶段名列表。
	calls []string
	// scanMode 是官方扫描实际使用的扫描方式。
	scanMode string
}

// hit 报告是否触发了指定阶段。
func (r *menuRecorder) hit(name string) bool { return containsCall(r.calls, name) }

// menuTestApp 构造交互菜单测试用 app（TTY、注入输入）并返回配置路径。
func menuTestApp(t *testing.T, input string) (*app, *bytes.Buffer, string) {
	t.Helper()
	a, out, _ := newTestApp()
	a.in = strings.NewReader(input)
	a.isTerminal = func() bool { return true }
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	return a, out, cfgPath
}

// installOfficialStop 用扫描阶段即返回错误的 seam 短路官方管线并记录调用。
func installOfficialStop(t *testing.T, a *app, cfg *config.File) *menuRecorder {
	t.Helper()
	rec := &menuRecorder{}
	a.deps.loadConfig = func(string) (config.File, error) { return *cfg, nil }
	a.deps.newDialer = func(config.File) *netx.Dialer { return nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.loadLocations = func(context.Context, config.File, func(string, ...any)) scan.LocationLookup {
		return nil
	}
	a.deps.officialSource = func(int, *http.Client) scan.Source { return nil }
	a.deps.runOfficial = func(_ context.Context, opts scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
		rec.calls = append(rec.calls, "official")
		rec.scanMode = opts.ScanMode
		return nil, nil, errors.New("stop")
	}
	return rec
}

// installNSBStop 用扫描阶段即返回错误的 seam 短路非标管线并记录调用。
func installNSBStop(t *testing.T, a *app, cfg *config.File) *menuRecorder {
	t.Helper()
	rec := &menuRecorder{}
	a.deps.loadConfig = func(string) (config.File, error) { return *cfg, nil }
	a.deps.loadNSBInputs = func(context.Context, config.File) ([]byte, error) {
		return []byte("1.1.1.1"), nil
	}
	a.deps.parseNSBInputs = func([]byte, int) ([]scan.Endpoint, error) {
		return []scan.Endpoint{{Host: "1.1.1.1", Port: 443}}, nil
	}
	a.deps.newDialer = func(config.File) *netx.Dialer { return nil }
	a.deps.resolveEndpoints = func(_ context.Context, _ *netx.Dialer, eps []scan.Endpoint, _ int, _ func(done, total int)) ([]scan.Endpoint, error) {
		return eps, nil
	}
	a.deps.loadLocations = func(context.Context, config.File, func(string, ...any)) scan.LocationLookup {
		return nil
	}
	a.deps.runNSB = func(context.Context, scan.NSBOptions) ([]model.IPTestResult, error) {
		rec.calls = append(rec.calls, "nsb")
		return nil, errors.New("stop")
	}
	return rec
}

// runMenuContext 以 `cli --config path` 进入菜单。
func runMenuContext(t *testing.T, a *app, cfgPath string) error {
	t.Helper()
	return a.runContext(context.Background(), []string{"cli", "--config", cfgPath}, "test")
}

// TestMenuOfficialSubmenu 验证进入官方 1 级菜单且含精简项与常用字段。
func TestMenuOfficialSubmenu(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "1\n3\n0\n0\n0\n")
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{"官方优选", "启动(自定义参数)", "精简 IPv4 地址库", "官方测速 URL"} {
		if !strings.Contains(text, want) {
			t.Fatalf("输出缺少 %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "非标测速 URL") {
		t.Fatalf("官方菜单不应出现非标字段:\n%s", text)
	}
}

// TestOfficialPortField 验证菜单“测试端口”仅接受 13 个官方端口并能写回配置。
func TestOfficialPortField(t *testing.T) {
	field := officialPortField()
	for _, port := range config.OfficialPorts() {
		cfg := config.Default()
		if err := field.set(&cfg, strconv.Itoa(port)); err != nil {
			t.Fatalf("端口 %d 应被接受: %v", port, err)
		}
		if cfg.Official.Port != port {
			t.Fatalf("写回端口 = %d，期望 %d", cfg.Official.Port, port)
		}
	}
	cfg := config.Default()
	if err := field.set(&cfg, "8444"); err == nil {
		t.Fatal("非官方端口应被拒绝")
	} else if !strings.Contains(err.Error(), config.OfficialPortsText()) || strings.Contains(err.Error(), "[") {
		t.Fatalf("拒绝文案应列出中文顿号分隔的允许端口而非 Go 切片格式，实际 %q", err.Error())
	}
	if err := field.set(&cfg, "abc"); err == nil {
		t.Fatal("非整数应被拒绝")
	}
}

// TestMenuNSBSubmenu 验证进入非标 1 级菜单且不含精简项，显示非标字段。
func TestMenuNSBSubmenu(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "2\n3\n0\n0\n0\n")
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{"非标优选", "启动(自定义参数)", "非标测速 URL"} {
		if !strings.Contains(text, want) {
			t.Fatalf("输出缺少 %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "精简 IPv4 地址库") {
		t.Fatalf("非标菜单不应出现精简项:\n%s", text)
	}
	if strings.Contains(text, "官方测速 URL") {
		t.Fatalf("非标菜单不应出现官方字段:\n%s", text)
	}
}

// TestMenuInvalidChoiceRetries 验证非法选择提示重试后仍可退出。
func TestMenuInvalidChoiceRetries(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "9\n0\n")
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !strings.Contains(out.String(), "无效选择") {
		t.Fatalf("缺少无效选择提示:\n%s", out.String())
	}
}

// TestMenuOfficialStartKeepsMenuAlive 验证启动触发执行 seam，出错后仍回到菜单。
func TestMenuOfficialStartKeepsMenuAlive(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "1\n1\n0\n0\n")
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !rec.hit("official") {
		t.Fatalf("未触发官方执行 seam: %v", rec.calls)
	}
	if !strings.Contains(out.String(), "执行失败") {
		t.Fatalf("执行错误应打印并回到菜单:\n%s", out.String())
	}
}

// TestMenuNSBStart 验证非标启动触发执行 seam。
func TestMenuNSBStart(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "2\n1\n1\nhttps://example.com/list.txt\n0\n0\n")
	cfg := fakeConfig()
	rec := installNSBStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !rec.hit("nsb") {
		t.Fatalf("未触发非标执行 seam: %v", rec.calls)
	}
}

// TestMenuCompactFlow 验证官方 5 精简执行并回到 1 级菜单。
func TestMenuCompactFlow(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n5\ny\n0\n0\n")
	cfg := fakeConfig()
	called := false
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.officialSource = func(int, *http.Client) scan.Source { return nil }
	a.deps.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		called = true
		return scan.CompactResult{}, errors.New("stop")
	}
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !called {
		t.Fatal("未触发精简 seam")
	}
}

// TestMenuUpload 验证上传确认后按配置目标执行上传 seam。
func TestMenuUpload(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "3\ny\n0\n")
	cfg := fakeConfig()
	cfg.Output.GitHub.Enabled = true
	cfg.Output.GitHub.Repo = "owner/repo"
	cfg.Output.GitHub.Path = "x"
	cfg.Output.GitHub.Token = "tok"
	uploaded := false
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.readFile = func(string) ([]byte, error) { return []byte("body"), nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.uploadGitHub = func(context.Context, remote.GitHubOptions) (string, error) {
		uploaded = true
		return "https://example.invalid/raw", nil
	}
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !uploaded {
		t.Fatalf("未触发上传 seam:\n%s", out.String())
	}
}

// TestMenuAdvancedShowsSafeFields 验证高级参数列出网络/上传字段且不含内联密钥。
func TestMenuAdvancedShowsSafeFields(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "1\n4\n0\n0\n")
	cfg := fakeConfig()
	cfg.Output.GitHub.Token = "ghp_secret"
	cfg.Output.EdgeTunnel.Password = "pw-secret"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{"管理面代理", "GitHub token-file", "EdgeTunnel host", "精简启用(compact.enabled)", "菜单不读取、不回显"} {
		if !strings.Contains(text, want) {
			t.Fatalf("高级参数缺少 %q:\n%s", want, text)
		}
	}
	for _, secret := range []string{"ghp_secret", "pw-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("菜单泄露密钥 %q:\n%s", secret, text)
		}
	}
}

// TestMenuEditCommonSaveAndStart 验证改字段→保存到临时配置→config.Load 读回→确认启动。
func TestMenuEditCommonSaveAndStart(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n3\n1\nhttping\ns\ny\n0\n0\n")
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("读回保存的配置失败: %v", err)
	}
	if saved.Scan.Mode != model.ScanModeHTTPing {
		t.Fatalf("保存后 scan.mode = %q，期望 httping", saved.Scan.Mode)
	}
	if !rec.hit("official") || rec.scanMode != model.ScanModeHTTPing {
		t.Fatalf("保存后启动参数异常: calls=%v mode=%q", rec.calls, rec.scanMode)
	}
}

// TestMenuEditCommonSyncsMode 验证保存时把运行模式同步为当前测试项。
//
// 以 nsb 作为配置初始 mode，进入官方常用参数保存，读回应为 official，
// 确保后续 cli run 按最近一次保存的测试项执行。
func TestMenuEditCommonSyncsMode(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n3\n1\nhttping\ns\nn\n0\n0\n")
	cfg := fakeConfig()
	cfg.Mode = config.ModeNSB
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("读回保存的配置失败: %v", err)
	}
	if saved.Mode != config.ModeOfficial {
		t.Fatalf("保存后 mode = %q，期望同步为 %q", saved.Mode, config.ModeOfficial)
	}
}

// TestMenuCustomStartSyncsMode 验证「启动(自定义参数)」保存选“是”时同步 mode。
func TestMenuCustomStartSyncsMode(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n2\n1\ny\n0\n0\n0\n")
	cfg := fakeConfig()
	cfg.Mode = config.ModeNSB
	installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("读回保存的配置失败: %v", err)
	}
	if saved.Mode != config.ModeOfficial {
		t.Fatalf("保存后 mode = %q，期望同步为 %q", saved.Mode, config.ModeOfficial)
	}
}

// TestMenuEditAdvancedSyncsMode 验证修改高级参数保存时同步 mode。
func TestMenuEditAdvancedSyncsMode(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n4\n1\n1.1.1.1\ns\nn\n0\n0\n")
	cfg := fakeConfig()
	cfg.Mode = config.ModeNSB
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("读回保存的配置失败: %v", err)
	}
	if saved.Mode != config.ModeOfficial {
		t.Fatalf("保存后 mode = %q，期望同步为 %q", saved.Mode, config.ModeOfficial)
	}
}

// TestMenuEditInvalidValueRetries 验证非法值提示重试，放弃后不写盘。
func TestMenuEditInvalidValueRetries(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "1\n3\n1\nbogus\n0\n0\n0\n")
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !strings.Contains(out.String(), "输入无效") {
		t.Fatalf("缺少非法值提示:\n%s", out.String())
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("放弃编辑不应写盘，stat err=%v", err)
	}
}

// TestMenuCustomParamsStartNoSave 验证临时副本编辑生效、默认不保存也按临时参数启动。
func TestMenuCustomParamsStartNoSave(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n2\n2\n1\nhttping\ns\n1\nn\n0\n0\n0\n")
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !rec.hit("official") || rec.scanMode != model.ScanModeHTTPing {
		t.Fatalf("临时参数未生效: calls=%v mode=%q", rec.calls, rec.scanMode)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("默认不保存时不应写盘，stat err=%v", err)
	}
}

// TestMenuCustomParamsSaveYes 验证选择保存时落盘并可被 config.Load 读回。
func TestMenuCustomParamsSaveYes(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n2\n1\ny\n0\n0\n0\n")
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !rec.hit("official") {
		t.Fatalf("未按临时参数启动: %v", rec.calls)
	}
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("选择保存后配置应可读回: %v", err)
	}
}

// TestCLIRunExplicit 验证 `cli run` 直接执行且不进入菜单。
func TestCLIRunExplicit(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "")
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	args := []string{"cli", "run", "--config", cfgPath}
	if err := a.runContext(context.Background(), args, "test"); err == nil {
		t.Fatal("cli run 应把执行错误向上返回（由 main 处理）")
	}
	if !rec.hit("official") {
		t.Fatalf("cli run 未执行管线: %v", rec.calls)
	}
	if strings.Contains(out.String(), "主菜单") {
		t.Fatalf("cli run 不应进入菜单:\n%s", out.String())
	}
}

// TestCLINonTTYAutoRun 验证非 TTY 下 cli 自动按保存配置执行。
func TestCLINonTTYAutoRun(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "")
	a.isTerminal = func() bool { return false }
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	if err := a.runContext(context.Background(), []string{"cli", "--config", cfgPath}, "test"); err == nil {
		t.Fatal("非 TTY cli 应把执行错误向上返回（由 main 处理）")
	}
	if !rec.hit("official") {
		t.Fatalf("非 TTY 未执行管线: %v", rec.calls)
	}
	if strings.Contains(out.String(), "主菜单") {
		t.Fatalf("非 TTY 不应进入菜单:\n%s", out.String())
	}
}

// TestCLIRunMisplaced 验证 `cli --config x run` 给出 run 位置提示。
func TestCLIRunMisplaced(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "")
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	err := a.runContext(context.Background(), []string{"cli", "--config", cfgPath, "run"}, "test")
	if err == nil || !strings.Contains(err.Error(), "紧跟") {
		t.Fatalf("错位 run 应报错提示，实际: %v", err)
	}
}

// newFieldState 构造仅用于字段编辑/读取的菜单状态。
func newFieldState(input string) (*menuState, *bytes.Buffer) {
	out := &bytes.Buffer{}
	a := &app{
		out:        out,
		errOut:     out,
		in:         strings.NewReader(input),
		isTerminal: func() bool { return true },
		logf:       func(string, ...any) {},
		deps:       defaultDeps(),
	}
	return &menuState{app: a, ctx: context.Background(), reader: bufio.NewReader(a.in), cfgPath: "cfg.json"}, out
}

// TestMenuSetters 直接覆盖整数/浮点/布尔/枚举/IP 类型 setter 的合法与非法输入。
func TestMenuSetters(t *testing.T) {
	cfg := config.Default()
	threads := func(c *config.File) *int { return &c.Official.Threads }
	if err := setInt(threads, 1, -1)(&cfg, "50"); err != nil || cfg.Official.Threads != 50 {
		t.Fatalf("setInt 合法值失败: %v", err)
	}
	if err := setInt(threads, 1, -1)(&cfg, "0"); err == nil {
		t.Fatal("setInt 下界应报错")
	}
	if err := setInt(threads, 1, -1)(&cfg, "x"); err == nil {
		t.Fatal("setInt 非整数应报错")
	}
	port := func(c *config.File) *int { return &c.Official.Port }
	if err := setInt(port, 1, 65535)(&cfg, "70000"); err == nil {
		t.Fatal("setInt 上界应报错")
	}

	minMB := func(c *config.File) *float64 { return &c.Official.Speed.MinMB }
	if err := setFloat(minMB, 0)(&cfg, "1.5"); err != nil || cfg.Official.Speed.MinMB != 1.5 {
		t.Fatalf("setFloat 合法值失败: %v", err)
	}
	if err := setFloat(minMB, 0)(&cfg, "-1"); err == nil {
		t.Fatal("setFloat 下界应报错")
	}
	if err := setFloat(minMB, 0)(&cfg, "x"); err == nil {
		t.Fatal("setFloat 非数字应报错")
	}

	tls := func(c *config.File) *bool { return &c.NSB.TLS }
	if err := setBool(tls)(&cfg, "n"); err != nil || cfg.NSB.TLS {
		t.Fatalf("setBool false 失败: %v", err)
	}
	if err := setBool(tls)(&cfg, "yes"); err != nil || !cfg.NSB.TLS {
		t.Fatalf("setBool true 失败: %v", err)
	}
	if err := setBool(tls)(&cfg, "maybe"); err == nil {
		t.Fatal("setBool 非法值应报错")
	}

	mode := func(c *config.File) *string { return &c.Scan.Mode }
	if err := setEnum(mode, "tcping", "httping")(&cfg, "HTTPING"); err != nil || cfg.Scan.Mode != "httping" {
		t.Fatalf("setEnum 合法值失败: %v", err)
	}
	if err := setEnum(mode, "tcping", "httping")(&cfg, "bogus"); err == nil {
		t.Fatal("setEnum 非法值应报错")
	}

	if err := setOfficialIPType(&cfg, "6"); err != nil || cfg.Official.IPType != 6 {
		t.Fatalf("setOfficialIPType 合法值失败: %v", err)
	}
	if err := setOfficialIPType(&cfg, "5"); err == nil {
		t.Fatal("setOfficialIPType 非法值应报错")
	}
}

// TestMenuHelpers 覆盖字段构造器 get、布尔/混合输入摘要与多行读取。
func TestMenuHelpers(t *testing.T) {
	cfg := config.Default()
	if got := boolText(false); got != "false" {
		t.Fatalf("boolText(false) = %q", got)
	}
	if got := summarizeMixed(""); got != "(空)" {
		t.Fatalf("summarizeMixed 空串 = %q", got)
	}
	if got := summarizeMixed("a\nb"); got != "2 行" {
		t.Fatalf("summarizeMixed 多行 = %q", got)
	}
	if v, ok := parseMenuBool("ON"); !ok || !v {
		t.Fatalf("parseMenuBool(ON) = %v/%v", v, ok)
	}
	if _, ok := parseMenuBool("maybe"); ok {
		t.Fatal("parseMenuBool 非法值应返回 false")
	}

	intF := intField("n", func(c *config.File) *int { return &c.Official.Threads }, 1, -1)
	if intF.get(cfg) != "100" {
		t.Fatalf("intField.get = %q", intF.get(cfg))
	}
	floatF := floatField("f", func(c *config.File) *float64 { return &c.Official.Speed.MinMB }, 0)
	if floatF.get(cfg) != "0.1" {
		t.Fatalf("floatField.get = %q", floatF.get(cfg))
	}
	boolF := boolField("b", func(c *config.File) *bool { return &c.NSB.TLS })
	if boolF.get(cfg) != "true" {
		t.Fatalf("boolField.get = %q", boolF.get(cfg))
	}

	s, _ := newFieldState("line1\r\nline2\n\n")
	block, err := s.readBlock("请输入:")
	if err != nil || block != "line1\nline2" {
		t.Fatalf("readBlock = %q, err=%v", block, err)
	}
}

// TestMenuChooseUploadTarget 覆盖目标歧义补问与非法选择。
func TestMenuChooseUploadTarget(t *testing.T) {
	cfg := config.Default()
	cfg.Output.GitHub.Enabled = true
	cfg.Output.EdgeTunnel.Enabled = true

	s, _ := newFieldState("2\n")
	if target, err := s.chooseUploadTarget(cfg); err != nil || target != "edgetunnel" {
		t.Fatalf("歧义补问选 2 失败: target=%q err=%v", target, err)
	}
	s2, _ := newFieldState("1\n")
	if target, err := s2.chooseUploadTarget(config.Default()); err != nil || target != "github" {
		t.Fatalf("未配置目标补问选 1 失败: target=%q err=%v", target, err)
	}
	s3, _ := newFieldState("9\n")
	if _, err := s3.chooseUploadTarget(cfg); err == nil {
		t.Fatal("非法选择应报错")
	}
}

// TestMenuUploadEdgeTunnel 覆盖歧义补问后上传 EdgeTunnel 的路径。
func TestMenuUploadEdgeTunnel(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "3\ny\n2\n0\n")
	cfg := fakeConfig()
	cfg.Output.GitHub.Enabled = true
	cfg.Output.EdgeTunnel.Enabled = true
	cfg.Output.EdgeTunnel.Host = "h"
	edge := false
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.readFile = func(string) ([]byte, error) { return []byte("body"), nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.uploadEdgeTunnel = func(context.Context, remote.EdgeTunnelOptions) error {
		edge = true
		return nil
	}
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !edge {
		t.Fatal("未触发 EdgeTunnel 上传 seam")
	}
}

// TestMenuAdvancedSave 验证高级参数保存并读回。
func TestMenuAdvancedSave(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n4\n1\n1.1.1.1\ns\nn\n0\n0\n")
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("读回高级配置失败: %v", err)
	}
	if saved.Network.DNS != "1.1.1.1" {
		t.Fatalf("保存后 DNS = %q，期望 1.1.1.1", saved.Network.DNS)
	}
}

// TestMenuStartSavedLoadError 验证加载配置失败时打印并回到菜单。
func TestMenuStartSavedLoadError(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "1\n1\n0\n0\n")
	a.deps.loadConfig = func(string) (config.File, error) { return config.File{}, errors.New("boom") }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !strings.Contains(out.String(), "加载配置失败") {
		t.Fatalf("缺少加载失败提示:\n%s", out.String())
	}
}

// TestMenuCompactCancel 验证精简确认选否时不执行。
func TestMenuCompactCancel(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n5\nn\n0\n0\n")
	cfg := fakeConfig()
	called := false
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		called = true
		return scan.CompactResult{}, nil
	}
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if called {
		t.Fatal("确认选否不应执行精简")
	}
}

// TestMenuEOFExits 验证输入耗尽时菜单干净退出。
func TestMenuEOFExits(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "")
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("EOF 应正常退出，实际: %v", err)
	}
	if !strings.Contains(out.String(), "主菜单") {
		t.Fatalf("EOF 前应已显示主菜单:\n%s", out.String())
	}
}

// TestIsTerminalFile 验证普通文件、管道、/dev/null 与 nil 均不判为终端。
func TestIsTerminalFile(t *testing.T) {
	if isTerminalFile(nil) {
		t.Fatal("nil 不应判为终端")
	}

	f, err := os.CreateTemp(t.TempDir(), "term")
	if err != nil {
		t.Fatalf("创建临时文件失败: %v", err)
	}
	if isTerminalFile(f) {
		t.Fatal("普通文件不应判为终端")
	}
	f.Close()

	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("打开 %s 失败: %v", os.DevNull, err)
	}
	if isTerminalFile(null) {
		t.Fatalf("%s 不应判为终端", os.DevNull)
	}
	null.Close()

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建管道失败: %v", err)
	}
	if isTerminalFile(pr) {
		t.Fatal("管道读端不应判为终端")
	}
	pr.Close()
	pw.Close()
}

// gatedReader 在首次 Read 时关闭 entered，并阻塞到 release 关闭后才返回 EOF。
//
// 用于确认菜单确实进入阻塞读，再触发上下文取消。
type gatedReader struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// Read 实现 io.Reader：首次调用通知已进入读取，随后等待 release。
func (r *gatedReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.entered) })
	<-r.release
	return 0, io.EOF
}

// TestMenuContextCancelDuringRead 验证阻塞读期间取消上下文会返回 context.Canceled。
func TestMenuContextCancelDuringRead(t *testing.T) {
	g := &gatedReader{entered: make(chan struct{}), release: make(chan struct{})}
	out := &bytes.Buffer{}
	a := &app{
		out:        out,
		errOut:     out,
		in:         g,
		isTerminal: func() bool { return true },
		logf:       func(string, ...any) {},
		deps:       defaultDeps(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &menuState{app: a, ctx: ctx, reader: bufio.NewReader(g), cfgPath: "cfg.json"}
	done := make(chan error, 1)
	go func() { done <- s.mainLoop(ctx) }()

	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("菜单未进入阻塞读")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("取消应返回 context.Canceled，实际: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("取消后菜单未退出")
	}
	close(g.release)
}

// TestMenuCustomParamBackDiscards 验证「启动(自定义参数)」中 0 返回后临时修改不写盘。
func TestMenuCustomParamBackDiscards(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n2\n2\n1\nhttping\ns\n0\n0\n0\n")
	orig := config.Default()
	if err := config.Save(cfgPath, orig); err != nil {
		t.Fatalf("预置配置失败: %v", err)
	}
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("读回配置失败: %v", err)
	}
	if saved.Scan.Mode != orig.Scan.Mode {
		t.Fatalf("0 返回后临时修改不应写盘: mode=%q，期望 %q", saved.Scan.Mode, orig.Scan.Mode)
	}
}

// TestMenuAskStartDefaultNo 验证保存后「现在启动？」默认 N 时不执行。
func TestMenuAskStartDefaultNo(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "1\n3\n1\nhttping\ns\n\n0\n0\n")
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if rec.hit("official") {
		t.Fatalf("默认 N 不应启动，实际触发: %v", rec.calls)
	}
}

// TestMenuEnablesDebugFromRuntimeConfig 验证交互菜单路径按 runtime.debug 启用日志文件。
//
// 菜单不经 a.loadConfig，曾因此漏接调试日志；这里用 debug=all 启动官方管线，
// 断言 debugLogger 已激活且 a.logf 写入运行基准目录的 cfdata-debug.log。
func TestMenuEnablesDebugFromRuntimeConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	resetDebugLog(t)

	a, _, cfgPath := menuTestApp(t, "1\n1\n0\n0\n")
	cfg := fakeConfig()
	cfg.Runtime.Debug = "all"
	rec := installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !rec.hit("official") {
		t.Fatalf("未触发官方执行 seam: %v", rec.calls)
	}
	if a.debugLogger == nil || !a.debugLogger.Active() {
		t.Fatal("菜单路径应在 runtime.debug=all 时启用调试日志")
	}
	a.logf("菜单任务失败，需要写日志")
	raw, err := os.ReadFile(debuglog.DefaultPath())
	if err != nil {
		t.Fatalf("读取调试日志失败: %v", err)
	}
	if !strings.Contains(string(raw), "菜单任务失败") {
		t.Fatalf("调试日志缺少菜单日志: %q", raw)
	}
}

// TestMenuDebugDisabledWritesNothing 验证 runtime.debug=false 时菜单不创建日志文件。
func TestMenuDebugDisabledWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	resetDebugLog(t)

	a, _, cfgPath := menuTestApp(t, "1\n1\n0\n0\n")
	cfg := fakeConfig() // 默认 runtime.debug=false
	installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if a.debugLogger != nil {
		t.Fatal("runtime.debug=false 时不应启用调试日志")
	}
	a.logf("普通信息")
	if _, err := os.Stat(debuglog.DefaultPath()); !os.IsNotExist(err) {
		t.Fatalf("关闭时不应创建日志文件: err=%v", err)
	}
}

func TestRedactedStringFieldHidesProxyUserinfo(t *testing.T) {
	var cfg config.File
	cfg.Network.Proxy = "socks5://user:secret@127.0.0.1:1080"
	field := redactedStringField("管理面代理", func(c *config.File) *string { return &c.Network.Proxy })
	shown := field.get(cfg)
	if strings.Contains(shown, "secret") || strings.Contains(shown, "user") {
		t.Fatalf("代理 userinfo 未脱敏: %q", shown)
	}
	if !strings.Contains(shown, "127.0.0.1:1080") {
		t.Fatalf("代理主机不应被抹掉: %q", shown)
	}
	if err := field.set(&cfg, "http://u:p@h:1"); err != nil {
		t.Fatalf("set 失败: %v", err)
	}
	if cfg.Network.Proxy != "http://u:p@h:1" {
		t.Fatalf("set 应写入原值，实际 %q", cfg.Network.Proxy)
	}
}

// TestAdvancedFieldsDNSCompatibilityReadOnly 验证高级菜单的“强制 DNS”为只读兼容项，
// 选中不会修改配置，且文案不再暗示“回退系统”或“系统 DNS 优先”。
func TestAdvancedFieldsDNSCompatibilityReadOnly(t *testing.T) {
	fields := advancedFields()
	var dnsField *fieldDef
	for i := range fields {
		f := fields[i]
		low := strings.ToLower(f.name) + strings.ToLower(f.hint)
		if strings.Contains(low, "回退系统 dns") || strings.Contains(f.hint, "系统 DNS 优先") {
			t.Fatalf("字段 %q 仍暗示系统 DNS 优先/回退: %q", f.name, f.hint)
		}
		if strings.HasPrefix(f.name, "强制 DNS") {
			fCopy := f
			dnsField = &fCopy
		}
	}
	if dnsField == nil {
		t.Fatal("高级菜单应包含强制 DNS 兼容项")
	}
	if !dnsField.readOnly {
		t.Fatal("强制 DNS 兼容项应为只读")
	}
	if !strings.Contains(dnsField.name, "恒强制") {
		t.Fatalf("兼容项名称应明确 v2 恒强制配置 DNS，实际 %q", dnsField.name)
	}
	if !strings.Contains(dnsField.hint, "始终强制使用配置 DNS") {
		t.Fatalf("兼容项说明应明确 v2 始终强制配置 DNS，实际 %q", dnsField.hint)
	}
	cfg := config.Default()
	cfg.Network.DNSForced = false
	if err := dnsField.set(&cfg, "true"); err != nil {
		t.Fatalf("set 应为安全空操作，实际错误: %v", err)
	}
	if cfg.Network.DNSForced {
		t.Fatal("只读兼容项不应修改 DNSForced")
	}
}

// nsbInputCapture 记录非标启动时 executeNSB 实际收到的输入来源。
type nsbInputCapture struct {
	// sourceURL 是执行副本的 nsb.sourceURL。
	sourceURL string
	// file 是执行副本的 nsb.file。
	file string
	// mixed 是执行副本的 nsb.mixed。
	mixed string
	// started 表示已进入非标加载阶段。
	started bool
}

// installNSBCapture 用确定性 seam 记录 executeNSB 收到的非标输入并短路扫描。
func installNSBCapture(t *testing.T, a *app, cfg *config.File) *nsbInputCapture {
	t.Helper()
	capture := &nsbInputCapture{}
	a.deps.loadConfig = func(string) (config.File, error) { return *cfg, nil }
	a.deps.loadNSBInputs = func(_ context.Context, c config.File) ([]byte, error) {
		capture.sourceURL, capture.file, capture.mixed = c.NSB.SourceURL, c.NSB.File, c.NSB.Mixed
		capture.started = true
		return []byte("1.1.1.1"), nil
	}
	a.deps.parseNSBInputs = func([]byte, int) ([]scan.Endpoint, error) {
		return []scan.Endpoint{{Host: "1.1.1.1", Port: 443}}, nil
	}
	a.deps.newDialer = func(config.File) *netx.Dialer { return nil }
	a.deps.resolveEndpoints = func(_ context.Context, _ *netx.Dialer, eps []scan.Endpoint, _ int, _ func(done, total int)) ([]scan.Endpoint, error) {
		return eps, nil
	}
	a.deps.loadLocations = func(context.Context, config.File, func(string, ...any)) scan.LocationLookup {
		return nil
	}
	a.deps.runNSB = func(context.Context, scan.NSBOptions) ([]model.IPTestResult, error) {
		return nil, errors.New("stop")
	}
	return capture
}

// TestMenuNSBInputModeURL 验证非标「启动」选择 URL 时仅本次覆盖 sourceURL 并清空其它来源。
func TestMenuNSBInputModeURL(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "2\n1\n1\nhttps://one.example/list.txt\n0\n0\n")
	cfg := fakeConfig()
	cfg.NSB.File = "/tmp/old-list.txt"
	cfg.NSB.Mixed = "9.9.9.9"
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !capture.started || capture.sourceURL != "https://one.example/list.txt" || capture.file != "" || capture.mixed != "" {
		t.Fatalf("URL 输入未按预期生效: %+v", capture)
	}
	if !strings.Contains(out.String(), "1) URL") || !strings.Contains(out.String(), "4) 跟随配置") {
		t.Fatalf("缺少输入方式提示:\n%s", out.String())
	}
}

// TestMenuNSBInputModeFile 验证非标「启动」选择文件时仅本次覆盖 file 并清空其它来源。
func TestMenuNSBInputModeFile(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "2\n1\n2\n/tmp/nsb-list.txt\n0\n0\n")
	cfg := fakeConfig()
	cfg.NSB.SourceURL = "https://old.example/list.txt"
	cfg.NSB.Mixed = "9.9.9.9"
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !capture.started || capture.file != "/tmp/nsb-list.txt" || capture.sourceURL != "" || capture.mixed != "" {
		t.Fatalf("文件输入未按预期生效: %+v", capture)
	}
}

// TestMenuNSBInputModeMixed 验证非标「启动」选择混合输入时读取多行到空行并清空其它来源。
func TestMenuNSBInputModeMixed(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "2\n1\n3\n1.1.1.1\n2.2.2.2\n\n0\n0\n")
	cfg := fakeConfig()
	cfg.NSB.File = "/tmp/old-list.txt"
	cfg.NSB.SourceURL = "https://old.example/list.txt"
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !capture.started || capture.mixed != "1.1.1.1\n2.2.2.2" || capture.file != "" || capture.sourceURL != "" {
		t.Fatalf("混合输入未按预期生效: %+v", capture)
	}
}

// TestMenuNSBInputModeFollowConfig 验证跟随配置时保留配置中的三来源
// （最终由 loadNSBInputs 按 Mixed→File→SourceURL 合并）。
func TestMenuNSBInputModeFollowConfig(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "2\n1\n4\n0\n0\n")
	cfg := fakeConfig()
	cfg.NSB.File = "/tmp/seed-list.txt"
	cfg.NSB.SourceURL = "https://seed.example/url.txt"
	cfg.NSB.Mixed = "1.1.1.1\n2.2.2.2"
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !capture.started || capture.file != "/tmp/seed-list.txt" || capture.sourceURL != "https://seed.example/url.txt" || capture.mixed != "1.1.1.1\n2.2.2.2" {
		t.Fatalf("跟随配置未保留三来源: %+v", capture)
	}
}

// TestMenuNSBInputModeFollowConfigEmptyLoops 验证跟随配置无输入时提示并回到选择，
// 重新选择 URL 后才启动。
func TestMenuNSBInputModeFollowConfigEmptyLoops(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "2\n1\n4\n1\nhttps://fallback.example/x\n0\n0\n")
	cfg := fakeConfig()
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !strings.Contains(out.String(), "未设置非标输入") {
		t.Fatalf("缺少无输入提示:\n%s", out.String())
	}
	if !capture.started || capture.sourceURL != "https://fallback.example/x" {
		t.Fatalf("重新选择 URL 后未启动: %+v", capture)
	}
}

// TestMenuNSBInputModeMixedEmptyLoops 验证混合输入为空行时不接受并回到输入方式选择。
func TestMenuNSBInputModeMixedEmptyLoops(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "2\n1\n3\n\n1\nhttps://after-empty.example/x\n0\n0\n")
	cfg := fakeConfig()
	cfg.NSB.File = "/tmp/old-list.txt"
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !strings.Contains(out.String(), "输入不能为空") {
		t.Fatalf("缺少空输入提示:\n%s", out.String())
	}
	if !capture.started || capture.sourceURL != "https://after-empty.example/x" || capture.mixed != "" || capture.file != "" {
		t.Fatalf("混合输入为空后重新选择 URL 未生效: %+v", capture)
	}
}

// TestMenuNSBInputModeEOFExits 验证非标输入方式选择遇 EOF 时菜单干净退出且不启动。
func TestMenuNSBInputModeEOFExits(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "2\n1\n")
	cfg := fakeConfig()
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("EOF 应正常退出，实际: %v", err)
	}
	if capture.started {
		t.Fatalf("EOF 不应启动非标执行: %+v", capture)
	}
	if !strings.Contains(out.String(), "非标输入方式") {
		t.Fatalf("EOF 前应已显示输入方式菜单:\n%s", out.String())
	}
}

// TestMenuNSBInputModeContextCancel 验证非标输入方式选择阻塞读期间取消上下文
// 返回 context.Canceled，且不继续回调。
func TestMenuNSBInputModeContextCancel(t *testing.T) {
	g := &gatedReader{entered: make(chan struct{}), release: make(chan struct{})}
	out := &bytes.Buffer{}
	a := &app{
		out:        out,
		errOut:     out,
		in:         g,
		isTerminal: func() bool { return true },
		logf:       func(string, ...any) {},
		deps:       defaultDeps(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &menuState{app: a, ctx: ctx, reader: bufio.NewReader(g), cfgPath: "cfg.json"}
	done := make(chan error, 1)
	go func() {
		cfg := fakeConfig()
		done <- s.promptNSBInputMode(ctx, &cfg)
	}()

	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("输入方式选择未进入阻塞读")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("取消应返回 context.Canceled，实际: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("取消后输入方式选择未退出")
	}
	close(g.release)
}

// TestMenuCustomStartDoesNotPersistOneOffInput 验证自定义流程选择保存时，一次性输入
// 只作用于执行副本，不写入配置文件。
func TestMenuCustomStartDoesNotPersistOneOffInput(t *testing.T) {
	a, _, cfgPath := menuTestApp(t, "2\n2\n1\n1\nhttps://one.example/x\ny\n0\n0\n0\n")
	cfg := fakeConfig()
	capture := installNSBCapture(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !capture.started || capture.sourceURL != "https://one.example/x" {
		t.Fatalf("一次性输入未作用于执行副本: %+v", capture)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("读回保存的配置失败: %v", err)
	}
	if saved.NSB.SourceURL != "" || saved.NSB.File != "" || saved.NSB.Mixed != "" {
		t.Fatalf("一次性输入不应持久化: %+v", saved.NSB)
	}
	if saved.Mode != config.ModeNSB {
		t.Fatalf("保存后 mode = %q，期望 %q", saved.Mode, config.ModeNSB)
	}
}

// TestMenuOfficialStartNoNSBInputPrompt 验证官方启动不出现非标输入方式询问。
func TestMenuOfficialStartNoNSBInputPrompt(t *testing.T) {
	a, out, cfgPath := menuTestApp(t, "1\n1\n0\n0\n")
	cfg := fakeConfig()
	rec := installOfficialStop(t, a, &cfg)
	if err := runMenuContext(t, a, cfgPath); err != nil {
		t.Fatalf("菜单执行失败: %v", err)
	}
	if !rec.hit("official") {
		t.Fatalf("未触发官方执行 seam: %v", rec.calls)
	}
	if strings.Contains(out.String(), "非标输入方式") {
		t.Fatalf("官方启动不应询问非标输入方式:\n%s", out.String())
	}
}
