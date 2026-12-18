//go:build linux

package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// updateFixture 聚合 `cfdata update` 测试的临时可执行文件、假服务与调用记录。
type updateFixture struct {
	// app 是注入假依赖的 CLI 实例。
	app *app
	// out 是普通输出缓冲。
	out *bytes.Buffer
	// dir 是临时可执行文件所在目录。
	dir string
	// exePath 是当前可执行文件路径。
	exePath string
	// newBinary 是待下载的新二进制内容。
	newBinary []byte
	// server 是提供二进制与校验文件的临时 HTTP 服务。
	server *httptest.Server
	// updateDataCalls 记录数据更新调用次数。
	updateDataCalls int
	// updateDataErr 是数据更新返回的注入错误。
	updateDataErr error
	// restartCalls 记录自动重启调用次数。
	restartCalls int
	// restartPath 是重启时传入的新二进制路径。
	restartPath string
	// restartArgv 是重启时传入的参数。
	restartArgv []string
	// restartEnv 是重启时传入的环境变量。
	restartEnv []string
	// restartErr 是重启返回的注入错误。
	restartErr error
}

// newUpdateFixture 构造带有本地 httptest 资产服务的 update 测试夹具。
//
// 默认 release tag 为 v2.0.0，资产包含当前 GOARCH 对应的二进制与正确 SHA-256；
// 服务端点 /bin 返回 newBinary，/sha 返回正确哈希，/badsha 返回合法但错误的哈希，
// /badformat 返回非哈希文本。
func newUpdateFixture(t *testing.T, newBinary []byte) *updateFixture {
	t.Helper()
	dir := t.TempDir()
	exePath := filepath.Join(dir, "cfdata")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("预置可执行文件失败: %v", err)
	}
	sum := sha256.Sum256(newBinary)
	hash := hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	mux.HandleFunc("/bin", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBinary)
	})
	mux.HandleFunc("/sha", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(hash + "\n"))
	})
	mux.HandleFunc("/badsha", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("0", 64)))
	})
	mux.HandleFunc("/badformat", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-a-sha256"))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	f := &updateFixture{
		dir:       dir,
		exePath:   exePath,
		newBinary: newBinary,
		server:    server,
	}
	a, out, _ := newTestApp()
	f.app = a
	f.out = out
	a.deps.loadConfig = func(string) (config.File, error) { return fakeConfig(), nil }
	a.deps.newHTTPClient = func(config.File, time.Duration, func(string, ...any)) *http.Client {
		return server.Client()
	}
	a.deps.executable = func() (string, error) { return exePath, nil }
	a.deps.updateData = func(context.Context, config.File, func(string, ...any)) error {
		f.updateDataCalls++
		return f.updateDataErr
	}
	a.deps.restartProcess = func(path string, argv, env []string) error {
		f.restartCalls++
		f.restartPath = path
		f.restartArgv = append([]string(nil), argv...)
		f.restartEnv = append([]string(nil), env...)
		return f.restartErr
	}
	f.setRelease("v2.0.0", "/bin", "/sha")
	return f
}

// setRelease 覆盖 fetchLatestRelease 返回的 tag 与资产子路径。
func (f *updateFixture) setRelease(tag, binPath, shaPath string) {
	binName, shaName, _ := linuxAssetNames(runtime.GOARCH)
	assets := []remote.ReleaseAsset{
		{Name: binName, DownloadURL: f.server.URL + binPath},
	}
	if shaPath != "" {
		assets = append(assets, remote.ReleaseAsset{Name: shaName, DownloadURL: f.server.URL + shaPath})
	}
	f.app.deps.fetchLatestRelease = func(context.Context, *http.Client) (remote.ReleaseInfo, error) {
		return remote.ReleaseInfo{Tag: tag, Assets: assets}, nil
	}
}

// runUpdate 以给定构建版本执行 `cfdata update`。
func (f *updateFixture) runUpdate(t *testing.T, version string) error {
	t.Helper()
	return f.app.runContext(context.Background(), []string{"update"}, version)
}

// readExe 读取夹具中的当前可执行文件内容。
func (f *updateFixture) readExe(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(f.exePath)
	if err != nil {
		t.Fatalf("读取可执行文件失败: %v", err)
	}
	return string(data)
}

// assertNoTempFiles 断言目录中不存在自动更新残留的临时文件。
func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取目录失败: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".cfdata-update-") {
			t.Fatalf("残留临时文件: %s", entry.Name())
		}
	}
}

// TestUpdateCommandReplacesBinaryAndUpdatesData 验证非 TTY 下替换二进制、更新数据且不重启。
func TestUpdateCommandReplacesBinaryAndUpdatesData(t *testing.T) {
	for _, version := range []string{"dev", "v1.0.0"} {
		t.Run("version="+version, func(t *testing.T) {
			f := newUpdateFixture(t, []byte("new-binary-v2"))
			if err := f.runUpdate(t, version); err != nil {
				t.Fatalf("update 失败: %v", err)
			}
			if got := f.readExe(t); got != "new-binary-v2" {
				t.Fatalf("可执行文件内容 = %q，期望已替换", got)
			}
			info, err := os.Stat(f.exePath)
			if err != nil {
				t.Fatalf("stat 可执行文件失败: %v", err)
			}
			if info.Mode().Perm() != 0o755 {
				t.Fatalf("可执行权限 = %o，期望 755", info.Mode().Perm())
			}
			if f.updateDataCalls != 1 {
				t.Fatalf("数据更新调用次数 = %d，期望 1", f.updateDataCalls)
			}
			if f.restartCalls != 0 {
				t.Fatalf("非 TTY 不应自动重启，实际调用 %d 次", f.restartCalls)
			}
			text := f.out.String()
			for _, want := range []string{"最新版本: v2.0.0", "二进制已更新到 v2.0.0", "数据已更新", "重启后生效"} {
				if !strings.Contains(text, want) {
					t.Fatalf("输出缺少 %q:\n%s", want, text)
				}
			}
			if version == "dev" && !strings.Contains(text, "当前为开发版本") {
				t.Fatalf("开发版应提示: %s", text)
			}
			assertNoTempFiles(t, f.dir)
		})
	}
}

// TestUpdateCommandSameVersionSkipsBinary 验证同版本（规范化后）跳过替换但仍更新数据。
func TestUpdateCommandSameVersionSkipsBinary(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	f.app.isTerminal = func() bool { return true }
	f.app.in = strings.NewReader("y\n")
	if err := f.runUpdate(t, "2.0.0"); err != nil {
		t.Fatalf("update 失败: %v", err)
	}
	if got := f.readExe(t); got != "old-binary" {
		t.Fatalf("同版本不应替换二进制，实际内容 %q", got)
	}
	if f.updateDataCalls != 1 {
		t.Fatalf("同版本仍应更新数据，调用次数 = %d", f.updateDataCalls)
	}
	if f.restartCalls != 0 {
		t.Fatalf("未替换二进制不应询问/执行重启，调用次数 = %d", f.restartCalls)
	}
	text := f.out.String()
	for _, want := range []string{"跳过二进制替换", "数据已更新"} {
		if !strings.Contains(text, want) {
			t.Fatalf("输出缺少 %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "是否立即重启") {
		t.Fatalf("未替换二进制不应询问重启:\n%s", text)
	}
}

// TestUpdateCommandChecksumFailures 验证哈希不匹配/格式非法/缺少校验资产时拒绝替换。
func TestUpdateCommandChecksumFailures(t *testing.T) {
	cases := []struct {
		name     string
		shaPath  string
		wantText string
	}{
		{name: "哈希不匹配", shaPath: "/badsha", wantText: "SHA-256 校验失败"},
		{name: "格式非法", shaPath: "/badformat", wantText: "校验文件格式非法"},
		{name: "缺少校验资产", shaPath: "", wantText: "缺少校验文件"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newUpdateFixture(t, []byte("new-binary-v2"))
			f.setRelease("v2.0.0", "/bin", tc.shaPath)
			err := f.runUpdate(t, "v1.0.0")
			if err == nil {
				t.Fatal("校验失败应返回非零错误")
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("错误文案应包含 %q，实际: %v", tc.wantText, err)
			}
			if got := f.readExe(t); got != "old-binary" {
				t.Fatalf("校验失败不应替换二进制，实际内容 %q", got)
			}
			if f.updateDataCalls != 1 {
				t.Fatalf("二进制失败后仍应尝试更新数据，调用次数 = %d", f.updateDataCalls)
			}
			if f.restartCalls != 0 {
				t.Fatalf("替换失败不应触发重启，调用次数 = %d", f.restartCalls)
			}
			assertNoTempFiles(t, f.dir)
		})
	}
}

// TestUpdateCommandMissingBinaryAsset 验证 Release 缺少当前架构二进制资产时报错。
func TestUpdateCommandMissingBinaryAsset(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	_, shaAssetName, _ := linuxAssetNames(runtime.GOARCH)
	f.app.deps.fetchLatestRelease = func(context.Context, *http.Client) (remote.ReleaseInfo, error) {
		return remote.ReleaseInfo{Tag: "v2.0.0", Assets: []remote.ReleaseAsset{
			{Name: shaAssetName, DownloadURL: f.server.URL + "/sha"},
		}}, nil
	}
	err := f.runUpdate(t, "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "缺少资产") {
		t.Fatalf("缺少二进制资产应报错，实际: %v", err)
	}
	if got := f.readExe(t); got != "old-binary" {
		t.Fatalf("不应替换二进制: %q", got)
	}
}

// TestUpdateCommandSymlinkResolved 验证可执行文件为符号链接时替换真实目标且保留链接。
func TestUpdateCommandSymlinkResolved(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	linkPath := filepath.Join(f.dir, "cfdata-link")
	if err := os.Symlink(f.exePath, linkPath); err != nil {
		t.Fatalf("创建符号链接失败: %v", err)
	}
	f.app.deps.executable = func() (string, error) { return linkPath, nil }
	if err := f.runUpdate(t, "v1.0.0"); err != nil {
		t.Fatalf("update 失败: %v", err)
	}
	if got := f.readExe(t); got != "new-binary-v2" {
		t.Fatalf("真实目标应被替换，实际内容 %q", got)
	}
	target, err := os.Readlink(linkPath)
	if err != nil || target != f.exePath {
		t.Fatalf("符号链接应保留指向真实路径: target=%q err=%v", target, err)
	}
	assertNoTempFiles(t, f.dir)
}

// TestUpdateCommandRestartPrompt 验证交互终端下 [y/N] 重启确认的各分支。
func TestUpdateCommandRestartPrompt(t *testing.T) {
	t.Run("选择是则重启", func(t *testing.T) {
		f := newUpdateFixture(t, []byte("new-binary-v2"))
		f.app.isTerminal = func() bool { return true }
		f.app.in = strings.NewReader("y\n")
		if err := f.runUpdate(t, "v1.0.0"); err != nil {
			t.Fatalf("update 失败: %v", err)
		}
		if f.restartCalls != 1 {
			t.Fatalf("重启调用次数 = %d，期望 1", f.restartCalls)
		}
		if f.restartPath != f.exePath {
			t.Fatalf("重启路径 = %q，期望 %q", f.restartPath, f.exePath)
		}
		if !reflect.DeepEqual(f.restartArgv, os.Args) {
			t.Fatalf("重启参数 = %v，期望沿用 %v", f.restartArgv, os.Args)
		}
		if !reflect.DeepEqual(f.restartEnv, os.Environ()) {
			t.Fatal("重启环境变量应沿用当前进程")
		}
	})
	t.Run("选择否则提示重启后生效", func(t *testing.T) {
		f := newUpdateFixture(t, []byte("new-binary-v2"))
		f.app.isTerminal = func() bool { return true }
		f.app.in = strings.NewReader("n\n")
		if err := f.runUpdate(t, "v1.0.0"); err != nil {
			t.Fatalf("update 失败: %v", err)
		}
		if f.restartCalls != 0 {
			t.Fatalf("选择否不应重启，实际调用 %d 次", f.restartCalls)
		}
		if !strings.Contains(f.out.String(), "重启后生效") {
			t.Fatalf("选择否应提示重启后生效:\n%s", f.out.String())
		}
	})
	t.Run("空输入默认否", func(t *testing.T) {
		f := newUpdateFixture(t, []byte("new-binary-v2"))
		f.app.isTerminal = func() bool { return true }
		f.app.in = strings.NewReader("\n")
		if err := f.runUpdate(t, "v1.0.0"); err != nil {
			t.Fatalf("update 失败: %v", err)
		}
		if f.restartCalls != 0 {
			t.Fatalf("空输入默认否，实际重启 %d 次", f.restartCalls)
		}
	})
	t.Run("重启失败计入非零错误", func(t *testing.T) {
		f := newUpdateFixture(t, []byte("new-binary-v2"))
		f.app.isTerminal = func() bool { return true }
		f.app.in = strings.NewReader("y\n")
		f.restartErr = errors.New("exec failed")
		err := f.runUpdate(t, "v1.0.0")
		if err == nil || !strings.Contains(err.Error(), "重启失败") {
			t.Fatalf("重启失败应返回错误，实际: %v", err)
		}
	})
}

// TestUpdateCommandDataFailureSkipsRestart 验证数据更新失败时即使 TTY 输入 y 也不重启。
//
// 二进制已替换但数据更新失败：返回非零错误、不触发 promptRestart/restartProcess，
// 打印手动重启提示但不重复打印已返回的错误文本。
func TestUpdateCommandDataFailureSkipsRestart(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	f.updateDataErr = errors.New("数据源暂不可用")
	f.app.isTerminal = func() bool { return true }
	f.app.in = strings.NewReader("y\n")
	err := f.runUpdate(t, "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "数据更新失败") {
		t.Fatalf("数据更新失败应返回非零错误，实际: %v", err)
	}
	if got := f.readExe(t); got != "new-binary-v2" {
		t.Fatalf("二进制应已完成替换，实际内容 %q", got)
	}
	if f.updateDataCalls != 1 {
		t.Fatalf("数据更新调用次数 = %d，期望 1", f.updateDataCalls)
	}
	if f.restartCalls != 0 {
		t.Fatalf("数据更新失败不得触发重启，实际调用 %d 次", f.restartCalls)
	}
	text := f.out.String()
	if strings.Contains(text, "是否立即重启") {
		t.Fatalf("数据更新失败不应询问重启:\n%s", text)
	}
	if !strings.Contains(text, "未自动重启") {
		t.Fatalf("应提示未自动重启/可手动重启:\n%s", text)
	}
	if strings.Contains(text, "数据更新失败") || strings.Contains(text, "数据源暂不可用") {
		t.Fatalf("已返回的错误不应在函数内重复打印:\n%s", text)
	}
	assertNoTempFiles(t, f.dir)
}

// TestUpdateCommandReplacePermissionError 验证替换二进制遇到权限错误时给出可读提示。
func TestUpdateCommandReplacePermissionError(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	f.app.deps.replaceExecutable = func(string, []byte) error { return os.ErrPermission }
	err := f.runUpdate(t, "v1.0.0")
	if err == nil {
		t.Fatal("替换权限失败应返回非零错误")
	}
	if !strings.Contains(err.Error(), "替换二进制失败") || !strings.Contains(err.Error(), "目录可写") {
		t.Fatalf("错误应提示目录可写: %v", err)
	}
	if got := f.readExe(t); got != "old-binary" {
		t.Fatalf("替换失败不应改动可执行文件: %q", got)
	}
	if f.updateDataCalls != 1 {
		t.Fatalf("二进制替换失败后仍应更新数据，调用次数 = %d", f.updateDataCalls)
	}
	if f.restartCalls != 0 {
		t.Fatalf("替换失败不应重启，调用次数 = %d", f.restartCalls)
	}
	if strings.Contains(f.out.String(), "二进制更新失败") {
		t.Fatalf("已返回的错误不应在函数内重复打印:\n%s", f.out.String())
	}
	assertNoTempFiles(t, f.dir)
}

// TestUpdateCommandExtraArgs 验证 update 拒绝额外位置参数。
func TestUpdateCommandExtraArgs(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	err := f.app.runContext(context.Background(), []string{"update", "extra"}, "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "不接受额外参数") {
		t.Fatalf("额外参数应报错，实际: %v", err)
	}
}

// TestUpdateCommandReleaseErrorRedacted 验证获取 Release 失败时返回脱敏错误且不更新数据。
func TestUpdateCommandReleaseErrorRedacted(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	f.app.deps.fetchLatestRelease = func(context.Context, *http.Client) (remote.ReleaseInfo, error) {
		return remote.ReleaseInfo{}, errors.New("Get https://u:p@example.test/?token=topsecret")
	}
	err := f.runUpdate(t, "v1.0.0")
	if err == nil {
		t.Fatal("获取 Release 失败应返回错误")
	}
	text := err.Error() + f.out.String()
	for _, secret := range []string{"u:p@", "topsecret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("错误/输出泄露敏感内容 %q: %s", secret, text)
		}
	}
	if f.updateDataCalls != 0 {
		t.Fatalf("获取 Release 失败后不应继续更新数据，实际调用 %d 次", f.updateDataCalls)
	}
}

// TestUpdateCommandContextCanceled 验证上下文取消时返回取消错误且不发起替换。
func TestUpdateCommandContextCanceled(t *testing.T) {
	f := newUpdateFixture(t, []byte("new-binary-v2"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := f.app.runContext(ctx, []string{"update"}, "v1.0.0")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("期望 context.Canceled，实际: %v", err)
	}
	if got := f.readExe(t); got != "old-binary" {
		t.Fatalf("取消后不应替换二进制: %q", got)
	}
	if f.updateDataCalls != 0 {
		t.Fatalf("取消后不应更新数据，实际调用 %d 次", f.updateDataCalls)
	}
}

// TestUpdateCommandHelpAndParse 验证仅 Linux 注册 update 子命令且帮助列出。
func TestUpdateCommandHelpAndParse(t *testing.T) {
	inv, err := parseInvocation([]string{"update", "--config", "x"})
	if err != nil {
		t.Fatalf("解析 update 失败: %v", err)
	}
	if inv.command != cmdUpdate || !reflect.DeepEqual(inv.args, []string{"--config", "x"}) {
		t.Fatalf("解析结果异常: %+v", inv)
	}
	a, out, _ := newTestApp()
	a.printTopHelp("v2.0.0")
	if !strings.Contains(out.String(), "cfdata update") {
		t.Fatalf("帮助应列出 update:\n%s", out.String())
	}
}

// TestReadLineWithContextCanceledBeforeRead 验证已取消上下文不启动读取、不消耗输入。
func TestReadLineWithContextCanceledBeforeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader := bufio.NewReader(strings.NewReader("y\n"))
	line, err := readLineWithContext(ctx, reader)
	if !errors.Is(err, context.Canceled) || line != "" {
		t.Fatalf("已取消应直接返回 context.Canceled，实际 line=%q err=%v", line, err)
	}
	// 未启动读取，原输入应完整保留供后续读取。
	next, err := readLineWithContext(context.Background(), reader)
	if err != nil || next != "y\n" {
		t.Fatalf("取消不应消耗输入，实际 line=%q err=%v", next, err)
	}
}

// TestUpdateBinaryHelpers 覆盖资产选择、哈希解析与版本替换判断的纯函数分支。
func TestUpdateBinaryHelpers(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		bin, sha, err := linuxAssetNames(arch)
		if err != nil {
			t.Fatalf("linuxAssetNames(%q) 失败: %v", arch, err)
		}
		if bin != "cfdata-linux-"+arch || sha != "cfdata-linux-"+arch+".sha256" {
			t.Fatalf("资产名异常: bin=%q sha=%q", bin, sha)
		}
	}
	if _, _, err := linuxAssetNames("386"); err == nil || !strings.Contains(err.Error(), "不支持自动更新") {
		t.Fatalf("不支持的架构应报错，实际: %v", err)
	}

	valid := strings.Repeat("a", 64)
	if got, err := parseSHA256Hex([]byte("  " + strings.ToUpper(valid) + "\n")); err != nil || got != valid {
		t.Fatalf("合法哈希解析失败: got=%q err=%v", got, err)
	}
	for _, raw := range []string{"", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("z", 64), valid + "  file", "a b"} {
		if _, err := parseSHA256Hex([]byte(raw)); err == nil {
			t.Fatalf("非法哈希 %q 应报错", raw)
		}
	}

	if !shouldReplaceBinary("dev", "v2.0.0") || !shouldReplaceBinary("", "v2.0.0") {
		t.Fatal("开发版应替换二进制")
	}
	if shouldReplaceBinary("2.0.0", "v2.0.0") {
		t.Fatal("同版本不应替换二进制")
	}
	if !shouldReplaceBinary("v1.9.9", "v2.0.0") {
		t.Fatal("不同版本应替换二进制")
	}
}

// TestReplaceExecutableAtomic 验证原子替换设置可执行权限且不残留临时文件。
func TestReplaceExecutableAtomic(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "cfdata")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatalf("预置目标失败: %v", err)
	}
	if err := replaceExecutableAtomic(target, []byte("new-content")); err != nil {
		t.Fatalf("原子替换失败: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取替换结果失败: %v", err)
	}
	if string(data) != "new-content" {
		t.Fatalf("替换内容 = %q", data)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat 失败: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("权限 = %o，期望 755", info.Mode().Perm())
	}
	assertNoTempFiles(t, dir)
}

// TestReplaceExecutableAtomicUnwritableDir 验证目录不可写时替换失败且不残留临时文件。
//
// root 用户可绕过目录权限位，此用例在 root 下跳过；权限错误路径另由命令层注入
// os.ErrPermission 覆盖。
func TestReplaceExecutableAtomicUnwritableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 可绕过目录权限，目录不可写改用注入权限错误覆盖")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "cfdata")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatalf("预置目标失败: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("设置目录只读失败: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if err := replaceExecutableAtomic(target, []byte("new")); err == nil {
		t.Fatal("目录不可写时替换应失败")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取目标失败: %v", err)
	}
	if string(data) != "old" {
		t.Fatalf("失败时不应改动目标: %q", data)
	}
	assertNoTempFiles(t, dir)
}

// TestReplaceExecutableAtomicFailure 验证目标目录不存在等失败场景不留下临时文件。
func TestReplaceExecutableAtomicFailure(t *testing.T) {
	dir := t.TempDir()
	missingDir := filepath.Join(dir, "missing")
	if err := replaceExecutableAtomic(filepath.Join(missingDir, "cfdata"), []byte("new")); err == nil {
		t.Fatal("目标目录不存在应报错")
	}
	assertNoTempFiles(t, dir)

	notDir := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(notDir, []byte("file"), 0o600); err != nil {
		t.Fatalf("预置普通文件失败: %v", err)
	}
	if err := replaceExecutableAtomic(filepath.Join(notDir, "cfdata"), []byte("new")); err == nil {
		t.Fatal("父路径为普通文件应报错")
	}
	assertNoTempFiles(t, dir)
}
