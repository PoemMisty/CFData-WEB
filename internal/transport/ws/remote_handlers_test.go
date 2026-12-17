package ws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// remoteTestEnv 聚合远端上传处理器测试所需的实例与捕获器。
type remoteTestEnv struct {
	// handlers 是被测处理器。
	handlers *remoteHandlers
	// broadcaster 捕获全部广播。
	broadcaster *recordingBroadcaster
	// store 是配置存储。
	store *config.Store
	// logs 收集服务端内部日志。
	logs []string
}

// newRemoteTestEnv 在隔离运行基准目录构造远端上传处理器测试环境。
func newRemoteTestEnv(t *testing.T) *remoteTestEnv {
	t.Helper()
	t.Chdir(t.TempDir())
	b := newRecordingBroadcaster(256)
	logHub := NewLogHub(b, nil)
	store := config.NewStore(filepath.Join(t.TempDir(), "cfdata-config.json"), config.Default())
	ctrl := NewTaskController(nil, b, logHub, nil)
	env := &remoteTestEnv{broadcaster: b, store: store}
	cleanupResultBase(t, config.Default().Output.Export.File)
	env.handlers = newRemoteHandlers(ctrl, store, nil, logHub, func(format string, args ...any) {
		env.logs = append(env.logs, format)
	})
	return env
}

// seedRecentCSV 写入一份非标 CSV 并返回 artifact。
func seedRecentCSV(t *testing.T, env *remoteTestEnv, file string) resultArtifact {
	t.Helper()
	cfg := config.Default()
	cfg.Output.Export.File = file
	cleanupResultBase(t, file)
	return env.handlers.ctrl.results.setNSBResults([]model.IPTestResult{{
		IP: "1.1.1.1", Port: 443, Latency: "10ms", VisitScheme: "https",
	}}, model.ScanModeTCPing, cfg)
}

// setExportBase 把配置存储中的 export.file 基名设为 base（磁盘回退使用真正写盘值）。
func setExportBase(t *testing.T, env *remoteTestEnv, base string) {
	t.Helper()
	cfg := env.store.Get()
	cfg.Output.Export.File = base
	cleanupResultBase(t, base)
	if err := env.store.Save(cfg); err != nil {
		t.Fatalf("保存导出基名失败: %v", err)
	}
}

// payload 构造只含 output 的上传请求负载。
func remotePayload(t *testing.T, output any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(map[string]any{"config": map[string]any{"output": output}})
	if err != nil {
		t.Fatalf("构造负载失败: %v", err)
	}
	return data
}

// waitRemoteResult 等待并解析 remote/result。
func waitRemoteResult(t *testing.T, env *remoteTestEnv) remoteResultPayload {
	t.Helper()
	var payload remoteResultPayload
	if err := json.Unmarshal(env.broadcaster.waitType(t, TypeRemoteResult).Data, &payload); err != nil {
		t.Fatalf("解析 remote/result 失败: %v", err)
	}
	return payload
}

// githubOutput 构造 GitHub 上传 output。
func githubOutput(github config.GitHub) config.Output {
	out := config.Default().Output
	out.GitHub = github
	return out
}

// edgeOutput 构造 EdgeTunnel 上传 output。
func edgeOutput(edge config.EdgeTunnel) config.Output {
	out := config.Default().Output
	out.EdgeTunnel = edge
	return out
}

// TestRemoteGitHubReadsLatestCSV 验证读取最近 CSV、剥离 BOM 与成功结果。
func TestRemoteGitHubReadsLatestCSV(t *testing.T) {
	env := newRemoteTestEnv(t)
	artifact := seedRecentCSV(t, env, "recent")
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/repo/main/out.csv", nil
	}
	output := githubOutput(config.GitHub{Repo: "owner/repo", Branch: "main", Path: "out.csv", Token: "tok"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	opts := <-got
	if opts.Owner != "owner" || opts.Repo != "repo" || opts.Path != "out.csv" || opts.Token != "tok" {
		t.Fatalf("上传参数异常: %+v", opts)
	}
	if strings.HasPrefix(opts.Content, utf8BOMPrefix) {
		t.Fatal("最近 CSV 上传正文不应包含 BOM")
	}
	if !strings.Contains(opts.Content, "IP地址") {
		t.Fatalf("上传正文异常: %q", opts.Content)
	}
	result := waitRemoteResult(t, env)
	if !result.Success || result.Target != remoteTargetGitHub || result.Message != remoteGitHubSuccessMessage {
		t.Fatalf("成功结果异常: %+v", result)
	}
	if result.URL != "https://raw.example/repo/main/out.csv" {
		t.Fatalf("URL = %q", result.URL)
	}
	if artifact.path == "" {
		t.Fatal("预置 artifact 路径为空")
	}
}

// TestRemoteGitHubQuickUploadOverridesCSV 验证 github.upload 优先且按原字节上传。
func TestRemoteGitHubQuickUploadOverridesCSV(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	raw := utf8BOMPrefix + "quick-body\n"
	writeRuntimeFile(t, "quick.txt", []byte(raw), 0o644)
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t", Upload: "quick.txt"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	opts := <-got
	if opts.Content != raw {
		t.Fatalf("快速上传应按原字节上传: %q", opts.Content)
	}
}

// TestRemoteGitHubTokenFile 验证 token 为空时读取 tokenFile（含 ~ 展开）并 trim。
func TestRemoteGitHubTokenFile(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, "token.txt"), []byte("  file-token\n"), 0o600); err != nil {
		t.Fatalf("写入 token 文件失败: %v", err)
	}
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", TokenFile: "~/token.txt"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if opts := <-got; opts.Token != "file-token" {
		t.Fatalf("token = %q，期望 file-token", opts.Token)
	}
}

// TestRemoteGitHubMissingToken 验证 token 与 tokenFile 都为空时失败且不调用上传。
func TestRemoteGitHubMissingToken(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	called := make(chan struct{}, 1)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		called <- struct{}{}
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errGitHubTokenMissing.Error() {
		t.Fatalf("缺少 token 结果异常: %+v", result)
	}
	select {
	case <-called:
		t.Fatal("缺少 token 不应调用上传")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestRemoteGitHubMissingCSV 验证无最近 CSV 时返回固定提示且不调用上传。
func TestRemoteGitHubMissingCSV(t *testing.T) {
	env := newRemoteTestEnv(t)
	called := make(chan struct{}, 1)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		called <- struct{}{}
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errNoRecentCSV.Error() {
		t.Fatalf("缺少 CSV 结果异常: %+v", result)
	}
	select {
	case <-called:
		t.Fatal("缺少 CSV 不应调用上传")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestRemoteGitHubUploadTooLarge 验证超过 8 MiB 的上传文件被拒绝。
func TestRemoteGitHubUploadTooLarge(t *testing.T) {
	env := newRemoteTestEnv(t)
	writeRuntimeFile(t, "huge.txt", make([]byte, remoteUploadMaxBytes+1), 0o644)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("超限文件不应调用上传")
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t", Upload: "huge.txt"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errUploadTooLarge.Error() {
		t.Fatalf("超限结果异常: %+v", result)
	}
}

// TestRemoteEdgeTunnelUpload 验证读取最近 CSV、状态回调与成功结果。
func TestRemoteEdgeTunnelUpload(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	got := make(chan remote.EdgeTunnelOptions, 1)
	env.handlers.uploadEdgeTunnel = func(_ context.Context, opts remote.EdgeTunnelOptions) error {
		opts.OnStatus("正在上传...")
		got <- opts
		return nil
	}
	output := edgeOutput(config.EdgeTunnel{Host: "https://edge.example", Password: "pw", Mode: "overwrite"})
	if err := env.handlers.handleEdgeTunnel(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleEdgeTunnel 返回错误: %v", err)
	}
	opts := <-got
	if opts.Host != "https://edge.example" || opts.Password != "pw" || opts.Mode != "overwrite" {
		t.Fatalf("EdgeTunnel 参数异常: %+v", opts)
	}
	if strings.HasPrefix(opts.Content, utf8BOMPrefix) || !strings.Contains(opts.Content, "IP地址") {
		t.Fatalf("EdgeTunnel 正文异常: %q", opts.Content)
	}
	envs := env.broadcaster.waitTypes(t, TypeSystemLog, TypeRemoteResult)
	var result remoteResultPayload
	if err := json.Unmarshal(envs[TypeRemoteResult].Data, &result); err != nil {
		t.Fatalf("解析 remote/result 失败: %v", err)
	}
	if !result.Success || result.Target != remoteTargetEdgeTunnel || result.Message != remoteEdgeSuccessMessage {
		t.Fatalf("EdgeTunnel 成功结果异常: %+v", result)
	}
}

// TestRemoteEdgeTunnelFailureSanitized 验证失败文案不含密码/路径等敏感信息。
func TestRemoteEdgeTunnelFailureSanitized(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	env.handlers.uploadEdgeTunnel = func(_ context.Context, _ remote.EdgeTunnelOptions) error {
		return errors.New("password=hunter2 /secret/path")
	}
	output := edgeOutput(config.EdgeTunnel{Host: "https://edge.example", Password: "hunter2", Mode: "overwrite"})
	if err := env.handlers.handleEdgeTunnel(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleEdgeTunnel 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != remoteEdgeFailedMessage {
		t.Fatalf("失败结果异常: %+v", result)
	}
	if strings.Contains(result.Message, "hunter2") || strings.Contains(result.Message, "/secret") {
		t.Fatalf("失败文案泄露敏感信息: %q", result.Message)
	}
	if len(env.logs) == 0 {
		t.Fatal("失败应写服务端日志")
	}
}

// TestRemoteGitHubPanicRecovered 验证 GitHub 上传 panic 时广播失败、复位标记且进程不崩。
func TestRemoteGitHubPanicRecovered(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		panic("github boom")
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Target != remoteTargetGitHub || result.Message != remoteGitHubFailedMessage {
		t.Fatalf("panic 结果异常: %+v", result)
	}
	if env.handlers.uploading.Load() {
		t.Fatal("panic 后 uploading 应复位")
	}
	if len(env.logs) == 0 {
		t.Fatal("panic 应写服务端日志")
	}
}

// TestRemoteEdgeTunnelPanicRecovered 验证 EdgeTunnel 上传 panic 时广播失败、复位标记。
func TestRemoteEdgeTunnelPanicRecovered(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	env.handlers.uploadEdgeTunnel = func(_ context.Context, _ remote.EdgeTunnelOptions) error {
		panic("edge boom")
	}
	output := edgeOutput(config.EdgeTunnel{Host: "https://edge.example", Password: "pw", Mode: "overwrite"})
	if err := env.handlers.handleEdgeTunnel(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleEdgeTunnel 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Target != remoteTargetEdgeTunnel || result.Message != remoteEdgeFailedMessage {
		t.Fatalf("panic 结果异常: %+v", result)
	}
	if env.handlers.uploading.Load() {
		t.Fatal("panic 后 uploading 应复位")
	}
	if len(env.logs) == 0 {
		t.Fatal("panic 应写服务端日志")
	}
}

// TestRemoteHandlersParseErrorAndBusy 验证解析失败与并发上传的固定失败回执。
func TestRemoteHandlersParseErrorAndBusy(t *testing.T) {
	env := newRemoteTestEnv(t)
	if err := env.handlers.handleGitHub(Envelope{ID: "bad", Data: json.RawMessage("{bad")}); err != nil {
		t.Fatalf("坏负载不应返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != remoteParseFailedMessage {
		t.Fatalf("解析失败结果异常: %+v", result)
	}

	env.handlers.uploading.Store(true)
	defer env.handlers.uploading.Store(false)
	if err := env.handlers.handleEdgeTunnel(Envelope{Data: remotePayload(t, edgeOutput(config.EdgeTunnel{}))}); err != nil {
		t.Fatalf("busy 不应返回错误: %v", err)
	}
	result = waitRemoteResult(t, env)
	if result.Success || result.Target != remoteTargetEdgeTunnel || result.Message != remoteBusyMessage {
		t.Fatalf("busy 结果异常: %+v", result)
	}
}

// TestRemoteGitHubDiskFallbackPicksNewest 验证重启后内存为空时按 mtime 选择磁盘 CSV。
func TestRemoteGitHubDiskFallbackPicksNewest(t *testing.T) {
	env := newRemoteTestEnv(t)
	setExportBase(t, env, "recent")
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	output.Export.File = "recent"
	officialPath := writeRuntimeFile(t, resultCSVFilename(output.Export.File, resultFileSuffixScan), []byte("official-body\n"), 0o644)
	nsbPath := writeRuntimeFile(t, resultCSVFilename(output.Export.File, resultModeNSB), []byte("nsb-body\n"), 0o644)
	now := time.Now()
	if err := os.Chtimes(officialPath, now.Add(-time.Minute), now.Add(-time.Minute)); err != nil {
		t.Fatalf("设置官方 mtime 失败: %v", err)
	}
	if err := os.Chtimes(nsbPath, now, now); err != nil {
		t.Fatalf("设置非标 mtime 失败: %v", err)
	}
	// 模拟进程重启：内存 resultStore 为空，只剩磁盘文件。
	env.handlers.ctrl.results = newResultStore(nil)
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	opts := <-got
	if opts.Content != "nsb-body\n" {
		t.Fatalf("应选择 mtime 更新的非标 CSV，实际 %q", opts.Content)
	}
	if result := waitRemoteResult(t, env); !result.Success {
		t.Fatalf("磁盘回退上传应成功: %+v", result)
	}
}

// TestRemoteGitHubDiskFallbackMissing 验证内存为空且磁盘无候选时仍报未找到 CSV。
func TestRemoteGitHubDiskFallbackMissing(t *testing.T) {
	env := newRemoteTestEnv(t)
	setExportBase(t, env, "missing")
	env.handlers.ctrl.results = newResultStore(nil)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("磁盘无候选时不应调用上传")
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	output.Export.File = "missing"
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errNoRecentCSV.Error() {
		t.Fatalf("缺少磁盘 CSV 结果异常: %+v", result)
	}
}

// TestRemoteGitHubDiskFallbackTiePrefersOfficial 验证磁盘候选 mtime 相同时优先官方 scan。
func TestRemoteGitHubDiskFallbackTiePrefersOfficial(t *testing.T) {
	env := newRemoteTestEnv(t)
	setExportBase(t, env, "tie")
	officialPath := writeRuntimeFile(t, resultCSVFilename("tie", resultFileSuffixScan), []byte("official-body\n"), 0o644)
	nsbPath := writeRuntimeFile(t, resultCSVFilename("tie", resultModeNSB), []byte("nsb-body\n"), 0o644)
	same := time.Now()
	if err := os.Chtimes(officialPath, same, same); err != nil {
		t.Fatalf("设置官方 mtime 失败: %v", err)
	}
	if err := os.Chtimes(nsbPath, same, same); err != nil {
		t.Fatalf("设置非标 mtime 失败: %v", err)
	}
	env.handlers.ctrl.results = newResultStore(nil)
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"}))}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if opts := <-got; opts.Content != "official-body\n" {
		t.Fatalf("mtime 相同应优先 official，实际 %q", opts.Content)
	}
}

// TestRemoteGitHubDiskFallbackUsesConfigBase 验证磁盘回退优先使用配置写盘基名。
func TestRemoteGitHubDiskFallbackUsesConfigBase(t *testing.T) {
	env := newRemoteTestEnv(t)
	setExportBase(t, env, "cfgbase")
	writeRuntimeFile(t, resultCSVFilename("cfgbase", resultFileSuffixScan), []byte("cfg-body\n"), 0o644)
	env.handlers.ctrl.results = newResultStore(nil)
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	output.Export.File = "reqbase"
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if opts := <-got; opts.Content != "cfg-body\n" {
		t.Fatalf("应按配置基名命中磁盘 CSV，实际 %q", opts.Content)
	}
	if result := waitRemoteResult(t, env); !result.Success {
		t.Fatalf("磁盘回退上传应成功: %+v", result)
	}
}

// TestRemoteGitHubDiskFallbackEmptyConfigBase 验证配置基名为空时回退 cfdata 且不再用请求值兜底。
//
// R4：store 非 nil 时 latestCSVBase 始终取配置里真正写盘的 output.export.file，
// 即使为空也由 resultCSVFilename 回退 cfdata；请求 out.Export.File 只应在 store
// 为 nil 时使用。
func TestRemoteGitHubDiskFallbackEmptyConfigBase(t *testing.T) {
	env := newRemoteTestEnv(t)
	setExportBase(t, env, "")
	writeRuntimeFile(t, resultCSVFilename("", resultFileSuffixScan), []byte("cfdata-body\n"), 0o644)
	env.handlers.ctrl.results = newResultStore(nil)
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	output.Export.File = "reqbase"
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if opts := <-got; opts.Content != "cfdata-body\n" {
		t.Fatalf("配置空基名应回退 cfdata 而非请求基名，实际 %q", opts.Content)
	}
}

// TestRemoteGitHubTokenFileTooLarge 验证超限 tokenFile 统一返回 Token 未配置且不 OOM。
func TestRemoteGitHubTokenFileTooLarge(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	writeRuntimeFile(t, "big-token", make([]byte, remoteUploadMaxBytes+1), 0o600)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("超限 tokenFile 不应调用上传")
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", TokenFile: "big-token"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errGitHubTokenMissing.Error() {
		t.Fatalf("超限 tokenFile 结果异常: %+v", result)
	}
}

// TestRemoteGitHubQuickUploadMissing 验证快速上传文件缺失返回固定 sentinel。
func TestRemoteGitHubQuickUploadMissing(t *testing.T) {
	env := newRemoteTestEnv(t)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("缺失快速上传文件不应调用上传")
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t", Upload: "missing.txt"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errQuickUploadMissing.Error() {
		t.Fatalf("缺失快速上传文件结果异常: %+v", result)
	}
}

// TestRemoteGitHubQuickUploadBOMOnly 验证仅含 BOM 的快速上传文件视为空。
func TestRemoteGitHubQuickUploadBOMOnly(t *testing.T) {
	env := newRemoteTestEnv(t)
	writeRuntimeFile(t, "bom-only.txt", []byte(utf8BOMPrefix), 0o644)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("仅含 BOM 的文件不应调用上传")
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t", Upload: "bom-only.txt"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errUploadEmpty.Error() {
		t.Fatalf("仅含 BOM 文件结果异常: %+v", result)
	}
}

// TestRemoteGitHubRecentCSVTooLarge 验证磁盘回退的最近 CSV 超过 8 MiB 返回 errUploadTooLarge。
//
// 注入内存结果时后端会优先按配置重渲染而不再读盘；这里清空内存模拟重启，使流程
// 走到磁盘回退，从而覆盖“最近 CSV 超限”的既有错误语义。
func TestRemoteGitHubRecentCSVTooLarge(t *testing.T) {
	env := newRemoteTestEnv(t)
	setExportBase(t, env, "recent")
	artifact := seedRecentCSV(t, env, "recent")
	writeRuntimeFile(t, artifact.path, make([]byte, remoteUploadMaxBytes+1), 0o644)
	// 模拟进程重启：内存为空，上传只能回退磁盘候选。
	env.handlers.ctrl.results = newResultStore(nil)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("超限最近 CSV 不应调用上传")
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	result := waitRemoteResult(t, env)
	if result.Success || result.Message != errUploadTooLarge.Error() {
		t.Fatalf("超限最近 CSV 结果异常: %+v", result)
	}
}

// TestRemoteGitHubDoesNotBlockReadLoop 验证网络上传在 goroutine 中执行，不阻塞 handler。
func TestRemoteGitHubDoesNotBlockReadLoop(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	started := make(chan struct{})
	release := make(chan struct{})
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		close(started)
		<-release
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	done := make(chan struct{})
	go func() {
		_ = env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handleGitHub 阻塞了 WS 读循环")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("上传 goroutine 未启动")
	}
	close(release)
	if result := waitRemoteResult(t, env); !result.Success {
		t.Fatalf("上传应成功: %+v", result)
	}
}

// TestRemoteGitHubInjectsManagementProxy 验证 GitHub 上传按运行期代理注入 client。
func TestRemoteGitHubInjectsManagementProxy(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	mgr := &proxycfg.Manager{}
	if err := mgr.Set("http://127.0.0.1:7890"); err != nil {
		t.Fatalf("设置代理失败: %v", err)
	}
	env.handlers.mgr = mgr
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	opts := <-got
	assertClientUsesProxy(t, opts.Client)
}

// TestRemoteEdgeTunnelInjectsManagementProxy 验证 EdgeTunnel 上传按运行期代理注入 client。
func TestRemoteEdgeTunnelInjectsManagementProxy(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	mgr := &proxycfg.Manager{}
	if err := mgr.Set("http://127.0.0.1:7890"); err != nil {
		t.Fatalf("设置代理失败: %v", err)
	}
	env.handlers.mgr = mgr
	got := make(chan remote.EdgeTunnelOptions, 1)
	env.handlers.uploadEdgeTunnel = func(_ context.Context, opts remote.EdgeTunnelOptions) error {
		got <- opts
		return nil
	}
	output := edgeOutput(config.EdgeTunnel{Host: "https://edge.example", Password: "p"})
	if err := env.handlers.handleEdgeTunnel(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleEdgeTunnel 返回错误: %v", err)
	}
	opts := <-got
	assertClientUsesProxy(t, opts.Client)
}

// assertClientUsesProxy 断言 client 非 nil 且其 transport 已注入 http 代理。
func assertClientUsesProxy(t *testing.T, client *http.Client) {
	t.Helper()
	if client == nil {
		t.Fatal("上传 client 不能为 nil")
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport 类型 = %T，期望 *http.Transport", client.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("按运行期代理应注入 Transport.Proxy")
	}
}

// remotePayloadWithContent 构造带前端正文的上传请求负载。
func remotePayloadWithContent(t *testing.T, output any, content string) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"config":  map[string]any{"output": output},
		"content": content,
	})
	if err != nil {
		t.Fatalf("构造负载失败: %v", err)
	}
	return data
}

// TestRemoteGitHubUsesProvidedContent 验证请求携带的 content 优先于最近 CSV。
func TestRemoteGitHubUsesProvidedContent(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	content := "1.1.1.1:443#custom\n"
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayloadWithContent(t, output, content)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if opts := <-got; opts.Content != content {
		t.Fatalf("应原样上传前端正文，实际 %q", opts.Content)
	}
	if result := waitRemoteResult(t, env); !result.Success {
		t.Fatalf("上传应成功: %+v", result)
	}
}

// TestRemoteGitHubNullContentFallsBack 验证 content 为 JSON null 时按缺省处理并回退最近 CSV。
func TestRemoteGitHubNullContentFallsBack(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	data, err := json.Marshal(map[string]any{
		"config":  map[string]any{"output": output},
		"content": nil,
	})
	if err != nil {
		t.Fatalf("构造负载失败: %v", err)
	}
	if err := env.handlers.handleGitHub(Envelope{Data: data}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if opts := <-got; !strings.Contains(opts.Content, "IP地址") {
		t.Fatalf("null 正文应回退最近 CSV，实际 %q", opts.Content)
	}
}

// TestRemoteGitHubProvidedContentInvalid 验证空白正文与超限正文的固定错误。
func TestRemoteGitHubProvidedContentInvalid(t *testing.T) {
	env := newRemoteTestEnv(t)
	seedRecentCSV(t, env, "recent")
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("非法正文不应调用上传")
		return "", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})

	if err := env.handlers.handleGitHub(Envelope{Data: remotePayloadWithContent(t, output, "   \n")}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if result := waitRemoteResult(t, env); result.Message != errProvidedContentEmpty.Error() {
		t.Fatalf("显式空白正文应返回“无匹配结果”错误: %+v", result)
	}

	// 显式空串同样视为“无匹配结果”，不再静默回退。
	env.handlers.uploading.Store(false)
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayloadWithContent(t, output, "")}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if result := waitRemoteResult(t, env); result.Message != errProvidedContentEmpty.Error() {
		t.Fatalf("显式空正文应返回“无匹配结果”错误: %+v", result)
	}

	env.handlers.uploading.Store(false)
	env.handlers.uploadGitHub = func(_ context.Context, _ remote.GitHubOptions) (string, error) {
		t.Fatal("超限正文不应调用上传")
		return "", nil
	}
	huge := strings.Repeat("x", remoteUploadMaxBytes+1)
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayloadWithContent(t, output, huge)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if result := waitRemoteResult(t, env); result.Message != errUploadTooLarge.Error() {
		t.Fatalf("超限正文应返回超限错误: %+v", result)
	}
}

// TestRemoteGitHubReRendersWithThreshold 验证无正文时按配置与内存结果重渲染并应用数值过滤。
func TestRemoteGitHubReRendersWithThreshold(t *testing.T) {
	env := newRemoteTestEnv(t)
	cfg := config.Default()
	cfg.Output.Export.File = "recent"
	cleanupResultBase(t, cfg.Output.Export.File)
	env.handlers.ctrl.results.setNSBResults([]model.IPTestResult{
		{IP: "1.1.1.1", Port: 443, Latency: "10ms", LossRate: 0},
		{IP: "2.2.2.2", Port: 443, Latency: "100ms", LossRate: 0},
	}, model.ScanModeTCPing, cfg)

	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	limit := 50
	output.Export.LatencyMax = &limit
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	opts := <-got
	if !strings.Contains(opts.Content, "1.1.1.1") || strings.Contains(opts.Content, "2.2.2.2") {
		t.Fatalf("重渲染应应用延迟过滤，实际 %q", opts.Content)
	}
}

// TestRemoteGitHubDiskFallbackLogsUnfiltered 验证磁盘回退时数值过滤未应用会记录日志。
func TestRemoteGitHubDiskFallbackLogsUnfiltered(t *testing.T) {
	env := newRemoteTestEnv(t)
	setExportBase(t, env, "recent")
	writeRuntimeFile(t, resultCSVFilename("recent", resultFileSuffixScan), []byte("IP地址,端口号\n1.1.1.1,443\n"), 0o644)
	env.handlers.ctrl.results = newResultStore(nil)
	got := make(chan remote.GitHubOptions, 1)
	env.handlers.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got <- opts
		return "https://raw.example/x", nil
	}
	output := githubOutput(config.GitHub{Repo: "o/r", Path: "x", Token: "t"})
	limit := 50
	output.Export.LatencyMax = &limit
	if err := env.handlers.handleGitHub(Envelope{Data: remotePayload(t, output)}); err != nil {
		t.Fatalf("handleGitHub 返回错误: %v", err)
	}
	if opts := <-got; !strings.Contains(opts.Content, "1.1.1.1") {
		t.Fatalf("磁盘回退应上传旧 CSV，实际 %q", opts.Content)
	}
	found := false
	for _, line := range env.logs {
		if strings.Contains(line, "未应用数值过滤") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("应记录过滤未应用日志，实际 %v", env.logs)
	}
}
