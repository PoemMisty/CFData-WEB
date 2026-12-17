package cli

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// TestExecuteRemoteGitHub 验证 --file 读取与 GitHub 上传参数。
func TestExecuteRemoteGitHub(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Output.GitHub.Repo = "owner/repo"
	cfg.Output.GitHub.Path = "cfdata.txt"
	cfg.Output.GitHub.Token = "tok"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.readFile = func(string) ([]byte, error) { return []byte("upload-body"), nil }
	var got remote.GitHubOptions
	a.deps.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got = opts
		return "https://example.invalid/raw", nil
	}
	args := []string{"remote", "--config", filepath.Join(t.TempDir(), "c.json"), "--file", "data.txt", "--target", "github"}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("remote 执行失败: %v", err)
	}
	if got.Content != "upload-body" || got.Owner != "owner" || got.Repo != "repo" || got.Token != "tok" {
		t.Fatalf("上传参数异常: %+v", got)
	}
	if !strings.Contains(out.String(), "https://example.invalid/raw") {
		t.Fatalf("缺少上传结果提示: %q", out.String())
	}
}

// TestExecuteRemoteTokenFile 验证 token 文件优先且读取值被 trim。
func TestExecuteRemoteTokenFile(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Output.GitHub.Repo = "owner/repo"
	cfg.Output.GitHub.Path = "x"
	cfg.Output.GitHub.Token = "inline"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.readFile = func(path string) ([]byte, error) {
		if strings.HasSuffix(path, "token.txt") {
			return []byte("  file-token \n"), nil
		}
		return []byte("body"), nil
	}
	var got remote.GitHubOptions
	a.deps.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got = opts
		return "", nil
	}
	args := []string{"remote", "--config", filepath.Join(t.TempDir(), "c.json"), "--file", "data.txt", "--target", "github", "--token-file", "token.txt"}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("remote 执行失败: %v", err)
	}
	if got.Token != "file-token" {
		t.Fatalf("token = %q，期望文件值 file-token", got.Token)
	}
}

// TestExecuteRemoteEdgeTunnel 验证 EdgeTunnel 目标与内容透传。
func TestExecuteRemoteEdgeTunnel(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Output.EdgeTunnel.Host = "et.example"
	cfg.Output.EdgeTunnel.Password = "pw"
	cfg.Output.EdgeTunnel.Mode = "append"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.readFile = func(string) ([]byte, error) { return []byte("et-body"), nil }
	var got remote.EdgeTunnelOptions
	a.deps.uploadEdgeTunnel = func(_ context.Context, opts remote.EdgeTunnelOptions) error {
		got = opts
		return nil
	}
	args := []string{"remote", "--config", filepath.Join(t.TempDir(), "c.json"), "--file", "data.txt", "--target", "edgetunnel"}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("remote 执行失败: %v", err)
	}
	if got.Host != "et.example" || got.Password != "pw" || got.Mode != "append" || got.Content != "et-body" {
		t.Fatalf("EdgeTunnel 参数异常: %+v", got)
	}
}

// TestExecuteRemoteMissingFile 验证读取失败返回错误。
func TestExecuteRemoteMissingFile(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.readFile = func(string) ([]byte, error) { return nil, errors.New("nope") }
	args := []string{"remote", "--config", filepath.Join(t.TempDir(), "c.json"), "--file", "missing.txt", "--target", "github"}
	err := a.runContext(context.Background(), args, "test")
	if err == nil || !strings.Contains(err.Error(), "读取上传文件失败") {
		t.Fatalf("错误 = %v，期望读取失败", err)
	}
}

// TestRemoteTargetInference 验证目标推断、歧义与非法值。
func TestRemoteTargetInference(t *testing.T) {
	cfg := fakeConfig()
	if target, err := remoteTarget(cfg, "github"); err != nil || target != "github" {
		t.Fatalf("显式 github 异常: target=%q err=%v", target, err)
	}
	cfg.Output.EdgeTunnel.Enabled = true
	if target, err := remoteTarget(cfg, ""); err != nil || target != "edgetunnel" {
		t.Fatalf("启用推断异常: target=%q err=%v", target, err)
	}
	if _, err := remoteTarget(fakeConfig(), ""); err == nil {
		t.Fatal("未启用任何目标时应报错")
	}
	if _, err := remoteTarget(cfg, "bogus"); err == nil {
		t.Fatal("非法 target 应报错")
	}
	cfg.Output.GitHub.Enabled = true
	if _, err := remoteTarget(cfg, ""); err == nil {
		t.Fatal("同时启用两个目标时应要求显式 --target")
	}
}

// TestRemoteDefaultFileFallback 验证无 --file 时能读到导出实际文件名（补齐扩展名）。
func TestRemoteDefaultFileFallback(t *testing.T) {
	t.Chdir(t.TempDir())
	written, err := export.WriteFile("cfdata-results", "txt", "body-line\n")
	if err != nil {
		t.Fatalf("写出导出文件失败: %v", err)
	}
	if written != "cfdata-results.txt" {
		t.Fatalf("导出文件名 = %q，期望 cfdata-results.txt", written)
	}

	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Output.Export.File = "cfdata-results"
	cfg.Output.Export.Format = "txt"
	cfg.Output.GitHub.Repo = "owner/repo"
	cfg.Output.GitHub.Path = "x"
	cfg.Output.GitHub.Token = "tok"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	a.deps.newHTTPClient = noHTTPClient
	var got remote.GitHubOptions
	a.deps.uploadGitHub = func(_ context.Context, opts remote.GitHubOptions) (string, error) {
		got = opts
		return "", nil
	}
	args := []string{"remote", "--config", filepath.Join(t.TempDir(), "c.json"), "--target", "github"}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("remote 执行失败: %v", err)
	}
	if !strings.Contains(got.Content, "body-line") {
		t.Fatalf("回退读取内容缺失: %q", got.Content)
	}
}
