package cli

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// installCompactSeams 替换 compact 管线 seam。
func installCompactSeams(t *testing.T, a *app, cfg *config.File, result scan.CompactResult, runErr error, written *string, writeCalled *bool) {
	t.Helper()
	a.deps.loadConfig = func(string) (config.File, error) { return *cfg, nil }
	a.deps.newHTTPClient = noHTTPClient
	a.deps.officialSource = func(int, *http.Client) scan.Source { return nil }
	a.deps.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		return result, runErr
	}
	a.deps.writeFileAtomic = func(path string, data []byte) error {
		*writeCalled = true
		*written = path + ":" + string(data)
		return nil
	}
}

// TestExecuteCompactSuccess 验证命中时原子覆盖 ips-v4.txt 且每行一个子网。
func TestExecuteCompactSuccess(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	var written string
	var called bool
	installCompactSeams(t, a, &cfg, scan.CompactResult{Subnets: []string{"1.1.1.0/24", "2.2.2.0/24"}}, nil, &written, &called)
	if err := a.runContext(context.Background(), []string{"compact", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("compact 执行失败: %v", err)
	}
	if !called {
		t.Fatal("命中时应写文件")
	}
	if written != runtimepath.Resolve(officialIPsV4File)+":1.1.1.0/24\n2.2.2.0/24\n" {
		t.Fatalf("写入内容 = %q", written)
	}
}

// TestExecuteCompactZeroHits 验证零命中提示且不覆盖原库。
func TestExecuteCompactZeroHits(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	var written string
	var called bool
	installCompactSeams(t, a, &cfg, scan.CompactResult{}, nil, &written, &called)
	if err := a.runContext(context.Background(), []string{"compact", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("compact 执行失败: %v", err)
	}
	if called {
		t.Fatal("零命中不应写文件")
	}
	if !strings.Contains(out.String(), "保留原始地址库") {
		t.Fatalf("缺少零命中提示: %q", out.String())
	}
}

// TestExecuteCompactProgressStages 验证 compact 先输出加载阶段，并在每轮 pass
// 变化时更新为对应轮次阶段，同一轮内多次进度回调不重复打印 stage 行。
func TestExecuteCompactProgressStages(t *testing.T) {
	a, out, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Runtime.Progress = true
	var written string
	var called bool
	installCompactSeams(t, a, &cfg, scan.CompactResult{Subnets: []string{"1.1.1.0/24"}}, nil, &written, &called)
	a.deps.runCompact = func(ctx context.Context, opts scan.CompactOptions) (scan.CompactResult, error) {
		opts.OnProgress(1, 0, 0, 0)
		opts.OnProgress(1, 1, 2, 0)
		opts.OnProgress(1, 2, 2, 0)
		opts.OnProgress(2, 0, 0, 0)
		opts.OnProgress(2, 1, 1, 1)
		return scan.CompactResult{Subnets: []string{"1.1.1.0/24"}}, nil
	}
	if err := a.runContext(context.Background(), []string{"compact", "--config", filepath.Join(t.TempDir(), "c.json")}, "test"); err != nil {
		t.Fatalf("compact 执行失败: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "[IPv4 地址库精简：加载地址库]\n") {
		t.Fatalf("缺少初始加载阶段输出: %q", text)
	}
	if strings.Count(text, "[IPv4 地址库精简：第 1 轮精简]\n") != 1 {
		t.Fatalf("第 1 轮 stage 应只打印一次: %q", text)
	}
	if strings.Count(text, "[IPv4 地址库精简：第 2 轮精简]\n") != 1 {
		t.Fatalf("第 2 轮 stage 应只打印一次: %q", text)
	}
	if !strings.Contains(text, "[IPv4 地址库精简：第 1 轮精简] 1/2 (50%)\n") {
		t.Fatalf("第 1 轮进度应对应轮次阶段: %q", text)
	}
	if !strings.Contains(text, "[IPv4 地址库精简：第 2 轮精简] 1/1 (100%)\n") {
		t.Fatalf("第 2 轮进度应对应轮次阶段: %q", text)
	}
}

// TestExecuteCompactError 验证精简失败返回错误。
func TestExecuteCompactError(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	var written string
	var called bool
	installCompactSeams(t, a, &cfg, scan.CompactResult{}, errors.New("boom"), &written, &called)
	err := a.runContext(context.Background(), []string{"compact", "--config", filepath.Join(t.TempDir(), "c.json")}, "test")
	if err == nil || !strings.Contains(err.Error(), "精简失败") {
		t.Fatalf("错误 = %v，期望包含精简失败", err)
	}
	if called {
		t.Fatal("失败时不应写文件")
	}
}
