package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/cache"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// TestCacheClearCommandSuccess 验证 `cache clear` 打印删除/缺失并返回 nil。
func TestCacheClearCommandSuccess(t *testing.T) {
	a, out, _ := newTestApp()
	a.deps.clearCache = func() model.CacheClearResult {
		return model.CacheClearResult{
			Success:  true,
			Deleted:  []string{"ips-v4.txt"},
			Missing:  []string{"ips-v6.txt"},
			Failed:   []string{},
			Reminder: "已清理",
		}
	}
	if err := a.runContext(context.Background(), []string{"cache", "clear"}, "test"); err != nil {
		t.Fatalf("cache clear 失败: %v", err)
	}
	got := out.String()
	for _, want := range []string{"已删除: ips-v4.txt", "原本不存在: ips-v6.txt", "已清理"} {
		if !strings.Contains(got, want) {
			t.Fatalf("输出缺少 %q: %q", want, got)
		}
	}
}

// TestCacheClearCommandFailure 验证存在删除失败时返回错误。
func TestCacheClearCommandFailure(t *testing.T) {
	a, out, _ := newTestApp()
	a.deps.clearCache = func() model.CacheClearResult {
		return model.CacheClearResult{
			Success: false,
			Deleted: []string{},
			Missing: []string{},
			Failed:  []string{"locations.json (permission denied)"},
		}
	}
	if err := a.runContext(context.Background(), []string{"cache", "clear"}, "test"); err == nil {
		t.Fatal("存在删除失败时应返回错误")
	}
	if !strings.Contains(out.String(), "清理失败") {
		t.Fatalf("输出缺少失败提示: %q", out.String())
	}
}

// TestCacheClearCommandRequiresClear 验证缺少 clear 时给出用法错误。
func TestCacheClearCommandRequiresClear(t *testing.T) {
	a, _, _ := newTestApp()
	if err := a.runContext(context.Background(), []string{"cache"}, "test"); err == nil {
		t.Fatal("缺少 clear 应返回错误")
	}
}

// TestCacheClearCommandIgnoresGlobalFlags 验证全局参数被接受但不影响清理。
//
// 使用默认 clearCache 实现（cache.Clear 运行基准目录），确认传入 --config/--debug
// 时仍清理基准目录而非配置文件路径，行为可预期。
func TestCacheClearCommandIgnoresGlobalFlags(t *testing.T) {
	dir := t.TempDir()
	target := runtimepath.Path(cache.FileIPv4)
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatalf("预置缓存失败: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(target) })

	a, out, _ := newTestApp()
	args := []string{"cache", "clear", "--config", filepath.Join(dir, "nope.json"), "--debug"}
	if err := a.runContext(context.Background(), args, "test"); err != nil {
		t.Fatalf("cache clear 接受全局参数但不应报错: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("应清理运行基准目录缓存而非配置路径: err=%v", err)
	}
	if !strings.Contains(out.String(), "已删除: ips-v4.txt") {
		t.Fatalf("输出缺少删除提示: %q", out.String())
	}
}
