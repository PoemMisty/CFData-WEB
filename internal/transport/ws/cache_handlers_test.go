package ws

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/cache"
	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// fakeCacheTasks 是 cacheTaskReporter 的测试实现。
type fakeCacheTasks struct{ running bool }

// AnyRunning 返回测试预设的运行态。
func (f fakeCacheTasks) AnyRunning() bool { return f.running }

// registerCacheForTest 注册 cache 处理器并返回注册表。
func registerCacheForTest(t *testing.T, tasks cacheTaskReporter) *Registry {
	t.Helper()
	reg := NewRegistry()
	if err := RegisterCacheHandlers(reg, tasks, nil); err != nil {
		t.Fatalf("注册 cache 处理器失败: %v", err)
	}
	return reg
}

// TestCacheClearRemovesFiles 验证无任务运行时清理运行基准目录缓存并回成功结果。
func TestCacheClearRemovesFiles(t *testing.T) {
	path := writeRuntimeFile(t, cache.FileIPv4, []byte("x"), 0o644)
	ts, _ := startServer(t, Options{Registry: registerCacheForTest(t, fakeCacheTasks{running: false})})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"cache/clear","id":"c-1"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeCacheClearResult || env.ID != "c-1" {
		t.Fatalf("回执异常: %+v", env)
	}
	var result model.CacheClearResult
	if err := json.Unmarshal(env.Data, &result); err != nil {
		t.Fatalf("解析 cache/clear_result 失败: %v", err)
	}
	if !result.Success {
		t.Fatalf("清理应成功: %+v", result)
	}
	if len(result.Deleted) != 1 || result.Deleted[0] != cache.FileIPv4 {
		t.Fatalf("Deleted = %v，期望仅 ips-v4.txt", result.Deleted)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("缓存文件未被删除: err=%v", err)
	}
}

// TestCacheClearRejectedWhileRunning 验证任务运行中拒绝清理且不删除文件。
func TestCacheClearRejectedWhileRunning(t *testing.T) {
	path := writeRuntimeFile(t, cache.FileIPv4, []byte("x"), 0o644)
	ts, _ := startServer(t, Options{Registry: registerCacheForTest(t, fakeCacheTasks{running: true})})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"cache/clear","id":"c-2"}`)
	env := readEnvelope(t, conn)
	var result model.CacheClearResult
	if err := json.Unmarshal(env.Data, &result); err != nil {
		t.Fatalf("解析 cache/clear_result 失败: %v", err)
	}
	if result.Success {
		t.Fatalf("任务运行中应拒绝清理: %+v", result)
	}
	if len(result.Failed) != 1 {
		t.Fatalf("Failed = %v，期望 1 条原因", result.Failed)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("拒绝清理不应删除文件: %v", err)
	}
}
