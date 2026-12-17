package cache

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestClearReportsDeletedMissingAndFailed 验证清理结果分类。
//
// 预置三个普通文件（应删除）、一个缺失文件（应记 Missing），并用一个非空目录
// 顶替 ips-v4.txt 触发删除失败（os.Remove 对非空目录返回错误）。
func TestClearReportsDeletedMissingAndFailed(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{FileIPv6, FileLocations, FileASN} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatalf("预置 %s 失败: %v", name, err)
		}
	}
	// 用非空目录顶替 FileIPv4，使 os.Remove 失败且不属于 NotExist。
	blocked := filepath.Join(dir, FileIPv4)
	if err := os.MkdirAll(filepath.Join(blocked, "child"), 0o755); err != nil {
		t.Fatalf("预置失败目录失败: %v", err)
	}

	result := Clear(dir)
	if result.Success {
		t.Fatal("存在删除失败时 Success 应为 false")
	}
	if len(result.Deleted) != 3 {
		t.Fatalf("Deleted = %v，期望 3 项", result.Deleted)
	}
	if len(result.Missing) != 0 {
		t.Fatalf("Missing = %v，期望为空", result.Missing)
	}
	if len(result.Failed) != 1 {
		t.Fatalf("Failed = %v，期望 1 项", result.Failed)
	}
	if result.Reminder != Reminder {
		t.Fatalf("Reminder = %q，期望固定文案", result.Reminder)
	}
	if !strings.Contains(Reminder, "自动下载") || !strings.Contains(Reminder, "ASN 数据库") {
		t.Fatalf("Reminder 应说明 ASN 数据库会自动下载: %q", Reminder)
	}
}

// TestClearMissingOnly 验证空目录下所有文件记为 Missing 且整体成功。
func TestClearMissingOnly(t *testing.T) {
	result := Clear(t.TempDir())
	if !result.Success {
		t.Fatalf("仅缺失不应失败: %+v", result)
	}
	if len(result.Deleted) != 0 {
		t.Fatalf("Deleted = %v，期望为空", result.Deleted)
	}
	if len(result.Missing) != len(Targets()) {
		t.Fatalf("Missing = %v，期望全部目标", result.Missing)
	}
}

// TestRejectedByRunningTask 验证任务运行中拒绝结果非 nil 且不删除任何文件。
func TestRejectedByRunningTask(t *testing.T) {
	result := RejectedByRunningTask()
	if result.Success {
		t.Fatal("拒绝结果 Success 应为 false")
	}
	if result.Deleted == nil || result.Missing == nil || result.Failed == nil {
		t.Fatal("三个文件列表必须为非 nil 空数组")
	}
	if len(result.Failed) != 1 {
		t.Fatalf("Failed = %v，期望 1 条原因", result.Failed)
	}
}
