package debuglog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNormalize 验证取值映射与 true/false 兼容。
func TestNormalize(t *testing.T) {
	cases := []struct {
		value   string
		enabled bool
		level   string
	}{
		{"false", false, LevelError},
		{"0", false, LevelError},
		{"true", true, LevelError},
		{"1", true, LevelError},
		{"error", true, LevelError},
		{"all", true, LevelAll},
		{"ALL", true, LevelAll},
		{"", true, LevelError},
		{"weird", true, LevelError},
	}
	for _, tt := range cases {
		enabled, level := Normalize(tt.value)
		if enabled != tt.enabled || level != tt.level {
			t.Fatalf("Normalize(%q) = (%v,%q)，期望 (%v,%q)", tt.value, enabled, level, tt.enabled, tt.level)
		}
	}
}

// TestDisabledWritesNothing 验证关闭时不创建文件。
func TestDisabledWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	l := New("false", path)
	l.Log(LevelError, "src", "失败")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("关闭时不应创建文件: err=%v", err)
	}
	if l.Enabled(LevelAll) {
		t.Fatal("关闭时 Enabled 恒为 false")
	}
}

// TestErrorLevelFiltersAll 验证 error 级别只写错误类日志。
func TestErrorLevelFiltersAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	l := New("error", path)
	l.Log(LevelAll, "src", "普通信息")
	l.Log(LevelError, "src", "失败详情")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取日志失败: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "普通信息") {
		t.Fatalf("error 级别不应写入 all 日志: %q", text)
	}
	if !strings.Contains(text, "失败详情") {
		t.Fatalf("error 级别应写入 error 日志: %q", text)
	}
}

// TestAllLevelWritesBoth 验证 all 级别同时写入两类日志。
func TestAllLevelWritesBoth(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	l := New("all", path)
	l.Log(LevelAll, "src", "普通信息")
	l.Log(LevelError, "src", "失败详情")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取日志失败: %v", err)
	}
	if !strings.Contains(string(raw), "普通信息") || !strings.Contains(string(raw), "失败详情") {
		t.Fatalf("all 级别应写入两类日志: %q", raw)
	}
}

// TestWriterClassifies 验证 Writer 按关键字分类并受级别过滤。
func TestWriterClassifies(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	l := New("error", path)
	w := l.Writer()
	if _, err := w.Write([]byte("普通输出")); err != nil {
		t.Fatalf("Write 失败: %v", err)
	}
	if _, err := w.Write([]byte("任务失败")); err != nil {
		t.Fatalf("Write 失败: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取日志失败: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "普通输出") {
		t.Fatalf("error 级别不应写入普通输出: %q", text)
	}
	if !strings.Contains(text, "任务失败") {
		t.Fatalf("error 级别应写入含失败关键字的日志: %q", text)
	}
}

// TestRotateKeepsTail 验证超过 50MB 时截断保留约 25MB。
func TestRotateKeepsTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("创建文件失败: %v", err)
	}
	if err := f.Truncate(MaxBytes + 1); err != nil {
		t.Fatalf("扩展文件失败: %v", err)
	}
	_ = f.Close()

	rotate(path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if info.Size() > KeepBytes+1024 {
		t.Fatalf("轮转后大小 = %d，期望约 %d", info.Size(), KeepBytes)
	}
	if info.Size() < KeepBytes {
		t.Fatalf("轮转后大小 = %d，期望至少 %d", info.Size(), KeepBytes)
	}
}
