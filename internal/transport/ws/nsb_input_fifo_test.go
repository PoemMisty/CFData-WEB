//go:build !windows

package ws

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestDefaultNSBReadFileRejectsFIFO 验证默认文件读取拒绝命名管道：先 Stat 快速拒绝，
// 且 Open 走 openRegularReadonlyFile（Unix O_NONBLOCK）兜底，避免对 FIFO 执行阻塞式
// Open（等待写端）导致加载永久卡死。
func TestDefaultNSBReadFileRejectsFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("创建 FIFO 失败，跳过: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := defaultNSBReadFile(path)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("读取 FIFO 应返回错误")
		}
	case <-time.After(testNonBlockTimeout):
		t.Fatal("读取 FIFO 阻塞（应在 Stat 快速拒绝或 O_NONBLOCK 兜底后立即返回）")
	}
}
