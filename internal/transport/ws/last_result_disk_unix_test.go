//go:build unix

package ws

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
)

// TestLastResultDiskFIFOUnavailable 验证 FIFO 等特殊文件被拒绝且读取不会阻塞。
//
// 若 readResultCSV 误对 FIFO 执行阻塞式 Open，WS readLoop 会永久挂起；此处用
// 超时保护把该回归变成可复现失败，而不是让整个测试二进制卡死。
func TestLastResultDiskFIFOUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result-scan.csv")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("当前环境无法创建 FIFO: %v", err)
	}
	done := make(chan struct{})
	var ok bool
	go func() {
		defer close(done)
		_, ok = readResultCSV(path, nil)
	}()
	select {
	case <-done:
	case <-time.After(testNonBlockTimeout):
		t.Fatal("读取 FIFO 发生阻塞，readResultCSV 必须拒绝非普通文件")
	}
	if ok {
		t.Fatal("FIFO 不应被视为可用的结果 CSV")
	}
}

// TestLastResultDiskOpenSeamNonBlockingFIFO 直测 Unix O_NONBLOCK 打开 seam。
//
// 现有 FIFO 用例在 os.Stat 阶段即拒绝，走不到 openRegularReadonlyFile；若未来移除 O_NONBLOCK，
// 阻塞式 open 也不会被感知。这里直接以 goroutine + 超时打开 FIFO，断言打开立即成功
// 且 fstat 为非普通文件，从而锁住 seam 的非阻塞语义。
func TestLastResultDiskOpenSeamNonBlockingFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result-seam.csv")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("当前环境无法创建 FIFO: %v", err)
	}
	type openResult struct {
		file *os.File
		err  error
	}
	done := make(chan openResult, 1)
	go func() {
		file, err := openRegularReadonlyFile(path)
		done <- openResult{file: file, err: err}
	}()
	var opened openResult
	select {
	case opened = <-done:
	case <-time.After(testNonBlockTimeout):
		t.Fatal("openRegularReadonlyFile 打开 FIFO 发生阻塞，Unix 必须使用 O_NONBLOCK")
	}
	if opened.err != nil {
		t.Fatalf("O_NONBLOCK 只读打开 FIFO 应成功: %v", opened.err)
	}
	defer func() { _ = opened.file.Close() }()
	info, err := opened.file.Stat()
	if err != nil {
		t.Fatalf("fstat FIFO 失败: %v", err)
	}
	if info.Mode().IsRegular() {
		t.Fatal("FIFO 不应被 fstat 识别为普通文件")
	}
	if _, ok := readResultCSV(path, nil); ok {
		t.Fatal("FIFO 不应被视为可用的结果 CSV")
	}
}

// TestLastResultDiskReadFailureLogSanitized 验证 ENOTDIR 读取失败只记录 basename。
//
// 用一个普通文件作为父路径，使 `<parent>/x-scan.csv` 的 Stat 返回 ENOTDIR；此类错误
// 不属于 IsNotExist，会走日志分支。断言日志包含 basename 但不含完整父路径。
//
// 仅 Unix 构建：Windows 上该错误可能被 os.IsNotExist 视为不存在，不会进入日志分支。
func TestLastResultDiskReadFailureLogSanitized(t *testing.T) {
	cfg := config.Default()
	parent := filepath.Join(t.TempDir(), "parent")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatalf("创建父普通文件失败: %v", err)
	}
	cfg.Output.Export.File = filepath.Join(parent, "x")
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	payload := buildLastResultPayload(nil, config.NewStore("", cfg), resultModeOfficial, logf)

	if payload.Available || payload.ScanCSV != nil || payload.TestCSV != nil {
		t.Fatalf("ENOTDIR 应不可用且不下发 CSV: %+v", payload)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "x-scan.csv") {
		t.Fatalf("日志应包含 basename x-scan.csv: %q", joined)
	}
	if strings.Contains(joined, parent) {
		t.Fatalf("日志不应泄露完整父路径: %q", joined)
	}
}
