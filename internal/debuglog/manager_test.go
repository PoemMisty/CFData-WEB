package debuglog

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestNewCreatesFileWhenEnabled 验证启用时立即创建日志文件（即使尚无写入）。
func TestNewCreatesFileWhenEnabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	_ = New("error", path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("启用时应立即创建日志文件: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("刚创建的文件应为空，实际大小 %d", info.Size())
	}
}

// TestManagerReconfigure 验证运行期启用/升级等级/关闭/重新启用的接线与即时创建。
func TestManagerReconfigure(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	var base strings.Builder
	var current io.Writer
	var currentMu sync.Mutex
	m := NewManager(path, &base, func(w io.Writer) {
		currentMu.Lock()
		current = w
		currentMu.Unlock()
	})
	write := func(text string) {
		currentMu.Lock()
		w := current
		currentMu.Unlock()
		if w == nil {
			t.Fatalf("输出尚未接线")
		}
		_, _ = w.Write([]byte(text))
	}

	// error：立即创建文件，仅错误关键字落盘，base 完整收到且不重复。
	m.Reconfigure("error")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("运行期启用应创建日志文件: %v", err)
	}
	write("普通信息")
	write("任务失败")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取日志失败: %v", err)
	}
	if strings.Contains(string(raw), "普通信息") || !strings.Contains(string(raw), "任务失败") {
		t.Fatalf("error 级过滤异常: %q", raw)
	}
	if strings.Count(base.String(), "普通信息") != 1 || strings.Count(base.String(), "任务失败") != 1 {
		t.Fatalf("基础输出应各收到一次: %q", base.String())
	}

	// all：普通信息也写文件，base 不重复。
	m.Reconfigure("all")
	write("普通升级信息")
	raw = mustReadFile(t, path)
	if !strings.Contains(string(raw), "普通升级信息") {
		t.Fatalf("all 级应写普通信息: %q", raw)
	}
	if strings.Count(base.String(), "普通升级信息") != 1 {
		t.Fatalf("升级后 base 不应重复写入: %q", base.String())
	}

	// 关闭：恢复基础输出，停止写文件。
	m.Reconfigure("false")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取日志失败: %v", err)
	}
	write("关闭后的普通信息")
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取日志失败: %v", err)
	}
	if string(before) != string(after) {
		t.Fatalf("关闭后不应再写调试日志: before=%q after=%q", before, after)
	}
	if !strings.Contains(base.String(), "关闭后的普通信息") {
		t.Fatalf("关闭后基础输出仍应收到日志: %q", base.String())
	}

	// 重新启用：不重复包裹 base。
	m.Reconfigure("error")
	write("重新启用任务失败")
	if !strings.Contains(string(mustReadFile(t, path)), "重新启用任务失败") {
		t.Fatal("重新启用后应写错误日志")
	}
	if strings.Count(base.String(), "重新启用任务失败") != 1 {
		t.Fatalf("重新启用后 base 应只收到一次: %q", base.String())
	}
	if m.Path() != path {
		t.Fatalf("Path = %q，期望 %q", m.Path(), path)
	}
}

// TestManagerActive 验证 Active 在启用/关闭/Reconfigure 切换与 nil 管理器的语义。
//
// 覆盖三种状态：尚未 Reconfigure（logger 为 nil）、启用 error/all、关闭；并验证
// Reconfigure 来回切换后 Active 立即反映最新接线，避免缓存旧状态。
func TestManagerActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	m := NewManager(path, io.Discard, nil)

	if m.Active() {
		t.Fatal("尚未 Reconfigure 时 Active 应为 false")
	}
	m.Reconfigure("error")
	if !m.Active() {
		t.Fatal("启用 error 后 Active 应为 true")
	}
	m.Reconfigure("all")
	if !m.Active() {
		t.Fatal("升级为 all 后 Active 应为 true")
	}
	m.Reconfigure("false")
	if m.Active() {
		t.Fatal("关闭后 Active 应为 false")
	}
	m.Reconfigure("error")
	if !m.Active() {
		t.Fatal("重新启用后 Active 应为 true")
	}

	var nilManager *Manager
	if nilManager.Active() {
		t.Fatal("nil Manager 的 Active 应为 false")
	}
}

// TestManagerReconfigureBlankDisabled 验证运行期重配空/空白值按关闭处理，
// 不创建日志文件且恢复基础输出（与配置加载/保存的空值语义一致）。
func TestManagerReconfigureBlankDisabled(t *testing.T) {
	for _, blank := range []string{"", "   "} {
		path := filepath.Join(t.TempDir(), FileName)
		var base strings.Builder
		var current io.Writer
		var currentMu sync.Mutex
		m := NewManager(path, &base, func(w io.Writer) {
			currentMu.Lock()
			current = w
			currentMu.Unlock()
		})
		m.Reconfigure(blank)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("Reconfigure(%q) 不应创建日志文件: err=%v", blank, err)
		}
		currentMu.Lock()
		w := current
		currentMu.Unlock()
		if w == nil {
			t.Fatal("关闭态应仍接线到基础输出")
		}
		_, _ = w.Write([]byte("普通任务失败"))
		if !strings.Contains(base.String(), "普通任务失败") {
			t.Fatalf("关闭态基础输出未收到日志: %q", base.String())
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("关闭态写入后不应创建日志文件: err=%v", err)
		}
	}
}

// TestManagerReconfigureConcurrent 验证并发重配与写入在 -race 下安全。
func TestManagerReconfigureConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	var base strings.Builder
	var current io.Writer
	var currentMu sync.Mutex
	m := NewManager(path, &base, func(w io.Writer) {
		currentMu.Lock()
		current = w
		currentMu.Unlock()
	})
	m.Reconfigure("error")
	settings := []string{"error", "all", "false"}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			for n := 0; n < 20; n++ {
				m.Reconfigure(settings[(index+n)%len(settings)])
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 50; n++ {
				currentMu.Lock()
				w := current
				currentMu.Unlock()
				if w != nil {
					_, _ = w.Write([]byte("并发任务失败\n"))
				}
			}
		}()
	}
	wg.Wait()
}

// mustReadFile 读取文件内容，失败即终止测试。
func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取文件失败: %v", err)
	}
	return raw
}
