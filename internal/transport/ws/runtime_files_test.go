package ws

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// writeRuntimeFile 在运行基准目录写入相对路径文件并注册清理，返回解析后的路径。
//
// 生产代码按新语义将默认运行文件与显式相对路径相对基准目录解析，测试必须写到
// 同一位置并在结束后清理，避免残留影响同包其他用例（例如“最近 CSV 不存在”）。
func writeRuntimeFile(t *testing.T, name string, data []byte, perm os.FileMode) string {
	t.Helper()
	path := runtimepath.Resolve(name)
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("创建运行基准目录 %s 失败: %v", dir, err)
		}
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("写入运行基准文件 %s 失败: %v", name, err)
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	return path
}

// cleanupRuntimeFile 注册清理运行基准目录下的相对路径文件。
func cleanupRuntimeFile(t *testing.T, name string) {
	t.Helper()
	path := runtimepath.Resolve(name)
	t.Cleanup(func() { _ = os.Remove(path) })
}

// cleanupResultBase 注册清理指定导出基名对应的 scan/test/nsb 三份结果 CSV。
//
// 结果存储会把文件写到运行基准目录；所有会触发落盘的测试都必须登记清理，
// 否则同包后续依赖“磁盘无结果”的用例会误读到残留文件。
func cleanupResultBase(t *testing.T, base string) {
	t.Helper()
	for _, mode := range []string{resultFileSuffixScan, resultFileSuffixTest, resultFileSuffixNSB} {
		cleanupRuntimeFile(t, resultCSVFilename(base, mode))
	}
}
