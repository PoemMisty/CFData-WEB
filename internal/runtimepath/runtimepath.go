package runtimepath

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// 运行期固定文件名常量，供各子包复用，避免拼写漂移。
const (
	// ConfigFilename 是默认配置文件文件名。
	ConfigFilename = "cfdata-config.json"
	// DebugLogFilename 是默认调试日志文件名。
	DebugLogFilename = "cfdata-debug.log"
)

// BaseDir 返回运行基准目录。
//
// 非 Android 平台优先使用 os.Executable() 所在目录；可执行文件路径不可用或为空时
// 回退 os.Getwd()，再失败时返回 "."。Android 平台直接使用进程 cwd（由
// MainActivity 切换到 filesDir），取不到时返回 "."。返回值始终非空，且已做
// Clean；不保证目录一定存在或可写，写盘失败由调用方处理。每次调用重新读取进程
// 状态，不缓存，因而并发安全。
func BaseDir() string {
	if dir := platformBaseDir(); dir != "" {
		return dir
	}
	if wd, err := os.Getwd(); err == nil && strings.TrimSpace(wd) != "" {
		return filepath.Clean(wd)
	}
	return "."
}

// platformBaseDir 按运行平台解析基准目录；空串表示需要回退通用逻辑。
func platformBaseDir() string {
	if runtime.GOOS == "android" {
		// Android 的进程 cwd 由 MainActivity 切换到 filesDir；此时不依赖可执行文件
		// 路径（libcfdata.so 位于只读/非预期目录）。
		wd, err := os.Getwd()
		if err != nil || strings.TrimSpace(wd) == "" {
			return ""
		}
		return filepath.Clean(wd)
	}
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	dir := filepath.Dir(exe)
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Clean(dir)
}

// Resolve 把运行期路径解析为以基准目录为根的路径。
//
// 规则：空字符串返回空字符串；绝对路径（含 Windows 盘符/UNC 在对应平台下的绝对
// 判定）原样 Clean 后返回；相对路径与基准目录连接后再 Clean。调用方需在调用前完成
// ~ 展开与去空白等自身语义。本函数不访问文件系统，可并发调用。
func Resolve(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(BaseDir(), path)
}

// Path 返回基准目录下指定文件名/相对子路径的完整路径。
//
// 等价于 Resolve(filepath.Join(elem...))；elem 为空时返回 BaseDir()。用于默认
// 运行文件（如配置文件、日志、缓存）的固定落盘位置。本函数不保证目录存在。
func Path(elem ...string) string {
	if len(elem) == 0 {
		return BaseDir()
	}
	return filepath.Join(append([]string{BaseDir()}, elem...)...)
}
