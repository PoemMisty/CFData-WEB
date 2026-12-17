//go:build unix

package cli

import "os"

// isTerminalFile 判断 f 是否为交互终端文件（Unix 平台实现）。
//
// 判定顺序：nil 或 Stat 失败 → false；非字符设备 → false；再排除 os.DevNull
// （/dev/null 同为字符设备但并非终端，使用 os.SameFile 比较设备号与 inode）。
// 少量非终端字符设备（如 /dev/zero）仍可能被判为终端，属已知可接受误差。
// 本函数无副作用，可安全并发调用。
func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	devNull, err := os.Stat(os.DevNull)
	if err == nil && os.SameFile(info, devNull) {
		return false
	}
	return true
}
