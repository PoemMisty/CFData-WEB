//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// isTerminalFile 判断 f 是否为交互终端文件（Windows 平台实现）。
//
// 直接调用 GetConsoleMode 查询句柄是否为控制台输入/输出句柄：成功即 true，
// 失败即 false。控制台句柄（FILE_TYPE_CHAR）在 Windows 上无文件 ID（vol/idx
// 均为 0），旧实现用 os.SameFile 与 NUL 比较会误判为相等而恒返回 false；改用
// 控制台 API 可正确识别 PowerShell/CMD 控制台，同时把 NUL 设备、管道与重定向
// 文件判为非终端。本函数无副作用，可安全并发调用。
func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}
