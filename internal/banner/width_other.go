//go:build !unix

package banner

import (
	"io"
	"os"
)

// TerminalWidth 在非 unix 平台探测输出目标的终端列数。
//
// 这些平台没有统一的终端尺寸 ioctl：仅当 w 是字符设备文件（TTY）时回退读取
// COLUMNS 环境变量；非 TTY（普通文件/管道/内存缓冲）或变量不可用时返回 0，
// 表示宽度未知，调用方应按宽屏处理。本函数无副作用，可并发调用。
func TerminalWidth(w io.Writer) int {
	file, ok := w.(*os.File)
	if !ok || file == nil {
		return 0
	}
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return 0
	}
	return columnsFromEnv()
}
