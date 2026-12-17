//go:build unix

package banner

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// TerminalWidth 探测输出目标 w 的终端列数。
//
// 仅当 w 是字符设备文件（TTY）时尝试 TIOCGWINSZ ioctl，失败再回退 COLUMNS
// 环境变量；w 非 *os.File、重定向到普通文件/管道（非 TTY）或探测失败均返回 0，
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
	ws, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ)
	if err == nil && ws.Col > 0 {
		return int(ws.Col)
	}
	return columnsFromEnv()
}
