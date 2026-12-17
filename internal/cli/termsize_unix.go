//go:build unix

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// terminalWidth 探测标准输出的终端列数，用于菜单横幅宽度自适应。
//
// 优先通过 TIOCGWINSZ ioctl 读取内核报告的列数；失败（非 TTY、管道、重定向
// 等）时回退读取 COLUMNS 环境变量。两者都不可用时返回 0，表示宽度未知，调用
// 方应按宽屏处理以避免误判折行。本函数无副作用，可安全并发调用。
func terminalWidth() int {
	ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ)
	if err == nil && ws.Col > 0 {
		return int(ws.Col)
	}
	return widthFromEnv()
}
