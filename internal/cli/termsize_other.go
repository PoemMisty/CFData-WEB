//go:build !unix

package cli

// terminalWidth 在非 unix 平台回退为读取 COLUMNS 环境变量。
//
// 这些平台没有统一的终端尺寸 ioctl，宽度未知时返回 0，调用方应按宽屏处理，
// 避免把可完整显示的横幅误判为需要回退单行标题。本函数无副作用，可安全并发
// 调用。
func terminalWidth() int {
	return widthFromEnv()
}
