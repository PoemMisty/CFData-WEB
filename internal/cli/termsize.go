package cli

import (
	"os"
	"strconv"
	"strings"
)

// widthFromEnv 从 COLUMNS 环境变量解析终端列数。
//
// 仅接受正整数；未设置、非数字或非正数一律返回 0，表示宽度未知。作为
// ioctl 探测失败后的兜底，供各平台 terminalWidth 复用。
func widthFromEnv() int {
	v := strings.TrimSpace(os.Getenv("COLUMNS"))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}
