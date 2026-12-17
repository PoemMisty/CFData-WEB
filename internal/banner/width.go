package banner

import (
	"os"
	"strconv"
	"strings"
)

// columnsFromEnv 从 COLUMNS 环境变量解析终端列数。
//
// 仅接受正整数；未设置、非数字或非正数一律返回 0（宽度未知）。仅在已确认输出
// 为 TTY 但 ioctl 不可用时作为兜底，非 TTY 不读取该变量，避免管道/重定向受环境
// 影响误判为窄屏。
func columnsFromEnv() int {
	value := strings.TrimSpace(os.Getenv("COLUMNS"))
	if value == "" {
		return 0
	}
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}
