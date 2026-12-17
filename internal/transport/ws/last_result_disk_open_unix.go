//go:build unix

package ws

import (
	"os"
	"syscall"
)

// openRegularReadonlyFile 以非阻塞方式只读打开候选普通文件。
//
// 结果 CSV 磁盘回退、服务端调试日志下载、手动上传与 NSB 服务端文件读取共用该 seam。
// Unix 下对 FIFO 的只读 open
// 默认会等待写端而永久阻塞，若 Stat 后路径被替换为 FIFO，直接 os.Open 会在 fstat
// 复核前挂起 WS readLoop。这里加 O_NONBLOCK：FIFO/设备的 open 立即返回，随后由
// 调用方 fstat 复核并拒绝非普通文件；普通文件加 O_NONBLOCK 无副作用。
func openRegularReadonlyFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
