//go:build !unix

package ws

import "os"

// openRegularReadonlyFile 只读打开候选普通文件。
//
// 非 Unix 平台没有 O_NONBLOCK 的 FIFO 语义（目标平台不涉及该场景），直接普通打开；
// 调用方仍会用 fstat 复核普通文件。
func openRegularReadonlyFile(path string) (*os.File, error) {
	return os.Open(path)
}
