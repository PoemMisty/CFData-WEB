package geo

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeFileAtomic 以临时文件 + Rename 的方式原子写入文件。
//
// 临时文件创建在与目标相同的目录，确保 Rename 在同一文件系统内完成；
// 写入、Sync、Close、Chmod、Rename 任一步失败都会清理临时文件并返回错误。
// Rename 成功后尽力 fsync 父目录，用于崩溃后尽量持久化目录项（失败忽略）。
// 本函数不创建父目录，调用方需保证目录存在。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	// renamed 为 true 表示临时文件已被 Rename 消费，无需再清理。
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步临时文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return fmt.Errorf("设置临时文件权限失败: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("替换目标文件失败: %w", err)
	}
	renamed = true
	// Rename 已生效；对父目录做尽力而为的 fsync，提升崩溃后目录项的持久性。
	// 部分平台不支持对目录 Open/Sync，失败不影响本次写入结果，故忽略错误。
	syncDir(dir)
	return nil
}

// syncDir 尽力对目录执行 fsync。仅用于提升崩溃后的持久性，
// 调用方不依赖其成功，因此不返回错误。
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}
