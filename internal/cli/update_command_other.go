//go:build !linux

package cli

import (
	"context"
	"errors"
)

// updateSupported 报告当前构建是否提供 cfdata update 子命令。
//
// 自动更新仅支持 Linux；其它平台不注册该子命令，也不在帮助与可用子命令列表中
// 展示。
func updateSupported() bool { return false }

// defaultRestartProcess 在非 Linux 平台不存在自动重启实现，恒返回明确错误。
func defaultRestartProcess(string, []string, []string) error {
	return errors.New("当前系统不支持自动重启")
}

// runUpdateCommand 是 cfdata update 的非 Linux 占位实现。
//
// parseInvocation 在非 Linux 已拒绝 update，此函数仅用于满足编译期分派；如被直接
// 调用则返回明确中文错误。
func (a *app) runUpdateCommand(ctx context.Context, args []string, version string) error {
	return errors.New("当前系统不支持 cfdata update（仅 Linux）")
}
