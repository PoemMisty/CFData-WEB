// Package main 是 iOS Mach-O 补丁工具的薄 CLI 入口。
//
// 用法：ios-patch <src> <dst> 或 ios-patch --verify-only <file>。退出码 0 成功，
// 1 执行/校验失败，2 参数用法错误。
package main
