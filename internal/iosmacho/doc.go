// Package iosmacho 提供 iOS arm64 后端 Mach-O 补丁与校验工具。
//
// 职责：读取 Go 交叉编译生成的 darwin/arm64 可执行 Mach-O，原地改写
// LC_BUILD_VERSION.platform 为 iOS(2)、将带 Versions/A|C 的 framework 路径替换为
// iOS 路径，并按 CodeDirectory 重算 ad-hoc 签名代码槽；提供只读校验入口检查平台、
// dylib 路径与签名槽是否全部一致。所有改写保持文件大小与 load command 布局不变。
//
// 本包不处理 entitlements 与分发签名；真机安装仍需完整 IPA 壳与 ldid 平台重签。
package iosmacho
