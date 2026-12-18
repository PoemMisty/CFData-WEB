// Package cli 实现 CFData-WEB 的命令行子命令与装配逻辑。
//
// 职责：
//   - 解析 web/cli/official/nsb/compact/remote/cache/update（仅 Linux）子命令及
//     全局参数；
//   - 加载配置并仅应用显式传入的命令行覆盖；
//   - 组装扫描、测速、导出、上传管线并输出进度；
//   - `cli` 在 TTY 下提供交互菜单，非 TTY 或 `cli run` 时按保存配置执行；
//   - 主菜单显示 ASCII 横幅、作者与构建版本，并提供「更新」（检查版本并刷新
//     本地官方 IP 段与位置数据）；
//   - 仅 Linux 提供 `cfdata update`：从 GitHub 最新 Release 校验 SHA-256 后原子
//     替换当前二进制、刷新数据（ips-v4/ips-v6/locations），并在全部步骤成功后于
//     TTY 询问是否立即重启；非 Linux 不注册、不在帮助中展示；
//   - 为 main 提供可测试的 Run 入口。
//
// 本包不负责 Web 服务启动；业务能力全部委托给 scan/speed/export/remote/geo 等
// 领域包，避免重复实现。
package cli
