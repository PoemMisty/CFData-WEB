// Package cli 实现 CFData-WEB 的命令行子命令与装配逻辑。
//
// 职责：
//   - 解析 web/cli/official/nsb/compact/remote/cache 子命令及全局参数；
//   - 加载配置并仅应用显式传入的命令行覆盖；
//   - 组装扫描、测速、导出、上传管线并输出进度；
//   - `cli` 在 TTY 下提供交互菜单，非 TTY 或 `cli run` 时按保存配置执行；
//   - 主菜单显示 ASCII 横幅、作者与构建版本，并提供「更新」（检查版本并刷新
//     本地官方 IP 段与位置数据）；
//   - 为 main 提供可测试的 Run 入口。
//
// 本包不负责 Web 服务启动；业务能力全部委托给 scan/speed/export/remote/geo 等
// 领域包，避免重复实现。
package cli
