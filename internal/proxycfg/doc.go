// Package proxycfg 负责管理面代理的运行期状态管理。
//
// 职责：
//   - Manager 以实例级 RWMutex 保护当前运行期代理值，读多写少，无包级可变
//     状态；
//   - ResolveInitial 按“config.network.proxy 优先、环境变量兜底”的规则计算
//     启动初始值，非法配置仅记录脱敏日志并回退，不阻断启动；
//   - Set 负责校验并归一化新值（空串表示清除），Get 返回归一化完整 URL。
//
// 边界：本包只校验/保存运行期值，不负责把代理注入 HTTP client；管理面
// transport 注入由 `transport/ws` 的 `managementHTTPClient` 消费完成（M5e 已落地）。运行期值与持久化配置（config/save）相互独立，
// 不会自动同步。
package proxycfg
