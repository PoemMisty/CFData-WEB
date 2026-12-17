// Package geo 提供数据中心位置（locations）、ASN 与 ISP 信息的加载与查询。
//
// 职责：
//   - 解析、加载并查询 CF 数据中心位置数据（Locations）；
//   - 打开并查询 GeoLite2 ASN 数据库（ASNReader）；
//   - 通过注入的 fetch 函数按需下载缺失数据，下载/读写失败仅返回错误，
//     由调用方决定降级策略，包内不打印日志、不退出进程；
//   - 以 ASN 组织名近似提供 ISP 信息（ISPFromASN）。
//
// 依赖：仅依赖 internal/model 与 github.com/oschwald/maxminddb-golang，
// 不依赖 HTTP 客户端、日志或其它业务包；HTTP 取数由调用方注入。
//
// 并发与状态：本包不持有全局可变状态。Locations 内部用 RWMutex 保护查询，
// 加载后逻辑只读；ASNReader 的查询并发安全，Close 与查询互斥，Close 后
// 查询返回未命中且重复 Close 安全。
package geo
