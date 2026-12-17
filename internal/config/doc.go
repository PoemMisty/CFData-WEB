// Package config 负责 v2 配置的读写、校验与从 v1 的自动迁移。
//
// 配置采用带 "schema": 2 的嵌套分节结构，字段语义覆盖 v1 的平铺配置。
// 读取到不含 schema 键的 v1 配置时会先备份为 `<path>.bak`，再自动迁移并
// 写回 v2；schema 键存在但非法/不支持时明确报错，不迁移也不改写。
// 默认值与路径逻辑集中在本包，避免散落在各任务参数结构中。
//
// Store 提供实例级、并发安全的配置快照与读写入口：Get 返回拷贝，Save 在写锁
// 内校验并原子落盘（落盘失败仍更新内存并返回 ErrPersistFailed，即已应用未持久化），
// Reset 以默认值重建配置但保留 GitHub token 与 tokenFile。LoadOrCreate 在配置缺失
// 且路径不可用（含不可写/不可遍历）时返回 ErrCreateFailed，调用方应降级为内存默认
// 配置而非致命退出。
// 本包不持有包级可变状态，Store 的路径与初值均由构造注入，便于接入层复用。
package config
