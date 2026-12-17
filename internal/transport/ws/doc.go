// Package ws 提供 WebSocket 传输骨架与类型化协议路由，是 v2 接入层的一部分。
//
// 职责：
//   - 统一的 v2 信封解析与校验（v==2、type 为非空字符串、id 可选字符串），
//     保留原始 data 负载，见 envelope.go；
//   - 基于 Registry 的按 type 精确分发，避免巨型 switch，见 router.go；
//   - 每连接读循环、单写者发送、连接级上下文取消与关闭，见 conn.go；
//   - HTTP 升级、鉴权钩子、错误回写、panic 恢复、广播与优雅关闭，见 server.go；
//   - system/error 信封构造与稳定错误码，见 errors.go；
//   - config/ 处理器（config/get、config/save、config/reset）与连接建立时的
//     config/init 下发，见 config_handlers.go；cache/ 处理器（cache/clear）清理
//     运行基准目录缓存但不改动配置，见 cache_handlers.go；
//   - proxy/ 处理器（proxy/get、proxy/set），读写实例级管理面代理运行期值，
//     见 proxy_handlers.go；发送统一经 send.go 的 sendEnvelopeLogged 脱敏记日志。
//   - 管理面出站 HTTP client 的薄包装（读取运行期代理后委托
//     netx.ManagementHTTPClient；每次操作按当前代理重建、失败脱敏回退直连），见
//     httpclient.go；远端上传、官方/精简 IP 段下载与官方位置数据下载消费。实际
//     transport 克隆、环境代理清零与代理注入统一在 netx 维护，NSB URL 输入源
//     不注入管理面代理。
//   - 日志广播总线 LogHub（system/log）与 task/ 处理器（task/stop、task/query），
//     见 log_hub.go、task_handlers.go；全局单任务由 TaskController 持有
//     *task.Manager/当前 *task.Session，并以 Observer 锁外广播 task/snapshot、
//     task/ended，见 task_controller.go。Observer 另按 mode 白名单
//     （official/nsb/compact/reallink/speed）双广播 <mode>/progress、<mode>/complete。
//   - official/ 处理器（official/start、official/test）与共享运行期基础设施，
//     见 official_handlers.go、runtime.go：局部 config 覆盖合并（不写回 Store）、
//     最近成功扫描结果（实例内存）、按任务配置构造 DNS 拨号器、IP 段与位置数据
//     的“本地优先、缺失下载缓存”解析，以及结果小写 DTO 序列化。
//   - speed/ 处理器（speed/start、speed/batch），见 speed_handlers.go：可选
//     `mode`（official 缺省/nsb）选择 official.speed 或 nsb.speed 分节，任务模式
//     恒为 speed（控制器据此双发 speed/progress|complete 与 task/*）；单点按端口
//     复刻 legacy TLS 选择，批量按分节端口/nsb.tls 选择；url 空值回退分节地址，
//     批量 limit<=0 视为关闭；结果复用 official 的 testResultDTO，仅 ip/port/speed
//     有意义。
//   - nsb/ 处理器（nsb/start），见 nsb_handlers.go：局部 config 覆盖合并后异步
//     加载输入、解析域名并启动 mode=nsb 任务；nsb/progress|result|complete 由任务
//     控制器按 mode 广播。读循环内只做 decode/merge/validate 与廉价 busy 判定，
//     下载/DNS 在连接级 ctx 派生的超时 goroutine 中完成，避免阻塞其它上行消息。
//   - reallink/ 处理器（reallink/start），见 reallink_handlers.go：复验目标取共享
//     nsbState 的最近一次成功非标结果（负载不含 targets），成功后用保留项
//     （reallink.Result.Kept）整体替换该状态与最近非标 CSV；reallink/result 在成功
//     路径经异步队列逐条下发（先于 CSV 事件），reallink/progress|complete 由任务
//     控制器按 mode=reallink 广播；取消不更新状态/CSV。
//   - compact/ 处理器（compact/start），见 compact_handlers.go：按官方 IPv4 源精简
//     /24 地址库（可选 config 负载被忽略），compact/hit 复用 ScanResult DTO 下发，
//     compact/progress|complete 由任务控制器按 mode=compact 广播；成功且有命中时
//     原子覆盖 ips-v4.txt，零命中/取消/写盘失败均保留原库，完成后不自动上传。
//   - 最近结果 CSV 状态（result_store.go）：实例级 resultStore 保存官方/非标最近
//     一次成功结果与 artifact；采集/测速完成后在任务体内、drain 之后广播
//     nsb/csv_header|nsb/csv_complete——**这两个事件为官方/非标通用**，不新增消息
//     类型。写盘在锁外完成、成功后才锁内替换 artifact；写方由全局单任务串行化，
//     当前不支持并发写（详见类型注释）。
//   - 上次结果查询（last_result_handlers.go、last_result_disk.go）：result/last_query
//     按模式返回 result/last。内存优先（resultStore 快照），仅当该模式内存结果为空时
//     按配置 output.export.file 的落盘命名从磁盘 CSV 回退（官方 scan/test、非标 nsb），
//     只读文件、不合并内存；仅表头/坏文件/无有效行视为不可用且省略 CSV。
//   - 远端上传（remote_handlers.go）：remote/github 与 remote/edgetunnel 读取快速
//     上传文件或最近 CSV，在独立 goroutine 中用脱离连接的 2 分钟超时执行；CAS
//     （uploading）防并发、recover 兜底 panic、错误文本经 sanitizeLogField 脱敏后
//     只写服务端日志，客户端只收到固定文案。
//   - 版本检查（system_handlers.go）：system/version_check 经实例级 atomic.Bool
//     单飞，在连接 ctx 派生的 10s 超时 goroutine 中经管理面代理调用
//     remote.CheckLatest，回发同 id 的 system/version；忙时同步回固定
//     system/error。不阻塞连接读循环，失败仅写脱敏日志并回固定文案，panic 由
//     recover 兜底。
//   - nsb 输入加载（混合文本、服务端文件、网络 URL 的识别/清洗/去重/限额），见
//     nsb_input.go：去 BOM、统一换行、全角分隔与行首注释、CIDR 跳过、8 MiB 上限、
//     URL userinfo 脱敏、普通文件校验。
//
// 依赖方向：本包属于接入层，除标准库与 WebSocket 库外，**允许依赖业务层与
// 同层**（task/scan/speed/export/remote/reallink/config/netx/geo/model/proxycfg；
// proxycfg 为接入层管理面代理持有器，属同层依赖）；业务层禁止反向依赖本包。
// M5b 的处理器实现可位于本包，由 cmd/cfdata 仅做装配注册。
//
// config 处理器通过构造注入的 *config.Store 读写配置：Store 负责并发安全与
// 原子落盘，处理器只做协议编解码与面向用户的回执；失败细节仅写日志，
// 不把内部错误（路径、令牌等）回写给客户端。
//
// 并发约定：Server 与 Registry 可安全并发使用；Client 的 Send 由内部锁
// 串行化写操作；Handler 可能被多个连接并发调用，需自行保证状态安全。
// TaskController 的 Start/Stop/Snapshot 与 Observer 回调可并发，会话读取/替换
// 均在控制器锁内完成（锁序 TaskController.mu → Session.mu），Observer 回调与
// 广播全程不获取控制器锁。TaskController/LogHub 的广播同步执行并受
// broadcastTimeout（3s）预算约束，慢客户端仍由连接写超时断开。LogHub 无包级
// 可变状态，生产者只应传入已脱敏文本（令牌、代理 userinfo、绝对路径等不得写入
// system/log）；panic 原文只经注入 logf 脱敏后写服务端日志。
//
// M5c→M5d-1 不变量：task.Session.Update(fn) 的 fn 在 Session 锁内执行，禁止在 fn
// 内回调**会获取控制器锁**的 TaskController 方法（Start/Stop/Snapshot/AnyRunning
// 等，会形成 Session→Controller 反向锁序）；无锁的 broadcast helper 属例外，
// official 任务体经实例级异步广播队列（broadcast_queue.go）在扫描锁外调用
// ctrl.broadcast。队列语义：进度可丢（非阻塞、队列满即丢弃，由后续/最终快照纠正），
// 结果不可丢（阻塞入队，极端慢客户端下有界背压）；正常 stop 以 FIFO drain 哨兵
// 保证结果先于 complete，取消立即退出；stop 后迟到入队安全 no-op/丢弃且不 panic。
// 库层保留后台任务能力但当前接入层未接线（若未来接入须遵守同一约束）；v2 接入层
// 有意不启用后台任务/断连取消（EnableBackground/ShouldCancelOnDisconnect/
// CurrentBackground 未接线），所有任务使用脱离连接的父 ctx，断线/刷新继续、重连由
// task/query 恢复。
package ws
