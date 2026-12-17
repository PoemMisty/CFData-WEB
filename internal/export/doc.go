// Package export 负责将官方/非标（NSB）结果导出为 CSV 或 TXT，并写入本地文件。
//
// 职责：
//   - 统一字段模型（Fields）：字段 key 与中文标题集中定义，CSV 表头与 TXT 列顺序
//     共用同一套定义，字段 key 与 v1 保持一致；
//   - 行构建：OfficialRows 对齐 legacy officialResultRows/officialScanRows（region/city
//     与 dc/dcCountry 同源取 scan，仅在无匹配扫描时回退 test），NSBRows 对齐 legacy
//     nsbCSVRow/nsbCSVRows（includeSpeed=false 时 speed 恒 "-"，对应 v1 默认 speedTest=0）；
//   - 筛选（Filter）：依次应用 IP 类型 → 合格 → 延迟 → 丢包 → 网速 → 行区间，语义与
//     legacy applyCLIExportFilters 一致；延迟/网速阈值 nil 或 <=0 关闭，丢包阈值 nil
//     关闭、0 表示仅 0%；任一数值条件启用时，缺失或无法解析该字段的行被丢弃；
//   - 渲染（Format/Render）：字段选择（compact/all/ipport/显式 key）、自定义字段、
//     CSV 转义与 TXT 规则；
//   - 落盘（WriteFile）：UTF-8 BOM 前缀 + 同目录临时文件 rename 原子发布。
//
// v1 契约（完整沿用）：
//   - 字段注册表顺序固定（ipport、ip、port、tls、lossRate、latency、scanMode、speed、
//     outboundIP、ipType、originalInput、dc、dcCountry、loc、region、city、asnNumber、
//     asnOrg、visitScheme、tlsVersion、sni、httpVersion、warp、gateway、rbi、kex、
//     timestamp）；
//   - startRow/endRow 从 1 起且含端点；endRow<=0 或超长视为末尾；
//   - TXT 每行 "ip:port#extra1<sep>extra2"，额外字段仅非空，IPv6 可选方括号；
//   - CSV 表头为中文标题并做标准转义；
//   - 文件以 UTF-8 BOM 前缀写入，Render/Format 返回内容不含 BOM。
//
// 接入约定：接入层未启用测速时向 NSBRows 传 includeSpeed=false（或预置 SpeedText="-",
// 并同样传 false），与 v1 默认 speedTest=0 的导出结果一致。
//
// 与 legacy 的差异（有意）：
//   - 文件写入由 os.Create 改为同目录临时文件 + rename 的原子发布，临时文件先
//     Chmod(0644) 再发布，失败时清理临时文件；
//   - NSB 行没有 dcCountry 数据，该字段留空（IPTestResult 无对应字段）；
//   - NSB compact 字段集沿用 resolveCLIFields（不含 lossRate/scanMode），与 legacy
//     NSB 专用 nsbCSVHeaders compact 不同；all 才接近 CSV 全列。
//
// 本包不依赖 internal/speed，本地实现等效的速度状态判定（untested/qualified/
// unqualified）；不持有全局可变状态，可并发调用。
package export
