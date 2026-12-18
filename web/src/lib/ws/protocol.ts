/*
 * WebSocket 协议 v2 契约（前端权威定义）。
 *
 * 统一信封：{ v: 2, type, id?, data }。
 * 上行请求用 id 关联响应，下行事件 id 为空；本文件即当前消息表（与后端
 * `internal/transport/ws` 对齐）。
 * 所有字段与本仓库后端结构（config.File / task.Snapshot / model.*）保持一致。
 */

/** 协议版本，固定为 2。 */
export const PROTOCOL_VERSION = 2 as const

/** 协议版本类型。 */
export type ProtocolVersion = typeof PROTOCOL_VERSION

/** 统一信封；data 的具体类型由消息类型决定。 */
export interface Envelope<T = unknown> {
  v: ProtocolVersion
  type: string
  id?: string
  data: T
}

/** 上行请求信封：必须携带关联 id。 */
export interface RequestEnvelope<T = unknown> extends Envelope<T> {
  id: string
}

/** 下行事件信封：id 通常为空。 */
export interface EventEnvelope<T = unknown> extends Envelope<T> {
  id?: string
}

/* ---------------------------------------------------------------- 公共结构 */

/** 任务进度快照，字段/JSON 与 internal/task/snapshot.go 逐字一致。 */
export interface TaskSnapshot {
  label: string
  mode: string
  phase: string
  message: string
  current: number
  total: number
  percent: number
  resultCount: number
  speedCount: number
  scanTotal: number
  scanSuccess: number
  scanFailed: number
  speedTotal: number
  speedSuccess: number
  speedFailed: number
  speedQualified: number
  /** 测速是否因连续 429 速率限制提前停止；非限流任务省略。 */
  rateLimited?: boolean
  testCount: number
  dcCount: number
  dcInfo?: string
  running: boolean
  startedAt: string
  updatedAt: string
  params?: Record<string, unknown>
}

/** 测速配置分节，对应 config.Speed。 */
export interface SpeedConfig {
  url: string
  threads: number
  minMB: number
  limit: number
}

/** 导出配置分节，对应 config.Export。 */
export interface ExportConfig {
  file: string
  format: string
  fields: string
  custom: string
  ipType: string
  qualified: string
  v6Bracket: boolean
  separator: string
  startRow: number
  endRow: number
  /** 延迟数值过滤上限（ms）；null/0 关闭，>0 保留延迟 < X 的行。 */
  latencyMax: number | null
  /** 丢包率数值过滤上限（%）；null 关闭，0 仅保留 0%，>0 保留 <= X% 的行。 */
  lossMax: number | null
  /** 网速数值过滤下限（MB/s）；null/0 关闭，>0 保留网速 > X 的行。 */
  speedMin: number | null
}

/** GitHub 上传配置分节，对应 config.GitHub。 */
export interface GitHubConfig {
  enabled: boolean
  repo: string
  branch: string
  path: string
  message: string
  token: string
  tokenFile: string
  upload: string
}

/** EdgeTunnel 上传配置分节，对应 config.EdgeTunnel。 */
export interface EdgeTunnelConfig {
  enabled: boolean
  host: string
  password: string
  mode: string
}

/** 配置文件根结构，字段/JSON 与 internal/config/types.go 的 File 逐字一致。 */
export interface ConfigFile {
  schema: number
  mode: string
  cli: boolean
  scan: {
    mode: string
  }
  official: {
    ipType: number
    threads: number
    port: number
    delay: number
    dc: string
    speed: SpeedConfig
  }
  nsb: {
    file: string
    sourceURL: string
    /** 混合输入文本；每行一个目标、网络 URL 或服务端文件路径。 */
    mixed: string
    fallbackPort: number
    threads: number
    delay: number
    dc: string
    tls: boolean
    compact: boolean
    relink: boolean
    relinkHost: string
    resultLimit: number
    speed: SpeedConfig
  }
  compact: {
    enabled: boolean
  }
  runtime: {
    debug: string
    progress: boolean
    noColor: boolean
    skipGeo: boolean
  }
  output: {
    export: ExportConfig
    github: GitHubConfig
    edgeTunnel: EdgeTunnelConfig
  }
  network: {
    dns: string
    dnsForced: boolean
    proxy: string
  }
}

/** 官方扫描结果；延迟以展示字符串下发。 */
export interface ScanResult {
  ip: string
  port: number
  dc: string
  dcCountry: string
  region: string
  city: string
  latencyStr: string
}

/** 官方详细测试结果；延迟/速度以展示字符串下发。 */
export interface TestResult {
  ip: string
  port: number
  dc: string
  dcCountry: string
  region: string
  city: string
  minLatency: string
  maxLatency: string
  avgLatency: string
  lossRate: number
  speed: string
}

/** 非标结果，字段/JSON 与 model.NSBScanMessage 一致。 */
export interface NSBResult {
  ip: string
  originalInput?: string
  port: string
  tls?: string
  dc?: string
  loc?: string
  region?: string
  city?: string
  latency?: string
  lossRate?: string
  speed?: string
  speedQualified?: boolean
  outboundIP?: string
  ipType?: string
  asnNumber?: string
  asnOrg?: string
  visitScheme?: string
  tlsVersion?: string
  sni?: string
  httpVersion?: string
  warp?: string
  gateway?: string
  rbi?: string
  kex?: string
  timestamp?: string
}

/** 日志等级。 */
export type LogLevel = 'debug' | 'info' | 'warn' | 'error'

/** 单条运行日志。 */
export interface LogEntry {
  time: string
  level: LogLevel
  scope?: string
  message: string
}

/** 任务结束原因。 */
export type TaskOutcome = 'complete' | 'stopped' | 'panic'

/** 任务结束负载。 */
export interface TaskEndedPayload {
  outcome: TaskOutcome
  snapshot: TaskSnapshot
  /** 测速因连续 429 提前停止时由后端从最终快照回填；其余情况省略。 */
  rateLimited?: boolean
  error?: string
}

/** CSV 表头消息负载，对应 model.CSVHeaderPayload。 */
export interface CSVHeaderPayload {
  headers: string[]
  rows: string[][]
  file: string
}

/** CSV 完成消息负载，对应 model.CSVCompletePayload。 */
export interface CSVCompletePayload {
  headers: string[]
  rows: string[][]
  file: string
  status: string
  message: string
  qualifiedCount: number
}

/** 重置配置结果，对应 model.ResetConfigResult。 */
export interface ResetConfigResult {
  success: boolean
  /** 是否同时写入磁盘；false 表示仅内存生效，重启后回退磁盘旧配置。 */
  persisted?: boolean
  deleted: string[]
  missing: string[]
  failed: string[]
  reminder: string
}

/** 清理本地缓存结果，对应 model.CacheClearResult。 */
export interface CacheClearResult {
  success: boolean
  deleted: string[]
  missing: string[]
  failed: string[]
  reminder: string
}

/**
 * result/last 下行负载：某模式（官方/非标）上次结果。
 *
 * 数据源为后端内存优先、磁盘 CSV 回退：仅当该模式内存结果为空时，后端按配置
 * `output.export.file` 的落盘命名读取磁盘结果。`available=false` 表示内存与磁盘
 * 均无可用结果。官方模式填 `scans`/`tests`/`testMode` 与两套原始 CSV
 * （`scanCsv`/`testCsv`）；非标模式填 `nsb` 与单套 `csv`。各 CSV 仅在有数据行时
 * 携带，未用字段省略。
 */
export interface LastResultPayload {
  mode: 'official' | 'nsb'
  available: boolean
  /** 非标单套 CSV；官方模式不再使用。 */
  csv?: CSVCompletePayload
  /** 官方扫描原始 CSV（<file>-scan.csv）。 */
  scanCsv?: CSVCompletePayload
  /** 官方详细测试原始 CSV（<file>-test.csv）。 */
  testCsv?: CSVCompletePayload
  scanMode?: string
  testMode?: string
  scans?: ScanResult[]
  tests?: TestResult[]
  nsb?: NSBResult[]
}

/* ------------------------------------------------------------ 各消息负载 */

/** system/error 下行负载。 */
export interface SystemErrorPayload {
  message: string
  code?: string
}

/** system/version 下行负载。 */
export interface VersionInfoPayload {
  current: string
  latest: string
  hasUpdate: boolean
  url?: string
}

/**
 * system/log_download_result 预检负载。
 *
 * WS 只返回可用性与文件大小，不传输日志内容；实际字节由受认证的
 * `GET /logs/debug` 流式下载。`available=true` 时 `size` 为预检时的字节数。
 */
export interface LogDownloadResultPayload {
  available: boolean
  size: number
}

/** system/proxy_country 请求/下行负载。 */
export interface ProxyCountryPayload {
  /** CF trace 的 loc 标签；跳过检测时为 SKIPPED。 */
  cfCountry: string
  /** 是否应提示当前可能处于代理/VPN 环境。 */
  proxyWarning: boolean
  /** 检测是否成功；跳过检测时省略。 */
  geoCheckOK?: boolean
  /** 本次是否按 runtime.skipGeo 跳过检测。 */
  skipGeoCheck?: boolean
}

/** 任务进度下行负载。 */
export interface TaskProgressPayload {
  snapshot: TaskSnapshot
}

/** config 相关下行负载。 */
export interface ConfigDataPayload {
  config: ConfigFile
  /** 调试日志文件实际路径（非敏感运行信息）；旧服务端可能省略。 */
  debugLogPath?: string
}

/** config/saved 下行负载。 */
export interface ConfigSavedPayload {
  success: boolean
  message?: string
  /** 是否同时写入磁盘；success=true 且 persisted=false 表示仅内存生效。 */
  persisted?: boolean
}

/** official/result 下行负载。 */
export interface ScanResultPayload {
  result: ScanResult
}

/** official/test_result 与 speed/result 下行负载。 */
export interface TestResultPayload {
  result: TestResult
}

/** nsb/reallink 结果下行负载。 */
export interface NSBResultPayload {
  result: NSBResult
}

/**
 * nsb/start_failed 下行负载：启动前失败的固定安全提示。
 *
 * 仅覆盖解码/校验/忙碌/加载/解析等启动前失败，由后端以固定中文文案广播；
 * 前端据此复位 NSB 开始按钮 pending 并提示，不得回显原始错误/路径/凭据。
 */
export interface NSBStartFailedPayload {
  message: string
}

/** speed/url_status 下行负载。 */
/** speed/url_status 单个测速地址的可用性状态。 */
export interface SpeedURLStatusEntry {
  /** 测速地址原文。 */
  url: string
  /** 展示标签：CF/内置/自定义。 */
  label: string
  /** 是否可用；`tested=false` 时恒为 false。 */
  available: boolean
  /** 是否已完成探测。 */
  tested: boolean
}

/** speed/url_status 下行负载：连接后两阶段主动下发的可用性快照。 */
export interface SpeedURLStatusPayload {
  /** 内置源是否已完成至少一轮探测。 */
  ready: boolean
  /** 内置源与自定义地址的状态列表。 */
  urls: SpeedURLStatusEntry[]
}

/** speed/start 上行负载。 */
export interface SpeedStartPayload {
  ip: string
  port: number
  url?: string
  /** 配置分节选择：official（缺省）或 nsb。 */
  mode?: 'official' | 'nsb'
  /** 可选 TLS 覆盖（仅 nsb 生效；未传达时回退配置）。 */
  tls?: boolean
}

/** speed/batch 上行负载。 */
export interface SpeedBatchPayload {
  targets: Array<{ ip: string; port: number }>
  url?: string
  /** 配置分节选择：official（缺省）或 nsb。 */
  mode?: 'official' | 'nsb'
  /** 测速类型：all（一键）、continue（继续）、dc（单数据中心）。 */
  kind?: 'all' | 'continue' | 'dc'
  /** 可选 TLS 覆盖（仅 nsb 生效；未传达时回退配置）。 */
  tls?: boolean
}

/** remote/result 下行负载。 */
export interface RemoteResultPayload {
  target: 'github' | 'edgetunnel'
  success: boolean
  message: string
  url?: string
}

/** task/stop 上行负载。 */
export interface TaskStopPayload {
  silent?: boolean
}

/** task/snapshot 下行负载。 */
export interface TaskSnapshotPayload {
  snapshot: TaskSnapshot
}

/** task/background 下行负载。 */
export interface TaskBackgroundPayload {
  snapshot: TaskSnapshot | null
}

/** proxy/data 下行负载。 */
export interface ProxyDataPayload {
  proxy: string
}

/** proxy/set 上行负载。 */
export interface ProxySetPayload {
  proxy: string
}

/** proxy/saved 下行负载。 */
export interface ProxySavedPayload {
  success: boolean
  message?: string
}

/** 无业务负载的占位类型。 */
export type EmptyPayload = Record<string, never>

/** 任务启动的通用可选覆盖配置。 */
export interface TaskStartPayload {
  config?: Partial<ConfigFile>
}

/**
 * official/test 上行负载：对指定 IP 做详细测试。
 *
 * 未提供 ips 时由服务端使用上一次官方扫描结果（契约见后端 `internal/transport/ws`）。
 * `candidates` 携带前端当前看到的扫描行元数据（dc/dcCountry/region/city/port），
 * 用于后端在实例状态为空（如后端重启、恢复上次结果）时仍能回填数据中心/地区/
 * 国家；服务端按 IP 合并，请求元数据优先于实例内最近扫描。
 */
export interface OfficialTestRequestPayload {
  ips?: string[]
  candidates?: ScanResult[]
  config?: Partial<ConfigFile>
}

/** 远程上传的通用可选覆盖配置。 */
export interface RemoteUploadPayload {
  config?: Partial<ConfigFile>
  /**
   * 前端按弹窗筛选/格式生成的最终上传正文。
   *
   * 非空时后端原样上传。字段缺省表示“未提供”，后端回退既有内容来源链；显式提供
   * 但为空/全空白表示“无匹配内容”，后端返回固定错误而不再静默回退。
   */
  content?: string | null
}

/* ------------------------------------------------------ 下行事件类型映射 */

/** 下行事件 type → data 负载。 */
export interface ServerEventPayloadMap {
  'system/log': LogEntry
  'system/error': SystemErrorPayload
  'system/version': VersionInfoPayload
  'system/log_download_result': LogDownloadResultPayload
  'system/proxy_country': ProxyCountryPayload
  'config/data': ConfigDataPayload
  'config/saved': ConfigSavedPayload
  'config/reset_result': ResetConfigResult
  'config/init': ConfigDataPayload
  'cache/clear_result': CacheClearResult
  'official/progress': TaskProgressPayload
  'official/result': ScanResultPayload
  'official/test_result': TestResultPayload
  'official/complete': TaskEndedPayload
  'nsb/progress': TaskProgressPayload
  'nsb/result': NSBResultPayload
  'nsb/start_failed': NSBStartFailedPayload
  'nsb/csv_header': CSVHeaderPayload
  'nsb/csv_complete': CSVCompletePayload
  'nsb/complete': TaskEndedPayload
  'compact/progress': TaskProgressPayload
  'compact/hit': ScanResultPayload
  'compact/complete': TaskEndedPayload
  'reallink/progress': TaskProgressPayload
  'reallink/result': NSBResultPayload
  'reallink/complete': TaskEndedPayload
  'speed/url_status': SpeedURLStatusPayload
  'speed/progress': TaskProgressPayload
  'speed/result': TestResultPayload
  'speed/complete': TaskEndedPayload
  'remote/result': RemoteResultPayload
  'task/snapshot': TaskSnapshotPayload
  'task/ended': TaskEndedPayload
  'task/background': TaskBackgroundPayload
  'proxy/data': ProxyDataPayload
  'proxy/saved': ProxySavedPayload
  'result/last': LastResultPayload
}

/** 下行事件类型联合。 */
export type ServerEventType = keyof ServerEventPayloadMap

/* ------------------------------------------------------ 上行请求类型映射 */

/** 上行请求 type → data 负载。 */
export interface ClientRequestPayloadMap {
  'system/version_check': EmptyPayload
  'system/log_download': EmptyPayload
  'system/proxy_country': EmptyPayload
  'config/get': EmptyPayload
  'config/save': { config: ConfigFile }
  'config/reset': EmptyPayload
  'cache/clear': EmptyPayload
  'official/start': TaskStartPayload
  'official/test': OfficialTestRequestPayload
  'nsb/start': TaskStartPayload
  'compact/start': TaskStartPayload
  'reallink/start': TaskStartPayload
  'speed/start': SpeedStartPayload
  'speed/batch': SpeedBatchPayload
  'remote/github': RemoteUploadPayload
  'remote/edgetunnel': RemoteUploadPayload
  'task/stop': TaskStopPayload
  'task/query': EmptyPayload
  'proxy/get': EmptyPayload
  'proxy/set': ProxySetPayload
  'result/last_query': { mode: 'official' | 'nsb' }
}

/** 上行请求类型联合。 */
export type ClientRequestType = keyof ClientRequestPayloadMap

/* ------------------------------------------------------------ 运行时校验 */

/** 判断任意值是否为合法 v2 信封（v===2、type 字符串、id 可选为字符串）。 */
export function isEnvelope(value: unknown): value is Envelope {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false
  }
  const record = value as Record<string, unknown>
  if (record.v !== PROTOCOL_VERSION || typeof record.type !== 'string') {
    return false
  }
  if (record.id !== undefined && typeof record.id !== 'string') {
    return false
  }
  return true
}

/**
 * 解析入站数据为信封。
 *
 * 接受字符串（JSON）或已解析对象；失败返回 null，由调用方决定如何处理。
 */
export function parseEnvelope(raw: unknown): Envelope | null {
  let value = raw
  if (typeof raw === 'string') {
    try {
      value = JSON.parse(raw)
    } catch {
      return null
    }
  }
  return isEnvelope(value) ? value : null
}
