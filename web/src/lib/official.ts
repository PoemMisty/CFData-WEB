/*
 * 官方优选页纯逻辑与类型。
 *
 * 仅包含表单映射/校验、展示解析、排序/合并/过滤等无副作用的纯函数，便于单元测试。
 * 协议字段严格复用 lib/ws/protocol.ts，不新增消息或字段。
 */

import type { ConfigFile, ScanResult, SpeedConfig, TestResult } from './ws/protocol'
import { roundHalfEven } from './export'

/**
 * 官方测试端口集合（v1 兼容的 13 个端口）。
 *
 * 镜像 `internal/config/official_ports.go` 的单一来源：HTTPS 在前、HTTP 在后；
 * 仅约束官方配置/选择/扫描/详情测试入口，不用于过滤历史结果表格的测速目标。
 */
export const OFFICIAL_HTTPS_PORTS: readonly number[] = [443, 2053, 2083, 2087, 2096, 8443]
/** 官方允许的 HTTP 端口。 */
export const OFFICIAL_HTTP_PORTS: readonly number[] = [80, 8080, 8880, 2052, 2082, 2086, 2095]
/** 全部官方允许端口（HTTPS 在前、HTTP 在后）。 */
export const OFFICIAL_PORTS: readonly number[] = [...OFFICIAL_HTTPS_PORTS, ...OFFICIAL_HTTP_PORTS]

/** 判断端口是否属于官方允许的 13 个端口。 */
export function isOfficialPort(port: number): boolean {
  return Number.isInteger(port) && OFFICIAL_PORTS.includes(port)
}

/** 官方端口非法时的统一文案（与配置校验共用）。 */
export function officialPortError(port: unknown): string {
  return `官方端口仅支持 ${OFFICIAL_PORTS.join('、')}，实际为 ${String(port)}`
}

/**
 * 构造测试端口下拉选项（HTTPS/HTTP 标注与默认值）。
 *
 * 选项值与 `official.port` 数值字符串一致；443 标注“默认”，其余标注协议族，
 * 供官方页与设置页共用，避免两处顺序漂移。
 */
export function officialPortOptions(): Array<{ value: string; label: string }> {
  const toOption = (port: number, scheme: string) => ({
    value: String(port),
    label: port === 443 ? `${port} (${scheme}，默认)` : `${port} (${scheme})`,
  })
  return [
    ...OFFICIAL_HTTPS_PORTS.map((port) => toOption(port, 'HTTPS')),
    ...OFFICIAL_HTTP_PORTS.map((port) => toOption(port, 'HTTP')),
  ]
}

/**
 * 官方端口不匹配下拉选项时的兜底展示文案。
 *
 * 用于官方页/设置页 `UiSelect` 的 `fallbackLabel`：保留后端持久化的非法或历史
 * 端口原值，同时让用户看到“不支持的端口 1234”而非空白或首项。
 */
export function officialPortFallbackLabel(value: string): string {
  return `不支持的端口 ${value}`
}

/** 官方页内联参数表单；数值字段允许 null 以区分“空”与 0。 */
export interface OfficialForm {
  ipType: number | null
  threads: number | null
  port: number | null
  delay: number | null
  scanMode: string
  speedUrl: string
  speedThreads: number | null
  speedMinMB: number | null
  speedLimit: number | null
}

/** 通过校验的官方表单：数值字段保证为非 null。 */
export interface OfficialFormValid {
  ipType: number
  threads: number
  port: number
  delay: number
  scanMode: string
  speedUrl: string
  speedThreads: number
  speedMinMB: number
  speedLimit: number
}

/** 官方参数错误键（点路径）。 */
export type OfficialFieldPath =
  | 'official.ipType'
  | 'official.threads'
  | 'official.port'
  | 'official.delay'
  | 'scan.mode'
  | 'official.speed.threads'
  | 'official.speed.minMB'
  | 'official.speed.limit'

/** 官方参数错误映射。 */
export type OfficialFormErrors = Partial<Record<OfficialFieldPath, string>>

/** 官方参数校验结果；value 非空表示可上报。 */
export interface OfficialValidation {
  errors: OfficialFormErrors
  firstErrorKey: OfficialFieldPath | null
  value: OfficialFormValid | null
}

/** 按数据中心聚合后的扫描汇总行。 */
export interface DataCenterSummary {
  /** 归一化数据中心三字码（trim + 大写）；空串表示未知。 */
  dc: string
  /** 该组首个非空国家/地区代码。 */
  dcCountry: string
  /** 该组首个非空城市。 */
  city: string
  /** 唯一 IP 数量。 */
  ipCount: number
  /** 该组最小延迟（毫秒）；无可解析延迟时为 null。 */
  minLatencyMs: number | null
  /** 最小延迟对应的展示原文；无可解析延迟时为 '-'。 */
  minLatencyStr: string
  /** 唯一 IP，保留首次出现顺序。 */
  ips: string[]
}

/**
 * 默认官方参数，对齐 internal/config/defaults.go：
 * official 100/443/500、speed minMB 0.1/limit 5/url auto/threads 0，scan.mode tcping。
 */
export const DEFAULT_OFFICIAL_FORM: OfficialForm = {
  ipType: 4,
  threads: 100,
  port: 443,
  delay: 500,
  scanMode: 'tcping',
  speedUrl: 'auto',
  speedThreads: 0,
  speedMinMB: 0.1,
  speedLimit: 5,
}

/** 测速合格状态；与 internal/speed.SpeedStatus 语义一致。 */
export type QualityStatus = 'untested' | 'qualified' | 'unqualified'

/** 测试结果表过滤条件。 */
export type TestFilter = 'all' | QualityStatus

/** 合格状态到徽标语气与中文文案的映射。 */
export const QUALITY_STATUS_META: Record<
  QualityStatus,
  { tone: 'success' | 'danger' | 'neutral'; text: string }
> = {
  qualified: { tone: 'success', text: '合格' },
  unqualified: { tone: 'danger', text: '不合格' },
  untested: { tone: 'neutral', text: '未测速' },
}

/** 测速展示文本；空值统一显示“未测速”。 */
export function speedDisplay(text: string | null | undefined): string {
  const value = String(text ?? '').trim()
  return value === '' ? '未测速' : value
}

/** 丢包率按 0–1 比例换算为百分比文本；非有限值显示短横线，舍入与 Go `%.0f` 一致。 */
export function lossRateText(value: number): string {
  if (!Number.isFinite(value)) {
    return '-'
  }
  return `${roundHalfEven(value * 100)}%`
}

/** 从完整配置读取官方页表单；缺失时回退默认值。 */
export function formFromConfig(config: ConfigFile | null | undefined): OfficialForm {
  if (!config) {
    return { ...DEFAULT_OFFICIAL_FORM }
  }
  const official = config.official
  const speed: SpeedConfig | undefined = official?.speed
  return {
    ipType: official?.ipType ?? DEFAULT_OFFICIAL_FORM.ipType,
    threads: official?.threads ?? DEFAULT_OFFICIAL_FORM.threads,
    port: official?.port ?? DEFAULT_OFFICIAL_FORM.port,
    delay: official?.delay ?? DEFAULT_OFFICIAL_FORM.delay,
    scanMode: config.scan?.mode ?? DEFAULT_OFFICIAL_FORM.scanMode,
    speedUrl: speed?.url ?? DEFAULT_OFFICIAL_FORM.speedUrl,
    speedThreads: speed?.threads ?? DEFAULT_OFFICIAL_FORM.speedThreads,
    speedMinMB: speed?.minMB ?? DEFAULT_OFFICIAL_FORM.speedMinMB,
    speedLimit: speed?.limit ?? DEFAULT_OFFICIAL_FORM.speedLimit,
  }
}

/**
 * 校验官方表单，规则对齐 internal/config/validate.go。
 *
 * 空值不静默转 0；整数字段要求安全整数（不超出 JS/Go 表示范围）；返回全部点路径
 * 错误与首个错误键，供页面定位/聚焦。
 */
export function validateOfficialForm(form: OfficialForm): OfficialValidation {
  const errors: OfficialFormErrors = {}
  if (form.ipType !== 4 && form.ipType !== 6) {
    errors['official.ipType'] = '请选择 IPv4 或 IPv6'
  }
  if (!isInteger(form.threads) || form.threads <= 0) {
    errors['official.threads'] = '扫描并发必须为正整数'
  }
  if (!isInteger(form.port) || !isOfficialPort(form.port)) {
    errors['official.port'] = officialPortError(form.port)
  }
  if (!isInteger(form.delay) || form.delay < 0) {
    errors['official.delay'] = '延迟阈值必须为非负整数'
  }
  if (form.scanMode !== 'tcping' && form.scanMode !== 'httping') {
    errors['scan.mode'] = '扫描方式必须为 tcping 或 httping'
  }
  if (!isInteger(form.speedThreads) || form.speedThreads < 0) {
    errors['official.speed.threads'] = '测速并发必须为非负整数'
  }
  if (!isFiniteNumber(form.speedMinMB) || form.speedMinMB < 0) {
    errors['official.speed.minMB'] = '测速阈值必须为非负数'
  }
  if (!isInteger(form.speedLimit) || form.speedLimit < 0) {
    errors['official.speed.limit'] = '测速结果上限必须为非负整数'
  }
  const firstErrorKey = (Object.keys(errors) as OfficialFieldPath[])[0] ?? null
  if (firstErrorKey) {
    return { errors, firstErrorKey, value: null }
  }
  return { errors, firstErrorKey: null, value: toValidForm(form) }
}

/**
 * 构造 official/start、official/test 的配置覆盖。
 *
 * 只上报 scan 与完整 official 子对象，不携带 output/network/密钥等无关分节；
 * official.speed 必须完整，避免后端按零值覆盖已保存配置。
 *
 * `official.dc` 显式写空串：网页改为按 DC 汇总列表用显式 `ips` 测试，
 * 不再依赖全局 DC 过滤；保留该字段以兼容后端 `ConfigFile` 契约。
 */
export function buildOfficialOverride(form: OfficialFormValid): Partial<ConfigFile> {
  return {
    scan: { mode: form.scanMode },
    official: {
      ipType: form.ipType,
      threads: form.threads,
      port: form.port,
      delay: form.delay,
      dc: '',
      speed: {
        url: form.speedUrl,
        threads: form.speedThreads,
        minMB: form.speedMinMB,
        limit: form.speedLimit,
      },
    },
  }
}

/** 解析展示延迟文本（如 "123ms"）为毫秒；无法解析返回 null。 */
export function parseLatencyMs(text: string | null | undefined): number | null {
  const value = String(text ?? '').trim()
  const match = value.match(/^([0-9]+(?:\.[0-9]+)?)\s*(?:ms|毫秒)?$/i)
  if (!match) {
    return null
  }
  const parsed = Number.parseFloat(match[1])
  return Number.isFinite(parsed) ? parsed : null
}

/** 解析测速展示文本（如 "12.34MB/s"）为 MB/s；不含单位或非法返回 null。 */
export function parseSpeedMB(text: string | null | undefined): number | null {
  const value = String(text ?? '').trim()
  const match = value.match(/([0-9]+(?:\.[0-9]+)?)\s*MB\/s/i)
  if (!match) {
    return null
  }
  const parsed = Number.parseFloat(match[1])
  return Number.isFinite(parsed) ? parsed : null
}

/**
 * 判定测速合格状态。
 *
 * 空/“-”/“未测速”视为未测速；文本含 MB/s 且数值 >= 阈值视为合格，其余不合格。
 * minMB<=0 按 0.1 处理，与导出层（internal/export）保持一致。
 */
export function qualifiedStatus(speedText: string | null | undefined, minMB: number): QualityStatus {
  const text = String(speedText ?? '').trim()
  if (text === '' || text === '-' || text === '未测速') {
    return 'untested'
  }
  const threshold = minMB > 0 ? minMB : 0.1
  const value = parseSpeedMB(text)
  return value !== null && value >= threshold ? 'qualified' : 'unqualified'
}

/** 扫描结果排序：延迟升序，无法解析的排末尾，tiebreak 按 IP。 */
export function sortScanResults(results: readonly ScanResult[]): ScanResult[] {
  return [...results].sort((left, right) =>
    compareLatency(left.latencyStr, right.latencyStr, left.ip, right.ip),
  )
}

/** 测试结果排序：平均延迟升序，无法解析的排末尾，tiebreak 按 IP。 */
export function sortTestResults(results: readonly TestResult[]): TestResult[] {
  return [...results].sort((left, right) =>
    compareLatency(left.avgLatency, right.avgLatency, left.ip, right.ip),
  )
}

/** 提取扫描结果中的唯一 IP，保留首次出现顺序。 */
export function scanIps(results: readonly ScanResult[]): string[] {
  const seen = new Set<string>()
  const ips: string[] = []
  for (const result of results) {
    if (!seen.has(result.ip)) {
      seen.add(result.ip)
      ips.push(result.ip)
    }
  }
  return ips
}

/**
 * 为待测试的 `ips` 构造扫描行元数据，按 ip 顺序去重并保留首个匹配行。
 *
 * 后端 `official/test` 可用它在上次结果恢复/后端重启（实例内扫描状态为空）时
 * 回填 dc/dcCountry/region/city/port，避免详细测试结果丢失数据中心信息。找不到
 * 匹配扫描行的 IP 不补，由后端回退 `{ip, official.port}`；同一 IP 的重复扫描行只
 * 保留首个。返回新数组，不修改入参。
 */
export function scanCandidates(results: readonly ScanResult[], ips: readonly string[]): ScanResult[] {
  const byIp = new Map<string, ScanResult>()
  for (const result of results) {
    if (!byIp.has(result.ip)) {
      byIp.set(result.ip, result)
    }
  }
  const seen = new Set<string>()
  const candidates: ScanResult[] = []
  for (const raw of ips) {
    const ip = raw.trim()
    if (ip === '' || seen.has(ip)) {
      continue
    }
    seen.add(ip)
    const result = byIp.get(ip)
    if (result) {
      candidates.push(result)
    }
  }
  return candidates
}

/** 数据中心归一化键：去除首尾空白并统一大写；空串表示未知。 */
export function dcKey(dc: string): string {
  return String(dc ?? '').trim().toUpperCase()
}

/** 数据中心展示文案：空串显示“未知”，其余原样返回。 */
export function dcLabel(dc: string): string {
  return String(dc ?? '').trim() === '' ? '未知' : dc
}

/** 聚合过程中的可变分组，最终转换为只读的 DataCenterSummary。 */
interface DataCenterGroup {
  dc: string
  dcCountry: string
  city: string
  ips: string[]
  seenIps: Set<string>
  minLatencyMs: number | null
  minLatencyStr: string
}

/**
 * 按数据中心聚合扫描结果。
 *
 * 分组键为 `dcKey(result.dc)`；国家/城市取组内首个非空值，IP 去重保序。
 * 最小延迟取组内可解析延迟的最小值，无可解析值时 `minLatencyMs=null` 且
 * `minLatencyStr='-'`。结果按最小延迟升序、无法解析的排末尾、tiebreak 按 dc。
 */
export function summarizeDataCenters(results: readonly ScanResult[]): DataCenterSummary[] {
  const groups = new Map<string, DataCenterGroup>()
  for (const result of results) {
    const dc = dcKey(result.dc)
    let group = groups.get(dc)
    if (!group) {
      group = {
        dc,
        dcCountry: '',
        city: '',
        ips: [],
        seenIps: new Set<string>(),
        minLatencyMs: null,
        minLatencyStr: '-',
      }
      groups.set(dc, group)
    }
    // 国家/城市只保留首个非空值；空白字符串按空处理。
    const country = String(result.dcCountry ?? '').trim()
    if (country !== '' && group.dcCountry === '') {
      group.dcCountry = country
    }
    const city = String(result.city ?? '').trim()
    if (city !== '' && group.city === '') {
      group.city = city
    }
    if (!group.seenIps.has(result.ip)) {
      group.seenIps.add(result.ip)
      group.ips.push(result.ip)
    }
    const latency = parseLatencyMs(result.latencyStr)
    if (latency !== null && (group.minLatencyMs === null || latency < group.minLatencyMs)) {
      group.minLatencyMs = latency
      group.minLatencyStr = String(result.latencyStr ?? '')
    }
  }
  return Array.from(groups.values(), (group) => ({
    dc: group.dc,
    dcCountry: group.dcCountry,
    city: group.city,
    ipCount: group.ips.length,
    minLatencyMs: group.minLatencyMs,
    minLatencyStr: group.minLatencyStr,
    ips: group.ips,
  })).sort((left, right) => {
    // null 表示无法解析，统一排到末尾。
    if (left.minLatencyMs !== right.minLatencyMs) {
      if (left.minLatencyMs === null) {
        return 1
      }
      if (right.minLatencyMs === null) {
        return -1
      }
      return left.minLatencyMs - right.minLatencyMs
    }
    return left.dc.localeCompare(right.dc)
  })
}

/** 取指定数据中心的扫描 IP（dcKey 匹配、去重保序）。 */
export function scanIpsByDC(results: readonly ScanResult[], dc: string): string[] {
  const target = dcKey(dc)
  const seen = new Set<string>()
  const ips: string[] = []
  for (const result of results) {
    if (dcKey(result.dc) !== target || seen.has(result.ip)) {
      continue
    }
    seen.add(result.ip)
    ips.push(result.ip)
  }
  return ips
}

/** 取指定数据中心的测试结果（dcKey 匹配，保持原顺序）。 */
export function testRowsByDC(rows: readonly TestResult[], dc: string): TestResult[] {
  const target = dcKey(dc)
  return rows.filter((row) => dcKey(row.dc) === target)
}

/** 行唯一键：ip:port，供表格区分同 IP 多端口。 */
export function rowKey(item: { ip: string; port: number }): string {
  return `${item.ip}:${item.port}`
}

/**
 * 为表格行附加稳定 key。
 *
 * 正常情况 key 即 `ip:port`；若出现重复 ip:port（例如测试夹具或后端重发），
 * 追加出现序号避免 Vue duplicate key 告警。返回新数组，不修改入参。
 */
export function withRowKeys<T extends { ip: string; port: number }>(
  rows: readonly T[],
): Array<T & { key: string }> {
  const seen = new Map<string, number>()
  return rows.map((row) => {
    const base = rowKey(row)
    const occurrence = seen.get(base) ?? 0
    seen.set(base, occurrence + 1)
    return { ...row, key: occurrence === 0 ? base : `${base}#${occurrence}` }
  })
}

/**
 * 按 IP/端口把测速结果合并进测试结果（last-wins）。
 *
 * 每条测试行优先取同 ip:port 的最新 speed/result，其次取该 IP 的最新一条；
 * 存在测速结果时即使文本为空也不回退 test_result.speed；没有测速结果才回退。
 * 返回新数组，不修改入参。
 */
export function mergeTestAndSpeed(
  testResults: readonly TestResult[],
  speedResults: readonly TestResult[],
): TestResult[] {
  const latestByIpPort = new Map<string, TestResult>()
  const latestByIp = new Map<string, TestResult>()
  for (const speed of speedResults) {
    latestByIpPort.set(rowKey(speed), speed)
    latestByIp.set(speed.ip, speed)
  }
  return testResults.map((row) => {
    const speed = latestByIpPort.get(rowKey(row)) ?? latestByIp.get(row.ip)
    return speed ? { ...row, speed: speed.speed } : { ...row }
  })
}

/**
 * 过滤测试结果。
 *
 * 只影响展示，不修改数据；minMB 缺省按 0.1 处理，与 qualifiedStatus 一致。
 */
export function filterTestRows(
  rows: readonly TestResult[],
  filter: TestFilter,
  minMB = 0.1,
): TestResult[] {
  if (filter === 'all') {
    return [...rows]
  }
  return rows.filter((row) => qualifiedStatus(row.speed, minMB) === filter)
}

/** 延迟比较：两侧都不可解析时显式按 IP 排序，避免 Infinity-Infinity=NaN 破坏比较。 */
function compareLatency(
  leftText: string | null | undefined,
  rightText: string | null | undefined,
  leftIp: string,
  rightIp: string,
): number {
  const left = latencyValue(leftText)
  const right = latencyValue(rightText)
  if (left !== right) {
    if (!Number.isFinite(left)) {
      return 1
    }
    if (!Number.isFinite(right)) {
      return -1
    }
    return left - right
  }
  return leftIp.localeCompare(rightIp)
}

/** 延迟文本转排序值；无法解析使用 Infinity 排到最后。 */
function latencyValue(text: string | null | undefined): number {
  const value = parseLatencyMs(text)
  return value === null ? Number.POSITIVE_INFINITY : value
}

/**
 * 安全整数判定（含 null/NaN 与超出 ±(2^53−1) 的值）。
 *
 * 用 `Number.isSafeInteger` 而非 `Number.isInteger`：`1e19` 之类虽然有整数值，
 * 但超过 JS 安全整数并可能溢出后端 Go `int64`，必须在 JSON 编码前拒绝。
 */
function isInteger(value: number | null): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value)
}

/** 有限数判定（含 null 与 NaN）。 */
function isFiniteNumber(value: number | null): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

/** 校验通过后收窄为全部非 null 的表单。 */
function toValidForm(form: OfficialForm): OfficialFormValid {
  return {
    ipType: form.ipType as number,
    threads: form.threads as number,
    port: form.port as number,
    delay: form.delay as number,
    scanMode: form.scanMode,
    speedUrl: form.speedUrl,
    speedThreads: form.speedThreads as number,
    speedMinMB: form.speedMinMB as number,
    speedLimit: form.speedLimit as number,
  }
}
