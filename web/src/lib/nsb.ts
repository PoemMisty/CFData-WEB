/*
 * 非标优选页纯逻辑与类型。
 *
 * 仅包含表单映射/校验、覆盖构造、过滤/排序/测速合并与表格列映射等无副作用纯函数，
 * 便于单元测试。协议字段严格复用 lib/ws/protocol.ts，不新增消息或字段。
 *
 * 输入三模式互斥：`file` 读取浏览器选中文件、`url` 使用网络 URL、`mixed` 为多行
 * 混合输入（可再附加浏览器文件）。浏览器文件内容统一经本次 `nsb.mixed` 上送，
 * 不写入已保存配置；服务端路径/URL/CIDR 等格式识别与清洗由后端负责。
 */

import type { ConfigFile, NSBResult, TestResult } from './ws/protocol'
import { parseLatencyMs, qualifiedStatus, type QualityStatus } from './official'
import { NSB_UPLOAD_MAX_BYTES } from './nsbFile'

/** 非标输入方式：浏览器文件、网络 URL、混合输入，三者互斥。 */
export type NSBInputMode = 'file' | 'url' | 'mixed'

/** IP 类型过滤。 */
export type NSBIPTypeFilter = 'all' | 'ipv4' | 'ipv6'

/** 合格过滤。 */
export type NSBQualifiedFilter = 'all' | 'qualified' | 'unqualified'

/** 非标页内联参数表单；数值字段允许 null 以区分“空”与 0。 */
export interface NSBForm {
  inputMode: NSBInputMode
  /** 网络 URL（url 模式）。 */
  sourceURL: string
  /** 混合输入文本（mixed 模式）；每行一个目标、URL 或服务端路径。 */
  mixed: string
  /** 浏览器选中文件内容（已去 BOM、统一 LF）；随本次 nsb.mixed 上送，不持久化。 */
  fileText: string
  /** 浏览器选中文件名，仅用于界面展示。 */
  fileName: string
  /**
   * 浏览器文件读取/超限错误；非空时阻止开始（file 与 mixed 模式），避免静默只
   * 用文本而丢弃用户选择但读取失败的文件。
   */
  fileError?: string
  fallbackPort: number | null
  threads: number | null
  delay: number | null
  dc: string
  resultLimit: number | null
  tls: boolean
  /** 仅表格列显示的精简/完整；UI 本地状态，不写入 nsb.compact。 */
  compactTable: boolean
  speedMinMB: number | null
  speedLimit: number | null
  speedThreads: number | null
  speedUrl: string
}

/** 通过校验的非标表单：数值字段保证为非 null。 */
export interface NSBFormValid {
  inputMode: NSBInputMode
  sourceURL: string
  mixed: string
  fileText: string
  fileName: string
  fallbackPort: number
  threads: number
  delay: number
  dc: string
  resultLimit: number
  tls: boolean
  compactTable: boolean
  speedMinMB: number
  speedLimit: number
  speedThreads: number
  speedUrl: string
}

/** 非标参数错误键（点路径）。 */
export type NSBFieldPath =
  | 'nsb.file'
  | 'nsb.sourceURL'
  | 'nsb.mixed'
  | 'nsb.fallbackPort'
  | 'nsb.threads'
  | 'nsb.delay'
  | 'nsb.resultLimit'
  | 'nsb.speed.threads'
  | 'nsb.speed.minMB'
  | 'nsb.speed.limit'

/** 非标参数错误映射。 */
export type NSBFormErrors = Partial<Record<NSBFieldPath, string>>

/** 非标参数校验结果；value 非空表示可上报。 */
export interface NSBValidation {
  errors: NSBFormErrors
  firstErrorKey: NSBFieldPath | null
  value: NSBFormValid | null
}

/** 表格列定义。 */
export interface NSBColumn {
  key: string
  label: string
}

/** 未暴露字段的回退默认值，对齐 internal/config/defaults.go 的 nsb 子节。 */
const DEFAULT_NSB_TRAITS = {
  compact: true,
} as const

/** 链路复验内置探针代号；与 internal/config 的 AutoRelinkHost 一致，写入配置使用该值。 */
export const AUTO_RELINK_HOST = 'auto'

/** 链路复验内置探针实际域名；仅用于界面提示与展示，不写入默认配置。 */
export const DEFAULT_RELINK_HOST = 'probe.609909.xyz'

/** 判定探针域名配置是否表示“内置”：auto、空串或旧字面内置域名（不区分大小写）。 */
export function isBuiltinRelinkHost(host: string): boolean {
  const trimmed = host.trim().toLowerCase()
  return (
    trimmed === '' ||
    trimmed === AUTO_RELINK_HOST ||
    trimmed === DEFAULT_RELINK_HOST.toLowerCase()
  )
}

/**
 * 归一化链路复验配置：启用时把空串/旧字面内置域名/auto 归一为代号 auto。
 *
 * 仅应在保存/持久化边界调用，避免在每个输入事件即时改写用户输入。未启用或自定义
 * 域名时原样返回（保持引用，避免无谓对象重建）；已是规范 auto 时同样保持原引用。
 */
export function normalizeRelinkConfig<T extends { relink: boolean; relinkHost: string }>(
  nsb: T,
): T {
  if (!nsb.relink || !isBuiltinRelinkHost(nsb.relinkHost)) {
    return nsb
  }
  if (nsb.relinkHost === AUTO_RELINK_HOST) {
    return nsb
  }
  return { ...nsb, relinkHost: AUTO_RELINK_HOST }
}

/** 默认非标参数，对齐 internal/config/defaults.go：100/0/0/true/1000，测速 0.1/5/auto/0。 */
export const DEFAULT_NSB_FORM: NSBForm = {
  inputMode: 'url',
  sourceURL: '',
  mixed: '',
  fileText: '',
  fileName: '',
  fallbackPort: 0,
  threads: 100,
  delay: 0,
  dc: '',
  resultLimit: 1000,
  tls: true,
  compactTable: true,
  speedMinMB: 0.1,
  speedLimit: 5,
  speedThreads: 0,
  speedUrl: 'auto',
}

/** 精简表格列：与 v1 NSB 精简视图一致。 */
export const NSB_COMPACT_COLUMNS: NSBColumn[] = [
  { key: 'ip', label: 'IP' },
  { key: 'port', label: '端口' },
  { key: 'tls', label: 'TLS' },
  { key: 'lossRate', label: '丢包率' },
  { key: 'latency', label: '网络延迟' },
  { key: 'speed', label: '下载速度' },
  { key: 'outboundIP', label: '出站IP' },
  { key: 'ipType', label: 'IP类型' },
  { key: 'dc', label: '数据中心' },
  { key: 'loc', label: '源IP位置' },
  { key: 'region', label: '地区' },
  { key: 'city', label: '城市' },
  { key: 'asnNumber', label: 'ASN号码' },
  { key: 'asnOrg', label: 'ASN组织' },
]

/** 完整表格列：在精简列后追加协议完整字段。 */
export const NSB_FULL_COLUMNS: NSBColumn[] = [
  ...NSB_COMPACT_COLUMNS,
  { key: 'visitScheme', label: '访问协议' },
  { key: 'tlsVersion', label: 'TLS版本' },
  { key: 'sni', label: 'SNI' },
  { key: 'httpVersion', label: 'HTTP版本' },
  { key: 'warp', label: 'WARP' },
  { key: 'gateway', label: 'Gateway' },
  { key: 'rbi', label: 'RBI' },
  { key: 'kex', label: '密钥交换' },
  { key: 'timestamp', label: '时间戳' },
]

/** 按精简/完整模式返回表格列。 */
export function nsbColumns(compact: boolean): NSBColumn[] {
  return compact ? NSB_COMPACT_COLUMNS : NSB_FULL_COLUMNS
}

/**
 * 从完整配置读取非标表单；缺失时回退默认值。`compactTable` 始终为 UI 默认。
 *
 * 模式推断优先级固定为：`nsb.mixed` 非空 → mixed；否则 `nsb.sourceURL` 非空 →
 * url；否则 `nsb.file` 非空 → mixed（把服务端路径当作混合输入的一行）；否则 url。
 * 浏览器文件内容不在配置中，回填时 `fileText`/`fileName` 恒为空。
 *
 * 注意：这只是网页表单的回填规则。后端/CLI 启动会把配置中的 `mixed`/`file`/
 * `sourceURL` 三项按“混合→文件→URL”合并；而网页非标页每次启动只使用当前所选
 * 模式，因此 URL 与文件同时存在时网页只回填 URL，`file` 仍保留在配置中但本次不
 * 参与网页启动。
 */
export function formFromConfig(config: ConfigFile | null | undefined): NSBForm {
  const nsb = config?.nsb
  const sourceURL = nsb?.sourceURL ?? DEFAULT_NSB_FORM.sourceURL
  const configuredMixed = nsb?.mixed ?? DEFAULT_NSB_FORM.mixed
  const configuredFile = nsb?.file ?? ''
  let inputMode: NSBInputMode = 'url'
  let mixed = ''
  if (configuredMixed.trim() !== '') {
    inputMode = 'mixed'
    mixed = configuredMixed
  } else if (sourceURL.trim() === '' && configuredFile.trim() !== '') {
    inputMode = 'mixed'
    mixed = configuredFile
  }
  return {
    inputMode,
    sourceURL,
    mixed,
    fileText: '',
    fileName: '',
    fallbackPort: nsb?.fallbackPort ?? DEFAULT_NSB_FORM.fallbackPort,
    threads: nsb?.threads ?? DEFAULT_NSB_FORM.threads,
    delay: nsb?.delay ?? DEFAULT_NSB_FORM.delay,
    dc: nsb?.dc ?? DEFAULT_NSB_FORM.dc,
    resultLimit: nsb?.resultLimit ?? DEFAULT_NSB_FORM.resultLimit,
    tls: nsb?.tls ?? DEFAULT_NSB_FORM.tls,
    compactTable: DEFAULT_NSB_FORM.compactTable,
    speedMinMB: nsb?.speed?.minMB ?? DEFAULT_NSB_FORM.speedMinMB,
    speedLimit: nsb?.speed?.limit ?? DEFAULT_NSB_FORM.speedLimit,
    speedThreads: nsb?.speed?.threads ?? DEFAULT_NSB_FORM.speedThreads,
    speedUrl: nsb?.speed?.url ?? DEFAULT_NSB_FORM.speedUrl,
  }
}

/**
 * 校验非标表单，规则对齐 internal/config/validate.go 与非标输入约束。
 *
 * 三种输入模式分别要求：`file` 必须已读取到非空文件内容、`url` 必须填写 URL、
 * `mixed` 要求文本或附加文件至少一项非空；任一模式下若存在浏览器文件读取/超限
 * 错误（`fileError`）则阻止开始并提示，不静默退化为只用文本。数值字段要求安全
 * 整数。返回全部点路径错误与首个错误键，供页面定位/聚焦。空值不静默转 0。
 *
 * 最终随请求上送的 `nsb.mixed` 文本（`file` 模式为文件内容，`mixed` 模式为手动文本
 * + 换行 + 附加文件合并）按 UTF-8 字节数校验 8 MiB 上限，超限错误键按模式区分：
 * `file` 模式写 `nsb.file`（文件选择器可见/可聚焦），`mixed` 模式写 `nsb.mixed`。
 */
export function validateNSBForm(form: NSBForm): NSBValidation {
  const errors: NSBFormErrors = {}
  const fileError = form.fileError?.trim() ?? ''
  if (form.inputMode === 'file') {
    if (fileError !== '') {
      errors['nsb.file'] = fileError
    } else if (form.fileText.trim() === '') {
      errors['nsb.file'] = '请选择要上传的 IP 列表文件'
    }
  } else if (form.inputMode === 'url') {
    if (form.sourceURL.trim() === '') {
      errors['nsb.sourceURL'] = '请填写网络 URL'
    }
  } else if (fileError !== '') {
    errors['nsb.file'] = fileError
  } else if (form.mixed.trim() === '' && form.fileText.trim() === '') {
    errors['nsb.mixed'] = '请填写混合输入或选择文件'
  }
  // 校验最终随请求上送的 `nsb.mixed` 文本字节数，镜像后端 8 MiB 上限。置于数值校验
  // 之前以保证首错稳定。错误键按模式区分：file 模式下 NsbControls 只渲染文件选择器
  // （data-path="nsb.file"），落到 nsb.mixed 会不可见/无法聚焦，故 file 写 nsb.file。
  if (utf8Bytes(buildMixedText(form)) > NSB_UPLOAD_MAX_BYTES) {
    const key: NSBFieldPath = form.inputMode === 'file' ? 'nsb.file' : 'nsb.mixed'
    errors[key] = `混合输入合计超过 ${NSB_UPLOAD_MAX_BYTES / (1024 * 1024)} MiB 上限`
  }
  if (!isSafeInteger(form.threads) || form.threads <= 0) {
    errors['nsb.threads'] = '扫描并发必须为正整数'
  }
  if (!isSafeInteger(form.fallbackPort) || form.fallbackPort < 0 || form.fallbackPort > 65535) {
    errors['nsb.fallbackPort'] = '缺省端口必须为 0–65535 的整数'
  }
  if (!isSafeInteger(form.delay) || form.delay < 0) {
    errors['nsb.delay'] = '延迟阈值必须为非负整数'
  }
  if (!isSafeInteger(form.resultLimit) || form.resultLimit <= 0) {
    errors['nsb.resultLimit'] = '结果上限必须为正整数'
  }
  if (!isSafeInteger(form.speedThreads) || form.speedThreads < 0) {
    errors['nsb.speed.threads'] = '测速并发必须为非负整数'
  }
  if (!isFiniteNumber(form.speedMinMB) || form.speedMinMB < 0) {
    errors['nsb.speed.minMB'] = '测速阈值必须为非负数'
  }
  if (!isSafeInteger(form.speedLimit) || form.speedLimit < 0) {
    errors['nsb.speed.limit'] = '测速结果上限必须为非负整数'
  }
  const firstErrorKey = (Object.keys(errors) as NSBFieldPath[])[0] ?? null
  if (firstErrorKey) {
    return { errors, firstErrorKey, value: null }
  }
  return { errors, firstErrorKey: null, value: toValidForm(form) }
}

/**
 * 按输入模式计算随请求上送的 `nsb.mixed` 最终文本。
 *
 * `file` 模式只上送浏览器文件内容；`url` 模式不使用 mixed（返回空串）；`mixed`
 * 模式把手动文本置于前、附加文件内容随后，用换行拼接。清洗与去重由后端完成。
 * 校验与上送共用该结果，保证“校验的字节数”与“实际发送的字节数”一致。
 */
function buildMixedText(form: Pick<NSBForm, 'inputMode' | 'mixed' | 'fileText'>): string {
  switch (form.inputMode) {
    case 'file':
      return form.fileText.trim()
    case 'url':
      return ''
    default:
      return [form.mixed.trim(), form.fileText.trim()]
        .filter((part) => part !== '')
        .join('\n')
  }
}

/** nsb/start 配置覆盖：完整 nsb 子集，但裁剪 Web 不消费的 `relink`/`relinkHost`。 */
export type NSBStartOverride = {
  nsb: Omit<ConfigFile['nsb'], 'relink' | 'relinkHost'>
}

/**
 * 构造 nsb/start 的配置覆盖。
 *
 * 仅上报 nsb 子对象（除 `relink`/`relinkHost` 外的完整字段）；未在表单暴露的 `compact`
 * 从当前配置（或默认值）原样带上，避免运行期覆盖用户设置。**不含 `relink`/`relinkHost`**：
 * Web/非标页不自动复验（有意差异，仅 CLI 扫描后自动复验、落盘消费这两个字段），裁剪后
 * 避免镜像死字段误导。不携带 output/network/密钥。
 * `file` 恒为空（浏览器文件内容经 `mixed` 上送），`sourceURL` 仅在 url 模式非空。
 */
export function buildNSBOverride(
  form: NSBFormValid,
  current?: ConfigFile['nsb'] | null,
): NSBStartOverride {
  const traits = current ?? DEFAULT_NSB_TRAITS
  return {
    nsb: {
      file: '',
      sourceURL: form.inputMode === 'url' ? form.sourceURL.trim() : '',
      mixed: buildMixedText(form),
      fallbackPort: form.fallbackPort,
      threads: form.threads,
      delay: form.delay,
      dc: form.dc.trim(),
      tls: form.tls,
      compact: traits.compact ?? DEFAULT_NSB_TRAITS.compact,
      resultLimit: form.resultLimit,
      speed: {
        url: form.speedUrl.trim(),
        threads: form.speedThreads,
        minMB: form.speedMinMB,
        limit: form.speedLimit,
      },
    },
  }
}

/**
 * 构造 reallink/start 的配置覆盖。
 *
 * 链路复验并发由后端固定为 10（不复用 `nsb.threads`，默认 100），因此这里**不再**
 * 把表单 `threads` 当作复验并发覆盖，也不在注释/行为上暗示 Web 可调复验并发；
 * 以已保存的 `nsb` 配置为基底，仅覆盖 UI 可编辑的 `tls`，并把空/旧字面内置域名归一
 * 为代号 `auto`，其余字段（如 `delay`）原样保留。`current` 缺失时返回空覆盖，交由服务端使用
 * Store 配置，避免以不完整的默认值覆盖运行期设置。
 *
 * @param form 当前非标表单；仅读取 `tls`（`threads` 被后端忽略，不参与覆盖）。
 * @param current 已保存的 `nsb` 配置；空时返回 `{}`。
 * @returns 仅含 `nsb` 子对象的局部配置覆盖。
 */
export function buildReallinkOverride(
  form: NSBForm,
  current?: ConfigFile['nsb'] | null,
): Partial<ConfigFile> {
  if (!current) {
    return {}
  }
  // 归一化 relink 空/旧字面内置域名为代号 auto，避免把域名原文或空值直接下发；
  // 保留 current.threads 仅为配置基底完整性，后端固定 10 并忽略该字段。
  const nsb = normalizeRelinkConfig({
    ...current,
    tls: form.tls,
  })
  return { nsb }
}

/** 判定测速文本是否未测速：空、`-`、`未测速` 均视为未测速。 */
export function isUntestedSpeed(text: string | null | undefined): boolean {
  const value = String(text ?? '').trim()
  return value === '' || value === '-' || value === '未测速'
}

/**
 * 非标测速合格状态。
 *
 * 优先采用后端 `speedQualified` 标记；否则按 `minMB` 解析测速文本（`minMB<=0`
 * 按 0.1，与导出层一致）。未测速文本统一返回 untested。
 */
export function nsbSpeedStatus(
  text: string | null | undefined,
  qualified: boolean | undefined,
  minMB: number,
): QualityStatus {
  if (isUntestedSpeed(text)) {
    return 'untested'
  }
  if (typeof qualified === 'boolean') {
    return qualified ? 'qualified' : 'unqualified'
  }
  return qualifiedStatus(text, minMB)
}

/** IP 类型过滤：按 `result.ipType` 精确匹配 IPv4/IPv6。 */
export function ipTypeFilter(row: NSBResult, filter: NSBIPTypeFilter): boolean {
  if (filter === 'all') {
    return true
  }
  return filter === 'ipv4' ? row.ipType === 'IPv4' : row.ipType === 'IPv6'
}

/** 合格过滤：优先 `speedQualified`，否则按阈值计算；仅影响展示。 */
export function qualifiedFilter(
  row: NSBResult,
  filter: NSBQualifiedFilter,
  minMB: number,
): boolean {
  if (filter === 'all') {
    return true
  }
  return nsbSpeedStatus(row.speed, row.speedQualified, minMB) === filter
}

/** 行是否可见：IP 类型与合格过滤同时满足。 */
export function nsbRowVisible(
  row: NSBResult,
  ipType: NSBIPTypeFilter,
  qualified: NSBQualifiedFilter,
  minMB: number,
): boolean {
  return ipTypeFilter(row, ipType) && qualifiedFilter(row, qualified, minMB)
}

/** 非标行排序：延迟升序，无法解析排最后，tiebreak 按 IP。 */
export function sortNSBRows(rows: readonly NSBResult[]): NSBResult[] {
  return [...rows].sort((left, right) => {
    const leftValue = latencyValue(left.latency)
    const rightValue = latencyValue(right.latency)
    if (leftValue !== rightValue) {
      if (!Number.isFinite(leftValue)) {
        return 1
      }
      if (!Number.isFinite(rightValue)) {
        return -1
      }
      return leftValue - rightValue
    }
    return left.ip.localeCompare(right.ip)
  })
}

/**
 * 解析非标端口字符串为 1–65535 的整数；非法返回 null。
 *
 * 仅接受全串纯数字（`^\d+$`），拒绝 `"443abc"`、`"443.5"`、`""` 等含非数字或为空的
 * 输入；再以 `Number` 校验落在安全整数与端口范围内。
 */
export function parseNSBPort(port: string | undefined): number | null {
  const text = String(port ?? '').trim()
  if (!/^\d+$/.test(text)) {
    return null
  }
  const value = Number(text)
  if (!Number.isSafeInteger(value) || value < 1 || value > 65535) {
    return null
  }
  return value
}

/**
 * 从行集合生成测速目标。
 *
 * `all` 取全部有效行（IP 非空且端口合法），`continue` 仅取未测速行；按 `ip:port`
 * 去重并保留首次出现顺序。目标始终基于未过滤的合并行，展示过滤不影响派发。
 */
export function targetsFromRows(
  rows: readonly NSBResult[],
  mode: 'all' | 'continue',
): Array<{ ip: string; port: number }> {
  const seen = new Set<string>()
  const targets: Array<{ ip: string; port: number }> = []
  for (const row of rows) {
    const ip = String(row.ip ?? '').trim()
    const port = parseNSBPort(row.port)
    if (ip === '' || port === null) {
      continue
    }
    if (mode === 'continue' && !isUntestedSpeed(row.speed)) {
      continue
    }
    const key = `${ip}:${port}`
    if (seen.has(key)) {
      continue
    }
    seen.add(key)
    targets.push({ ip, port })
  }
  return targets
}

/**
 * 按 `ip:port` 把测速结果合并进非标行（last-wins）。
 *
 * 端口命中优先，否则回退同 IP 最新一条；命中时用测速结果覆盖 `speed`，并按阈值
 * 重算 `speedQualified`（空速度保留未测速语义）。无测速结果才保留行自带字段。
 * 返回新数组，不修改入参。
 */
export function mergeNSBSpeed(
  rows: readonly NSBResult[],
  speedResults: readonly TestResult[],
  minMB: number,
): NSBResult[] {
  const latestByPort = new Map<string, TestResult>()
  const latestByIP = new Map<string, TestResult>()
  for (const speed of speedResults) {
    latestByPort.set(`${speed.ip}:${speed.port}`, speed)
    latestByIP.set(speed.ip, speed)
  }
  return rows.map((row) => {
    const speed =
      latestByPort.get(`${row.ip}:${String(row.port)}`) ?? latestByIP.get(row.ip)
    if (!speed) {
      return { ...row }
    }
    const status = nsbSpeedStatus(speed.speed, undefined, minMB)
    return {
      ...row,
      speed: speed.speed,
      // 空速度视为未测速：移除旧标记，让过滤回退到文本判定。
      speedQualified: status === 'untested' ? undefined : status === 'qualified',
    }
  })
}

/** 行唯一键：`ip:port`。 */
export function nsbRowKey(row: NSBResult): string {
  return `${row.ip}:${row.port}`
}

/** 为表格行附加唯一 key；重复 `ip:port` 追加序号，避免 Vue duplicate key 告警。 */
export function withNSBRowKeys(rows: readonly NSBResult[]): Array<NSBResult & { key: string }> {
  const seen = new Map<string, number>()
  return rows.map((row) => {
    const base = nsbRowKey(row)
    const occurrence = seen.get(base) ?? 0
    seen.set(base, occurrence + 1)
    return { ...row, key: occurrence === 0 ? base : `${base}#${occurrence}` }
  })
}

/** 单元格展示：空/空白显示短横线。 */
export function cellText(value: unknown): string {
  const text = String(value ?? '').trim()
  return text === '' ? '-' : text
}

/** 延迟文本转排序值；无法解析使用 Infinity 排最后。 */
function latencyValue(text: string | null | undefined): number {
  const value = parseLatencyMs(text)
  return value === null ? Number.POSITIVE_INFINITY : value
}

/** 计算文本的 UTF-8 字节数，用于对齐后端按字节计的 8 MiB 上限。 */
function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length
}

/** 安全整数判定（含 null/NaN 与超出 ±(2^53−1) 的值）。 */
function isSafeInteger(value: number | null): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value)
}

/** 有限数判定（含 null 与 NaN）。 */
function isFiniteNumber(value: number | null): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

/** 校验通过后收窄为全部非 null 的表单。 */
function toValidForm(form: NSBForm): NSBFormValid {
  return {
    inputMode: form.inputMode,
    sourceURL: form.sourceURL,
    mixed: form.mixed,
    fileText: form.fileText,
    fileName: form.fileName,
    fallbackPort: form.fallbackPort as number,
    threads: form.threads as number,
    delay: form.delay as number,
    dc: form.dc,
    resultLimit: form.resultLimit as number,
    tls: form.tls,
    compactTable: form.compactTable,
    speedMinMB: form.speedMinMB as number,
    speedLimit: form.speedLimit as number,
    speedThreads: form.speedThreads as number,
    speedUrl: form.speedUrl,
  }
}
