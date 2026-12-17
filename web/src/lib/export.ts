/*
 * 结果导出纯函数引擎。
 *
 * 忠实镜像 `internal/export`（fields/export/rows）：字段注册表、筛选、TXT/CSV 渲染、
 * 自定义字段、分隔符、行区间与官方/非标行构建。行为对齐优先于简化，便于前端预览、
 * 下载与上传配置与后端 M5 渲染保持一致。
 *
 * 说明：本文件仅供浏览器本地预览/下载使用；上传会同时发送 `output.export` 配置与
 * 前端生成的正文，后端优先原样上传该正文。
 */

import type { ExportConfig, NSBResult, ScanResult, TestResult } from './ws/protocol'

/** 导出字段定义：key 为稳定字段键，label 为 CSV 中文表头。 */
export interface ExportField {
  key: string
  label: string
}

/** 字段注册表，顺序即 CSV 默认列顺序与 all 选项顺序（与 Go 端逐项一致）。 */
export const EXPORT_FIELDS: readonly ExportField[] = [
  { key: 'ipport', label: 'ip:port' },
  { key: 'ip', label: 'IP地址' },
  { key: 'port', label: '端口号' },
  { key: 'tls', label: 'TLS' },
  { key: 'lossRate', label: '丢包率' },
  { key: 'latency', label: '网络延迟' },
  { key: 'scanMode', label: '扫描方式' },
  { key: 'speed', label: '下载速度' },
  { key: 'outboundIP', label: '出站IP' },
  { key: 'ipType', label: 'IP类型' },
  { key: 'originalInput', label: '原始输入' },
  { key: 'dc', label: '数据中心' },
  { key: 'dcCountry', label: '落地区域' },
  { key: 'loc', label: '源IP位置' },
  { key: 'region', label: '地区' },
  { key: 'city', label: '城市' },
  { key: 'asnNumber', label: 'ASN号码' },
  { key: 'asnOrg', label: 'ASN组织' },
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

/** 导出行：值均为已格式化文本。 */
export type ExportRow = Record<string, string>

/** 最终渲染选项（数值已归一化，供纯函数使用）。 */
export interface ExportOptions {
  format: string
  fields: string
  custom: string
  ipType: string
  qualified: string
  v6Bracket: boolean
  separator: string
  startRow: number
  endRow: number
  /** 合格判定阈值（MB/s），用于 qualified 过滤。 */
  qualifiedSpeedMin: number
  /** 延迟数值过滤上限（ms）；null/0 关闭。 */
  latencyMax: number | null
  /** 丢包率数值过滤上限（%）；null 关闭，0 仅保留 0%。 */
  lossMax: number | null
  /** 网速数值过滤下限（MB/s）；null/0 关闭。 */
  speedMin: number | null
}

/** 弹窗表单：行号与数值过滤允许 null 以区分“空”与 0。 */
export interface ExportForm {
  format: string
  file: string
  fields: string
  custom: string
  ipType: string
  qualified: string
  v6Bracket: boolean
  separator: string
  startRow: number | null
  endRow: number | null
  latencyMax: number | null
  lossMax: number | null
  speedMin: number | null
}

/** 导出表单默认值，与后端默认导出配置一致。 */
export const DEFAULT_EXPORT_FORM: ExportForm = {
  format: 'txt',
  file: '',
  fields: '',
  custom: '',
  ipType: 'all',
  qualified: 'all',
  v6Bracket: false,
  separator: '',
  startRow: 1,
  endRow: 0,
  latencyMax: null,
  lossMax: null,
  speedMin: null,
}

/** 导出校验错误键。 */
export type ExportErrorKey =
  | 'format'
  | 'ipType'
  | 'qualified'
  | 'startRow'
  | 'endRow'
  | 'latencyMax'
  | 'lossMax'
  | 'speedMin'

/** 导出校验结果。 */
export interface ExportValidationResult {
  errors: Partial<Record<ExportErrorKey, string>>
  firstErrorKey: ExportErrorKey | null
}

/** 默认合格阈值（MB/s），与 Go `defaultSpeedMin` 一致。 */
const DEFAULT_SPEED_MIN = 0.1

/** 第一次出现分隔符时拆分；无分隔符返回 null（对应 Go SplitN(...,2)）。 */
function splitOnce(input: string, sep: string): [string, string] | null {
  const index = input.indexOf(sep)
  if (index < 0) {
    return null
  }
  return [input.slice(0, index), input.slice(index + sep.length)]
}

/**
 * 严格浮点解析：拒绝 `12abc` 等尾部噪声，空串返回 null。
 *
 * 有意比 Go `strconv.ParseFloat` 更严格：不接受 `Inf`/`NaN` 等特殊值，避免这些
 * 非有限数进入排序（速度/延迟）导致比较语义不稳定。正常协议下发的展示字符串均为
 * 有限数字，因此该收紧不影响既有结果。
 */
function parseFloatStrict(text: string): number | null {
  const value = text.trim()
  if (!/^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(value)) {
    return null
  }
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : null
}

/** 解析自定义字段。 */
interface CustomField {
  key: string
  label: string
  value: string
}

/**
 * 解析自定义字段串，语义对齐 Go `parseCustomFields`。
 *
 * 每项支持 `标题:内容` 或 `key=标题:内容`；标题/内容为空跳过；未显式给 key 时取
 * 标题小写；重复 key 追加递增数字后缀（如 title、title1）。
 */
export function parseCustomFields(spec: string): CustomField[] {
  const fields: CustomField[] = []
  const seen = new Map<string, number>()
  for (const part of spec.split(',')) {
    let item = part.trim()
    let key = ''
    const keyValue = splitOnce(item, '=')
    if (keyValue) {
      key = keyValue[0].trim().toLowerCase()
      item = keyValue[1].trim()
    }
    const labelValue = splitOnce(item, ':')
    if (!labelValue) {
      continue
    }
    const label = labelValue[0].trim()
    const value = labelValue[1].trim()
    if (label === '' || value === '') {
      continue
    }
    if (key === '') {
      key = label.toLowerCase()
    }
    const baseKey = key
    if ((seen.get(baseKey) ?? 0) > 0) {
      let count = seen.get(baseKey) ?? 0
      for (;;) {
        key = `${baseKey}${count}`
        if ((seen.get(key) ?? 0) === 0) {
          break
        }
        count += 1
      }
    }
    fields.push({ key, label, value })
    seen.set(baseKey, (seen.get(baseKey) ?? 0) + 1)
    if (key !== baseKey) {
      seen.set(key, (seen.get(key) ?? 0) + 1)
    }
  }
  return fields
}

/** 判断行中任一指定字段非空。 */
function hasAnyField(row: ExportRow, fields: readonly string[]): boolean {
  return fields.some((field) => (row[field] ?? '').trim() !== '')
}

/** 判断是否存在任一行的指定字段非空。 */
function rowsHaveField(rows: readonly ExportRow[], field: string): boolean {
  return rows.some((row) => (row[field] ?? '').trim() !== '')
}

/**
 * 判断行集合是否官方结果：任一 NSB 专属字段非空即非官方；空集合视为非官方。
 */
function rowsAreOfficial(rows: readonly ExportRow[]): boolean {
  if (rows.length === 0) {
    return false
  }
  const nsbOnly = [
    'tls',
    'outboundIP',
    'ipType',
    'loc',
    'asnNumber',
    'asnOrg',
    'visitScheme',
    'tlsVersion',
    'sni',
    'httpVersion',
    'warp',
    'gateway',
    'rbi',
    'kex',
    'timestamp',
  ]
  return rows.every((row) => !hasAnyField(row, nsbOnly))
}

/** 去重并追加自定义 key。 */
function appendCustom(fields: string[], custom: readonly CustomField[]): string[] {
  const result: string[] = []
  const seen = new Set<string>()
  for (const field of fields) {
    if (field === '' || seen.has(field)) {
      continue
    }
    result.push(field)
    seen.add(field)
  }
  for (const field of custom) {
    if (!seen.has(field.key)) {
      result.push(field.key)
    }
  }
  return result
}

/**
 * 计算 compact/空字段规格的默认字段列表（未追加自定义字段）。
 *
 * Web 默认字段对齐 v1：TXT 官方带 dcCountry，NSB 带 loc；CSV 官方带 dcCountry，
 * NSB 补 lossRate。Go CLI 的 resolveFields 默认值保持不变（CLI parity）。
 */
function defaultExportFields(format: string, rows: readonly ExportRow[]): string[] {
  if (format === 'txt') {
    if (rowsAreOfficial(rows)) {
      return ['ipport', 'dc', 'dcCountry']
    }
    return ['ipport', 'dc', 'loc']
  }
  if (rowsAreOfficial(rows)) {
    if (rowsHaveField(rows, 'speed')) {
      return ['ip', 'port', 'latency', 'speed', 'dc', 'dcCountry', 'region', 'city']
    }
    return ['ip', 'port', 'latency', 'dc', 'dcCountry', 'region', 'city']
  }
  return [
    'ip',
    'port',
    'tls',
    'lossRate',
    'latency',
    'speed',
    'outboundIP',
    'ipType',
    'originalInput',
    'dc',
    'loc',
    'region',
    'city',
    'asnNumber',
    'asnOrg',
  ]
}

/**
 * 解析字段选择，语义对齐 Go `resolveFields`。
 *
 * 支持 compact（空）、ipport、all 与逗号分隔 key；显式 key 大小写不敏感，忽略无效项，
 * 全无效时回退 ipport；最后追加尚未包含的自定义 key。
 */
export function resolveFields(
  spec: string,
  format: string,
  rows: readonly ExportRow[],
  custom: readonly CustomField[],
): string[] {
  const selection = spec.trim().toLowerCase()
  const customByKey = new Set(custom.map((field) => field.key))
  if (selection === '' || selection === 'compact') {
    return appendCustom(defaultExportFields(format, rows), custom)
  }
  if (selection === 'ipport') {
    return appendCustom(['ipport'], custom)
  }
  if (selection === 'all') {
    const keys = EXPORT_FIELDS.filter(
      (field) => field.key !== 'ipport' && rowsHaveField(rows, field.key),
    ).map((field) => field.key)
    return appendCustom(keys, custom)
  }

  const valid = new Map<string, string>([['ipport', 'ipport']])
  for (const field of EXPORT_FIELDS) {
    valid.set(field.key.toLowerCase(), field.key)
  }
  const fields: string[] = []
  for (const part of selection.split(',')) {
    const field = part.trim()
    if (field === '') {
      continue
    }
    const lower = field.toLowerCase()
    if (customByKey.has(lower)) {
      fields.push(lower)
    } else {
      const key = valid.get(lower)
      if (key) {
        fields.push(key)
      }
    }
  }
  if (fields.length === 0) {
    return appendCustom(['ipport'], custom)
  }
  return appendCustom(fields, custom)
}

/** 返回某字段在 CSV 中的标题：自定义优先，其次注册表，未知 key 原样返回。 */
function fieldLabel(key: string, custom: readonly CustomField[]): string {
  const customField = custom.find((field) => field.key === key)
  if (customField) {
    return customField.label
  }
  const registered = EXPORT_FIELDS.find((field) => field.key === key)
  return registered ? registered.label : key
}

/** 应用自定义字段：复制行再覆盖，不修改入参。 */
function applyCustomFields(rows: readonly ExportRow[], custom: readonly CustomField[]): ExportRow[] {
  if (custom.length === 0) {
    return rows as ExportRow[]
  }
  return rows.map((row) => {
    const clone: ExportRow = { ...row }
    for (const field of custom) {
      clone[field.key] = field.value
    }
    return clone
  })
}

/** 归一化格式：空视为 txt，其余转小写。 */
function normalizeFormat(format: string): string {
  const value = format.trim().toLowerCase()
  return value === '' ? 'txt' : value
}

/** 解析 TXT 分隔符：空→"-"，空格/space→" "，\\t/tab→制表符。 */
export function resolveSeparator(value: string): string {
  const trimmed = value.trim()
  if (trimmed === '') {
    return '-'
  }
  switch (trimmed.toLowerCase()) {
    case '空格':
    case 'space':
      return ' '
    case '\\t':
    case 'tab':
      return '\t'
    default:
      return trimmed
  }
}

/** TXT 渲染：`ip:port#extra1<sep>extra2`，IPv6 可选方括号，仅输出非空额外字段。 */
function formatTXT(rows: readonly ExportRow[], fields: readonly string[], opts: ExportOptions): string {
  const separator = resolveSeparator(opts.separator)
  let output = ''
  for (const row of rows) {
    const ip = (row.ip ?? '').trim()
    const port = row.port ?? ''
    let ipport = row.ipport ?? ''
    if (ip !== '') {
      ipport = opts.v6Bracket && ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
    } else if (ipport === '') {
      ipport = `${row.ip ?? ''}:${port}`
    }
    const extras: string[] = []
    for (const field of fields) {
      if (field === 'ipport') {
        continue
      }
      const value = (row[field] ?? '').trim()
      if (value !== '') {
        extras.push(value)
      }
    }
    output += ipport
    if (extras.length > 0) {
      output += `#${extras.join(separator)}`
    }
    output += '\n'
  }
  return output
}

/**
 * Go `unicode.IsSpace` 的空白码位集合。
 *
 * 显式枚举而非使用 JS `\s`：JS 与 Go 存在两处差异——`U+0085`（NEL）Go 视为空白、
 * JS `\s` 不匹配；`U+FEFF`（BOM）JS `\s` 匹配、Go 不视为空白。此处以 Go 为准。
 */
const GO_SPACE_CODEPOINTS = new Set<number>([
  0x0009, 0x000a, 0x000b, 0x000c, 0x000d, 0x0020, 0x0085, 0x00a0,
  0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
  0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
])

/**
 * CSV 单元格转义：含逗号/引号/换行、字面量 `\.` 或首字符为 Go 空白时加引号。
 *
 * 对齐 Go `encoding/csv` 的 `fieldNeedsQuotes`：首个 rune 按 `unicode.IsSpace`
 * 的显式码位集合判断（含 `U+0085`、排除 `U+FEFF`），`\.` 特例必须加引号以规避
 * Excel 公式解析差异。`undefined` 视为空串，容忍后端短行。
 */
function csvEscape(value: string | undefined): string {
  const text = value ?? ''
  const first = text.codePointAt(0)
  const leadingSpace = first !== undefined && GO_SPACE_CODEPOINTS.has(first)
  const needsQuotes =
    text === '\\.' ||
    text.includes(',') ||
    text.includes('"') ||
    text.includes('\n') ||
    text.includes('\r') ||
    leadingSpace
  return needsQuotes ? `"${text.replace(/"/g, '""')}"` : text
}

/** 按标准 CSV 规则拼接一行（\n 结尾）。 */
function csvLine(values: readonly (string | undefined)[]): string {
  return `${values.map(csvEscape).join(',')}\n`
}

/** 按标准 CSV 规则拼接一行，并对每个单元格先做公式注入转义。 */
function csvLineSanitized(values: readonly (string | undefined)[]): string {
  return `${values.map((value) => csvEscape(sanitizeCsvCell(value ?? ''))).join(',')}\n`
}

/** 判断整格文本是否为普通十进制/科学计数法数字（用于 `-` 开头的合法负数判定）。 */
function isNumericCell(text: string): boolean {
  if (!/^-?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(text)) {
    return false
  }
  return Number.isFinite(Number(text))
}

/**
 * 对单个 CSV 单元格做公式注入转义（仅用于导出/上传内容）。
 *
 * 规则与 Go `export.CSVSanitizeCell` 一致：
 * - 以 `=`、`+`、`@`、`\t`、`\r` 开头 → 前缀单引号；
 * - 以 `-` 开头：整格是单个 `-` 或合法数字 → 原样保留，否则前缀单引号；
 * - 空串不处理。
 *
 * 落盘原始 CSV 与“下载后端落盘 CSV”（`buildCsvText`）不得调用本函数。
 */
export function sanitizeCsvCell(text: string): string {
  if (text === '') {
    return text
  }
  const first = text[0]
  if (first === '=' || first === '+' || first === '@' || first === '\t' || first === '\r') {
    return `'${text}`
  }
  if (first === '-') {
    return text === '-' || isNumericCell(text) ? text : `'${text}`
  }
  return text
}

/**
 * 由表头与数据行生成 CSV 文本（不含 BOM），供“下载后端落盘 CSV”复用。
 *
 * 注意：本函数用于原样下载后端落盘的原始 CSV，**不做公式注入转义**；导出/上传
 * 内容走 `formatCSV`（经 `csvLineSanitized`）。
 */
export function buildCsvText(headers: readonly string[], rows: readonly (readonly string[])[]): string {
  let output = csvLine(headers)
  for (const row of rows) {
    output += csvLine(row)
  }
  return output
}

/** CSV 渲染：中文表头 + 标准转义，并套用公式注入转义（导出/上传内容）。 */
function formatCSV(
  rows: readonly ExportRow[],
  fields: readonly string[],
  custom: readonly CustomField[],
): string {
  const headers = fields.map((field) => fieldLabel(field, custom))
  let output = csvLineSanitized(headers)
  for (const row of rows) {
    output += csvLineSanitized(fields.map((field) => row[field] ?? ''))
  }
  return output
}

/**
 * 渲染行内容（先应用自定义字段与字段选择），不应用筛选。
 *
 * CSV 输出中文表头并做标准转义；TXT 每行形如 `ip:port#extra1<sep>extra2`；
 * 返回值不含 BOM（BOM 仅下载时添加）。
 */
export function formatRows(rows: readonly ExportRow[], opts: ExportOptions): string {
  const format = normalizeFormat(opts.format)
  const custom = parseCustomFields(opts.custom)
  const fields = resolveFields(opts.fields, format, rows, custom)
  const rendered = applyCustomFields(rows, custom)
  if (format === 'txt') {
    return formatTXT(rendered, fields, opts)
  }
  return formatCSV(rendered, fields, custom)
}

/** 归一化 IP 类型筛选值，无法识别时返回空串。 */
function normalizeIPTypeFilter(value: string): string {
  switch (value.trim().toLowerCase()) {
    case '':
    case 'all':
    case '全部':
    case '全部展示':
      return 'all'
    case '4':
    case 'ipv4':
      return 'ipv4'
    case '6':
    case 'ipv6':
      return 'ipv6'
    default:
      return ''
  }
}

/** 返回行的 IP 类型：优先 ipType 字段（小写），否则按 IP 是否含 ":" 判断。 */
function rowIPType(row: ExportRow): string {
  const value = (row.ipType ?? '').trim()
  if (value !== '') {
    return value.toLowerCase()
  }
  return (row.ip ?? '').includes(':') ? 'ipv6' : 'ipv4'
}

/** 按 IP 类型筛选；非法取值不匹配任何行（与 legacy 一致）。 */
function filterByIPType(rows: readonly ExportRow[], filter: string): ExportRow[] {
  const normalized = normalizeIPTypeFilter(filter)
  if (normalized === 'all') {
    return rows as ExportRow[]
  }
  if (normalized === '') {
    return []
  }
  return rows.filter((row) => rowIPType(row) === normalized)
}

/** 归一化合格筛选值；第二个返回值表示是否被识别。 */
function normalizeQualifiedFilter(value: string): { filter: string; ok: boolean } {
  switch (value.trim().toLowerCase()) {
    case '':
    case 'all':
      return { filter: 'all', ok: true }
    case 'qualified':
    case '合格':
      return { filter: 'qualified', ok: true }
    case 'unqualified':
    case '不合格':
      return { filter: 'unqualified', ok: true }
    default:
      return { filter: '', ok: false }
  }
}

/** 去掉一次尾部 "MB/s" 再 trim（对应 Go 的 TrimSuffix 链）。 */
function trimSpeedUnit(text: string): string {
  return text.endsWith('MB/s') ? text.slice(0, -4).trim() : text.trim()
}

/** 判定测速状态：空/"-"/"未测速"→untested；含 MB/s 且 >= 阈值→qualified。 */
function speedStatus(text: string, minMB: number): string {
  const value = text.trim()
  if (value === '' || value === '-' || value === '未测速') {
    return 'untested'
  }
  if (value.includes('MB/s')) {
    const speed = parseFloatStrict(trimSpeedUnit(value))
    if (speed !== null && speed >= minMB) {
      return 'qualified'
    }
  }
  return 'unqualified'
}

/** 解析延迟文本（形如 `12ms`）为数值；空/不可解析返回 null。 */
export function parseLatencyFilterValue(text: string | null | undefined): number | null {
  const value = String(text ?? '').trim()
  if (value === '') {
    return null
  }
  const stripped = value.endsWith('ms') ? value.slice(0, -2) : value
  return parseFloatStrict(stripped)
}

/** 解析丢包率文本（形如 `25%`）为百分比数值；空/不可解析返回 null。 */
export function parseLossPercentValue(text: string | null | undefined): number | null {
  const value = String(text ?? '').trim()
  if (value === '') {
    return null
  }
  const stripped = value.endsWith('%') ? value.slice(0, -1) : value
  return parseFloatStrict(stripped)
}

/**
 * 判断延迟是否满足上限：null/<=0 关闭，>0 要求可解析且严格小于上限。
 *
 * 启用时，缺失或不可解析的延迟一律不满足（与 Go `matchLatency` 一致）。
 */
export function matchLatencyFilter(text: string | null | undefined, max: number | null): boolean {
  if (max === null || max <= 0) {
    return true
  }
  const latency = parseLatencyFilterValue(text)
  return latency !== null && latency < max
}

/**
 * 判断丢包率是否满足上限：null/<0 关闭，0 仅 0%，>0 要求 <= 上限。
 *
 * 启用时，缺失或不可解析的丢包率一律不满足（与 Go `matchLoss` 一致）。
 */
export function matchLossFilter(text: string | null | undefined, max: number | null): boolean {
  if (max === null || max < 0) {
    return true
  }
  const loss = parseLossPercentValue(text)
  if (loss === null) {
    return false
  }
  return max === 0 ? loss === 0 : loss <= max
}

/**
 * 判断网速是否满足下限：null/<=0 关闭，>0 要求可解析且严格大于下限。
 *
 * 启用时，“未测速”/缺失/不可解析一律不满足（与 Go `matchSpeed` 一致）。
 */
export function matchSpeedFilter(text: string | null | undefined, min: number | null): boolean {
  if (min === null || min <= 0) {
    return true
  }
  const speed = parseSpeedMB(String(text ?? ''))
  return speed !== null && speed > min
}

/** 判断导出行是否同时满足延迟/丢包/网速数值条件（AND）。 */
export function matchNumericFilters(
  row: ExportRow,
  filters: { latencyMax: number | null; lossMax: number | null; speedMin: number | null },
): boolean {
  return (
    matchLatencyFilter(row.latency, filters.latencyMax) &&
    matchLossFilter(row.lossRate, filters.lossMax) &&
    matchSpeedFilter(row.speed, filters.speedMin)
  )
}

/** 按合格状态筛选；无法识别的筛选取值视为不过滤（legacy 语义）。 */
function filterByQualified(rows: readonly ExportRow[], filter: string, speedMin: number): ExportRow[] {
  const normalized = normalizeQualifiedFilter(filter)
  if (!normalized.ok || normalized.filter === 'all') {
    return rows as ExportRow[]
  }
  const threshold = speedMin > 0 ? speedMin : DEFAULT_SPEED_MIN
  return rows.filter((row) => speedStatus(row.speed ?? '', threshold) === normalized.filter)
}

/** 按 1 起、含端点的行区间切片；start<1 视为 1，end<=0/超长视为末尾。 */
function sliceRange(rows: readonly ExportRow[], start: number, end: number): ExportRow[] {
  const from = start < 1 ? 1 : start
  if (from > rows.length) {
    return []
  }
  const to = end <= 0 || end > rows.length ? rows.length : end
  if (to < from) {
    return []
  }
  return rows.slice(from - 1, to)
}

/** 依次应用 IP 类型、合格、延迟、丢包、网速与行区间筛选（顺序与 Go `Filter` 一致）。 */
export function filterRows(rows: readonly ExportRow[], opts: ExportOptions): ExportRow[] {
  const byType = filterByIPType(rows, opts.ipType)
  const byQualified = filterByQualified(byType, opts.qualified, opts.qualifiedSpeedMin)
  const byLatency = byQualified.filter((row) => matchLatencyFilter(row.latency, opts.latencyMax))
  const byLoss = byLatency.filter((row) => matchLossFilter(row.lossRate, opts.lossMax))
  const bySpeed = byLoss.filter((row) => matchSpeedFilter(row.speed, opts.speedMin))
  return sliceRange(bySpeed, opts.startRow, opts.endRow)
}

/** 等价于 Filter 后再 Format。 */
export function renderExport(rows: readonly ExportRow[], opts: ExportOptions): string {
  return formatRows(filterRows(rows, opts), opts)
}

/** 表单转渲染选项；空行号使用安全回退，校验仍由 validateExportForm 负责。 */
export function toExportOptions(form: ExportForm, qualifiedSpeedMin: number): ExportOptions {
  return {
    format: form.format,
    fields: form.fields,
    custom: form.custom,
    ipType: form.ipType,
    qualified: form.qualified,
    v6Bracket: form.v6Bracket,
    separator: form.separator,
    startRow: form.startRow ?? 1,
    endRow: form.endRow ?? 0,
    qualifiedSpeedMin,
    latencyMax: form.latencyMax,
    lossMax: form.lossMax,
    speedMin: form.speedMin,
  }
}

/** 校验导出表单，镜像 `internal/config/validate.go` 的枚举与行号规则。 */
export function validateExportForm(form: ExportForm): ExportValidationResult {
  const errors: Partial<Record<ExportErrorKey, string>> = {}
  // 空值表示使用默认（txt/all），与配置层校验保持一致；仅拒绝非空非法枚举。
  if (form.format !== '' && form.format !== 'csv' && form.format !== 'txt') {
    errors.format = '导出格式仅支持 csv 或 txt'
  }
  if (
    form.ipType !== '' &&
    form.ipType !== 'all' &&
    form.ipType !== 'ipv4' &&
    form.ipType !== 'ipv6'
  ) {
    errors.ipType = '导出 IP 类型仅支持 all、ipv4 或 ipv6'
  }
  if (
    form.qualified !== '' &&
    form.qualified !== 'all' &&
    form.qualified !== 'qualified' &&
    form.qualified !== 'unqualified'
  ) {
    errors.qualified = '合格筛选仅支持 all、qualified 或 unqualified'
  }
  if (form.startRow === null || !Number.isSafeInteger(form.startRow) || form.startRow < 1) {
    errors.startRow = '开始行必须为大于等于 1 的整数'
  }
  if (form.endRow === null || !Number.isSafeInteger(form.endRow) || form.endRow < 0) {
    errors.endRow = '结束行必须为非负整数（0 表示至末尾）'
  } else if (
    form.startRow !== null &&
    Number.isSafeInteger(form.startRow) &&
    form.endRow > 0 &&
    form.endRow < form.startRow
  ) {
    errors.endRow = '结束行不能小于开始行'
  }
  if (
    form.latencyMax !== null &&
    (!Number.isSafeInteger(form.latencyMax) || form.latencyMax < 0)
  ) {
    errors.latencyMax = '延迟上限必须为非负整数（留空或 0 表示关闭）'
  }
  if (
    form.lossMax !== null &&
    (!Number.isFinite(form.lossMax) || form.lossMax < 0 || form.lossMax > 100)
  ) {
    errors.lossMax = '丢包率上限必须在 0-100 之间（留空表示关闭）'
  }
  if (form.speedMin !== null && (!Number.isFinite(form.speedMin) || form.speedMin < 0)) {
    errors.speedMin = '网速下限必须为非负数（留空或 0 表示关闭）'
  }
  const order: ExportErrorKey[] = [
    'format',
    'ipType',
    'qualified',
    'startRow',
    'endRow',
    'latencyMax',
    'lossMax',
    'speedMin',
  ]
  const firstErrorKey = order.find((key) => errors[key] !== undefined) ?? null
  return { errors, firstErrorKey }
}

/** 把表单转 `output.export` 配置（上传 payload 与后端 M5 渲染使用）。 */
export function buildExportConfig(form: ExportForm): ExportConfig {
  return {
    file: form.file.trim(),
    format: normalizeFormat(form.format),
    fields: form.fields.trim(),
    custom: form.custom.trim(),
    ipType: form.ipType,
    qualified: form.qualified,
    v6Bracket: form.v6Bracket,
    separator: form.separator,
    startRow: form.startRow ?? 1,
    endRow: form.endRow ?? 0,
    // 空输入已由 NumberField 归一为 null；这里再兜底一次，避免 NaN/Inf 进入配置。
    latencyMax:
      form.latencyMax !== null && Number.isSafeInteger(form.latencyMax) ? form.latencyMax : null,
    lossMax: form.lossMax !== null && Number.isFinite(form.lossMax) ? form.lossMax : null,
    speedMin: form.speedMin !== null && Number.isFinite(form.speedMin) ? form.speedMin : null,
  }
}

/**
 * 取 basename 并去掉目录；空名或全为分隔符时返回 `ip.csv`（与 Go `SafeFilename` 一致）。
 *
 * 尾部隔符按最后一个非空段处理（如 `a/b/` → `b`，对齐 `filepath.Base`）。有意差异：
 * 同时把 `\` 视为路径分隔符（额外支持 Windows 风格输入）。Go `filepath.Base` 的
 * 分隔符依赖目标平台，前端无法预知服务端平台，故取两者的安全超集；带 `\` 的普通
 * 文件名仍需用户自行避免。该差异为有意安全超集（前端无法预知服务端平台）。
 */
export function safeFilename(name: string): string {
  const trimmed = name.trim()
  if (trimmed === '') {
    return 'ip.csv'
  }
  const segments = trimmed.split(/[\\/]/)
  // 从尾部取首个非空段：忽略尾分隔符产生的空段；全为空则回退默认名。
  for (let index = segments.length - 1; index >= 0; index -= 1) {
    const base = (segments[index] ?? '').trim()
    if (base !== '') {
      return base
    }
  }
  return 'ip.csv'
}

/** 按格式补齐/替换扩展名（大小写不敏感）。 */
export function ensureExtension(filename: string, format: string): string {
  const ext = `.${format.toLowerCase()}`
  return filename.toLowerCase().endsWith(ext)
    ? filename
    : `${filename.replace(/\.[^./\\]*$/, '')}${ext}`
}

/**
 * 本地下载文件名：安全 basename + 格式扩展名。
 *
 * 空文件名回退 `cfdata-results.<format>`，与配置占位符及 Go `WriteFile` 的默认名
 * 一致；非空名仍先经 `safeFilename` 去除目录。
 */
export function buildDownloadFilename(file: string, format: string): string {
  const name = file.trim() === '' ? 'cfdata-results' : safeFilename(file)
  return ensureExtension(name, format)
}

/**
 * 生成本地时间戳文本 `YYYYMMDD_HHMMSS`。
 *
 * 使用本地时间字段（`getFullYear`/`getMonth` 等）而非 UTC 字段，保证下载文件名中的
 * 时刻与用户所在时区一致；月份从 1 起，除年份外各字段补零到两位。传入 `date` 便于
 * 测试构造固定时刻，避免依赖运行时区。
 */
export function formatDownloadTimestamp(date: Date = new Date()): string {
  const pad2 = (value: number): string => String(value).padStart(2, '0')
  const year = String(date.getFullYear()).padStart(4, '0')
  const month = pad2(date.getMonth() + 1)
  const day = pad2(date.getDate())
  const hours = pad2(date.getHours())
  const minutes = pad2(date.getMinutes())
  const seconds = pad2(date.getSeconds())
  return `${year}${month}${day}_${hours}${minutes}${seconds}`
}

/**
 * 在扩展名前插入本地下载时间戳，避免多次下载相互覆盖。
 *
 * 扩展名按最后一个点切分（`archive.tar.gz` → `archive.tar_<stamp>.gz`）。点位于
 * 开头（`.env` 隐藏文件）或无点时视为无扩展名，时间戳直接追加在末尾；空文件名先
 * 回退 `cfdata-results` 再加时间戳。仅用于浏览器下载，后端落盘文件名及 `csv.file`
 * 字段保持不变（见任务 A 口径）。
 *
 * 前置条件：`filename` 须为已净化的 basename（调用前经 `buildDownloadFilename` 或
 * `safeFilename` 去除目录）；本函数不再分割路径，仅按扩展名插入时间戳。
 */
export function withDownloadTimestamp(filename: string, date: Date = new Date()): string {
  const stamp = formatDownloadTimestamp(date)
  const name = filename.trim() === '' ? 'cfdata-results' : filename
  const dot = name.lastIndexOf('.')
  // dot<=0：无扩展名，或仅有开头点（隐藏文件），都按整体处理。
  if (dot <= 0) {
    return `${name}_${stamp}`
  }
  return `${name.slice(0, dot)}_${stamp}${name.slice(dot)}`
}

/**
 * 生成下载 Blob。
 *
 * `addBom` 默认 true，与后端落盘一致；内容本体不含 BOM，复制/上传均使用原内容。
 */
export function buildDownloadBlob(content: string, format: string, addBom = true): Blob {
  const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8'
  const body = addBom ? `\uFEFF${content}` : content
  return new Blob([body], { type: mime })
}

/** 生成预览文本：按换行截取前若干行，超出部分追加省略号。 */
export function previewLines(content: string, maxLines = 6): string {
  const lines = content.split('\n')
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop()
  }
  if (lines.length <= maxLines) {
    return lines.join('\n')
  }
  return `${lines.slice(0, maxLines).join('\n')}\n…`
}

/** 解析形如 `12.34MB/s` 的速度；必须含单位且数值可解析（与 Go Contains 语义一致）。 */
function parseSpeedMB(value: string): number | null {
  const text = value.trim()
  if (!text.includes('MB/s')) {
    return null
  }
  return parseFloatStrict(trimSpeedUnit(text))
}

/**
 * 解析形如 `12ms` 的延迟；解析失败返回 `Infinity` 排到最后。
 *
 * 与 Go `parseLatencyMS` 的差异：前端先严格解析数值再返回 Infinity，Go 使用
 * `strconv.ParseFloat`（会接受 `Inf`/`NaN`）。协议下发展示字符串不会出现这些
 * 特殊值；即使出现，前端将其视作不可解析并排到末尾，与“缺省低级”排序意图一致。
 */
function parseLatencyMS(value: string): number {
  const text = value.trim()
  const stripped = text.endsWith('ms') ? text.slice(0, -2) : text
  const parsed = parseFloatStrict(stripped)
  return parsed === null ? Number.POSITIVE_INFINITY : parsed
}

/** 扫描方式展示标签：HTTPing 或 TCPing（默认）。 */
function scanModeLabel(scanMode: string): string {
  return scanMode === 'httping' ? 'HTTPing' : 'TCPing'
}

/** 仅扫描结果构建行（无 speed 字段），延迟取 `latencyStr` 原样。 */
function officialScanRows(scans: readonly ScanResult[], scanMode: string): ExportRow[] {
  const mode = scanModeLabel(scanMode)
  return scans.map((scan) => ({
    ip: scan.ip,
    port: String(scan.port),
    ipport: `${scan.ip}:${scan.port}`,
    dc: scan.dc,
    dcCountry: scan.dcCountry,
    region: scan.region,
    city: scan.city,
    latency: scan.latencyStr,
    scanMode: mode,
  }))
}

/**
 * 构建官方结果行，镜像 Go `OfficialRows`。
 *
 * tests 为空用 scans；否则以 tests 为主，按 IP 从扫描结果补 port/dc/dcCountry/region/city，
 * port 为 0 回退 test，dc 为空时整组回退 test 自带信息；latency 取 `test.avgLatency`
 * 原样（协议已下发展示字符串），lossRate 由 0..1 小数格式化为百分比文本，speed 取
 * `test.speed`。
 */
export function officialRows(
  scans: readonly ScanResult[],
  tests: readonly TestResult[],
  scanMode: string,
  preserveOrder = false,
): ExportRow[] {
  if (tests.length === 0) {
    const rows = officialScanRows(scans, scanMode)
    sortOfficialRows(rows)
    return rows
  }
  const scanByIP = new Map(scans.map((scan) => [scan.ip, scan]))
  const mode = scanModeLabel(scanMode)
  const rows = tests.map((test) => {
    const scan = scanByIP.get(test.ip)
    const port = scan && scan.port !== 0 ? scan.port : test.port
    const row: ExportRow = {
      ip: test.ip,
      port: String(port),
      ipport: `${test.ip}:${port}`,
      dc: scan?.dc ?? '',
      dcCountry: scan?.dcCountry ?? '',
      region: scan?.region ?? '',
      city: scan?.city ?? '',
      latency: test.avgLatency,
      lossRate: formatLossPercent(test.lossRate),
      speed: test.speed,
      scanMode: mode,
    }
    if (row.dc === '') {
      row.dc = test.dc
      row.dcCountry = test.dcCountry
      row.region = test.region
      row.city = test.city
    }
    return row
  })
  // preserveOrder=true 表示调用方已按三级排序预排好，不能再按默认规则重排。
  if (!preserveOrder) {
    sortOfficialRows(rows)
  }
  return rows
}

/** 官方行稳定排序：可用 speed 优先且降序 → latency 升序 → IP 升序。 */
function sortOfficialRows(rows: ExportRow[]): void {
  const decorated = rows.map((row, index) => ({ row, index }))
  decorated.sort((left, right) => {
    const speedLeft = parseSpeedMB(left.row.speed ?? '')
    const speedRight = parseSpeedMB(right.row.speed ?? '')
    const okLeft = speedLeft !== null
    const okRight = speedRight !== null
    if (okLeft !== okRight) {
      return okLeft ? -1 : 1
    }
    if (okLeft && okRight && speedLeft !== speedRight) {
      return speedRight - speedLeft
    }
    const latencyLeft = parseLatencyMS(left.row.latency ?? '')
    const latencyRight = parseLatencyMS(right.row.latency ?? '')
    if (latencyLeft !== latencyRight) {
      return latencyLeft < latencyRight ? -1 : 1
    }
    if (left.row.ip !== right.row.ip) {
      return (left.row.ip ?? '') < (right.row.ip ?? '') ? -1 : 1
    }
    return left.index - right.index
  })
  rows.splice(0, rows.length, ...decorated.map((item) => item.row))
}

/**
 * 构建非标结果行，镜像 Go `NSBRows`（前端差异见下）。
 *
 * 前端无 `DownloadSpeed`/`SpeedTested` 字段：`includeSpeed=true` 时优先直取
 * `result.speed`，空文本统一输出“未测速”，无法按数值补 `%.2fMB/s`（与 v1 的差异，
 * 因为浏览器端拿不到已测速的数值）。lossRate/tls/latency 已在协议中为展示字符串。
 */
export function nsbRows(
  results: readonly NSBResult[],
  scanMode: string,
  includeSpeed: boolean,
): ExportRow[] {
  const mode = scanModeLabel(scanMode)
  return results.map((result) => {
    let speed = '-'
    if (includeSpeed) {
      const text = result.speed ?? ''
      speed = text.trim() === '' ? '未测速' : text
    }
    return {
      ip: result.ip,
      port: result.port,
      ipport: `${result.ip}:${result.port}`,
      tls: result.tls ?? '',
      lossRate: result.lossRate ?? '',
      latency: result.latency ?? '',
      scanMode: mode,
      speed,
      outboundIP: result.outboundIP ?? '',
      ipType: result.ipType ?? '',
      originalInput: result.originalInput ?? '',
      dc: result.dc ?? '',
      loc: result.loc ?? '',
      region: result.region ?? '',
      city: result.city ?? '',
      asnNumber: fallbackDash(result.asnNumber),
      asnOrg: fallbackDash(result.asnOrg),
      visitScheme: result.visitScheme ?? '',
      tlsVersion: result.tlsVersion ?? '',
      sni: result.sni ?? '',
      httpVersion: result.httpVersion ?? '',
      warp: result.warp ?? '',
      gateway: result.gateway ?? '',
      rbi: result.rbi ?? '',
      kex: result.kex ?? '',
      timestamp: result.timestamp ?? '',
    }
  })
}

/** 空值返回 "-"，非空原样返回（与 Go `fallbackDash` 一致）。 */
function fallbackDash(value: string | undefined): string {
  return (value ?? '').trim() === '' ? '-' : (value as string)
}

/**
 * 按 Go `%.0f` 的“四舍六入五成双”（round half to even）取整。
 *
 * `Math.round` 采用 0.5 向上取整，会把 12.5 变成 13，与后端 `fmt "%.0f"`（12.5→12）
 * 不一致，导致同一结果的丢包百分比在预览与后端渲染/落盘间出现 1% 偏差。这里显式实现
 * half-even：非 .5 情况按就近取整，恰为 .5 时取最近的偶数。调用方应保证传入值已按与
 * 后端相同的方式（`ratio * 100`）计算，避免两端浮点路径不同。
 */
export function roundHalfEven(value: number): number {
  const floor = Math.floor(value)
  const diff = value - floor
  if (diff > 0.5) {
    return floor + 1
  }
  if (diff < 0.5) {
    return floor
  }
  return floor % 2 === 0 ? floor : floor + 1
}

/** 把 0..1 的丢包率小数格式化为百分比文本（0.25 → `25%`，12.5% 边界按 half-even）。 */
function formatLossPercent(value: number | undefined): string {
  const num = typeof value === 'number' && Number.isFinite(value) ? value : 0
  return `${roundHalfEven(num * 100)}%`
}

/**
 * 切换某字段的选中状态（供复选列表使用）。
 *
 * 先按当前 spec 解析实际字段，再增删目标 key，最后转为显式逗号列表；顺序沿用当前
 * 解析顺序。这样从 compact/all/ipport 预设切换到复选时不会丢失已有字段。
 */
export function toggleFieldSelection(
  spec: string,
  format: string,
  rows: readonly ExportRow[],
  customSpec: string,
  key: string,
): string {
  const current = resolveFields(spec, format, rows, parseCustomFields(customSpec))
  const index = current.indexOf(key)
  if (index >= 0) {
    current.splice(index, 1)
  } else {
    current.push(key)
  }
  return current.join(',')
}

/** 解析字段选择为 key 列表（供复选状态展示）。 */
export function resolveFieldKeys(
  spec: string,
  format: string,
  rows: readonly ExportRow[],
  customSpec: string,
): string[] {
  return resolveFields(spec, format, rows, parseCustomFields(customSpec))
}
