/*
 * 配置校验（纯函数）。
 *
 * 镜像 `internal/config/validate.go` 的规则与中文语义，供保存前前端预检；
 * 后端仍会在 M5 做最终校验，前端不得假设“校验通过即后端一定接受”。
 * 错误键使用点路径（如 `official.port`、`output.export.startRow`），与字段一一对应。
 */

import type { ConfigFile } from './ws/protocol'
import { NSB_UPLOAD_MAX_BYTES } from './nsbFile'
import { isOfficialPort, officialPortError } from './official'

/** 配置错误映射：点路径 → 中文错误文案。 */
export type ConfigErrors = Record<string, string>

/** 校验结果。 */
export interface ConfigValidationResult {
  /** 全部字段错误；为空表示通过。 */
  errors: ConfigErrors
  /** 按固定顺序命中的首个错误键；通过时为 null。 */
  firstErrorKey: string | null
}

/**
 * 首错优先级：与页面 tab 顺序一致，便于定位并切换。
 *
 * 只列校验实际可能产生的键（当前规则不校验 `compact.enabled`，故不在此表）。
 */
const ERROR_ORDER: readonly string[] = [
  'schema',
  'mode',
  'scan.mode',
  'runtime.debug',
  'official.ipType',
  'official.threads',
  'official.port',
  'official.delay',
  'official.speed.threads',
  'official.speed.minMB',
  'official.speed.limit',
  'nsb.mixed',
  'nsb.threads',
  'nsb.fallbackPort',
  'nsb.delay',
  'nsb.resultLimit',
  'nsb.speed.threads',
  'nsb.speed.minMB',
  'nsb.speed.limit',
  'output.export.format',
  'output.export.ipType',
  'output.export.qualified',
  'output.export.startRow',
  'output.export.endRow',
  'output.export.latencyMax',
  'output.export.lossMax',
  'output.export.speedMin',
  'output.edgeTunnel.mode',
]

/** 计算文本的 UTF-8 字节数，对齐后端按字节计的 nsb.mixed 8 MiB 上限。 */
function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length
}

/** 校验根分节：schema、运行模式与扫描方式。 */
function validateRoot(config: ConfigFile, errors: ConfigErrors): void {
  if (config.schema !== 2) {
    errors.schema = `配置 schema 必须为 2，实际为 ${String(config.schema)}`
  }
  if (config.mode !== 'official' && config.mode !== 'nsb') {
    errors.mode = `运行模式仅支持 official 或 nsb，实际为“${config.mode}”`
  }
  if (config.scan.mode !== 'tcping' && config.scan.mode !== 'httping') {
    errors['scan.mode'] = `扫描方式仅支持 tcping 或 httping，实际为“${config.scan.mode}”`
  }
}

/**
 * 校验共享测速分节。
 *
 * `minMB` 允许小数；`threads`/`limit` 必须是整数且非负。
 * 空值经 NumberField 写为 null，这里用 `Number.isFinite`/`isInteger` 一并拦截。
 */
function validateSpeed(
  prefix: 'official.speed' | 'nsb.speed',
  speed: { threads: number; minMB: number; limit: number },
  errors: ConfigErrors,
): void {
  if (!Number.isInteger(speed.threads) || speed.threads < 0) {
    errors[`${prefix}.threads`] = '测速并发必须为非负整数'
  }
  if (!Number.isFinite(speed.minMB) || speed.minMB < 0) {
    errors[`${prefix}.minMB`] = '测速下限必须为非负数'
  }
  if (!Number.isInteger(speed.limit) || speed.limit < 0) {
    errors[`${prefix}.limit`] = '测速结果上限必须为非负整数'
  }
}

/** 校验官方模式分节。 */
function validateOfficial(official: ConfigFile['official'], errors: ConfigErrors): void {
  if (official.ipType !== 4 && official.ipType !== 6) {
    errors['official.ipType'] = `官方 IP 类型仅支持 4 或 6，实际为 ${String(official.ipType)}`
  }
  if (!Number.isInteger(official.threads) || official.threads <= 0) {
    errors['official.threads'] = '官方扫描并发必须为正整数'
  }
  if (!Number.isInteger(official.port) || !isOfficialPort(official.port)) {
    errors['official.port'] = officialPortError(official.port)
  }
  if (!Number.isInteger(official.delay) || official.delay < 0) {
    errors['official.delay'] = '官方延迟阈值必须为非负整数'
  }
  validateSpeed('official.speed', official.speed, errors)
}

/** 校验非标模式分节。 */
function validateNsb(nsb: ConfigFile['nsb'], errors: ConfigErrors): void {
  // 镜像 internal/config/validate.go 的 nsb.mixed 8 MiB 上限（后端按字节计，这里用
  // TextEncoder 取 UTF-8 字节数）；后端先校验 mixed，这里同样置于分节首位。
  if (utf8Bytes(nsb.mixed) > NSB_UPLOAD_MAX_BYTES) {
    errors['nsb.mixed'] = `混合输入超过 ${NSB_UPLOAD_MAX_BYTES / (1024 * 1024)} MiB 上限`
  }
  if (!Number.isInteger(nsb.threads) || nsb.threads <= 0) {
    errors['nsb.threads'] = '非标扫描并发必须为正整数'
  }
  if (!Number.isInteger(nsb.fallbackPort) || nsb.fallbackPort < 0 || nsb.fallbackPort > 65535) {
    errors['nsb.fallbackPort'] = '非标缺省端口必须在 0-65535 之间'
  }
  if (!Number.isInteger(nsb.delay) || nsb.delay < 0) {
    errors['nsb.delay'] = '非标延迟阈值必须为非负整数'
  }
  if (!Number.isInteger(nsb.resultLimit) || nsb.resultLimit <= 0) {
    errors['nsb.resultLimit'] = '非标结果上限必须为正整数'
  }
  validateSpeed('nsb.speed', nsb.speed, errors)
}

/** 校验运行时调试等级；空串按后端规则视为合法（使用默认）。 */
function validateRuntime(runtime: ConfigFile['runtime'], errors: ConfigErrors): void {
  const allowed = ['', 'false', 'error', 'all', 'true']
  if (!allowed.includes(runtime.debug)) {
    errors['runtime.debug'] = '调试等级仅支持 false、error、all、true（可为空）'
  }
}

/** 校验导出格式/筛选枚举与行号范围。 */
function validateExport(exportConfig: ConfigFile['output']['export'], errors: ConfigErrors): void {
  const { format, ipType, qualified, startRow, endRow, latencyMax, lossMax, speedMin } =
    exportConfig
  if (format !== '' && format !== 'csv' && format !== 'txt') {
    errors['output.export.format'] = `导出格式仅支持 csv 或 txt，实际为“${format}”`
  }
  if (ipType !== '' && ipType !== 'all' && ipType !== 'ipv4' && ipType !== 'ipv6') {
    errors['output.export.ipType'] = `导出 IP 类型仅支持 all、ipv4 或 ipv6，实际为“${ipType}”`
  }
  if (qualified !== '' && qualified !== 'all' && qualified !== 'qualified' && qualified !== 'unqualified') {
    errors['output.export.qualified'] =
      `合格筛选仅支持 all、qualified 或 unqualified，实际为“${qualified}”`
  }
  if (!Number.isInteger(startRow) || startRow < 1) {
    errors['output.export.startRow'] = '开始行必须为大于等于 1 的整数'
  }
  if (!Number.isInteger(endRow) || endRow < 0) {
    errors['output.export.endRow'] = '结束行必须为非负整数（0 表示至末尾）'
  } else if (endRow > 0 && endRow < startRow) {
    errors['output.export.endRow'] = '结束行不能小于开始行'
  }
  // 数值筛选字段均为可选：null/缺失表示关闭；提供时校验范围，与 Go validateExport 对齐。
  // 用 != null 同时容忍 null 与旧配置/夹具缺键产生的 undefined，避免误判为非法。
  // Go 端 latencyMax 为 *int，必须是整数；非整数会被后端拒绝，前端提前拦截。
  if (latencyMax != null && (!Number.isInteger(latencyMax) || latencyMax < 0)) {
    errors['output.export.latencyMax'] = '延迟上限必须为非负整数（留空或 0 表示关闭）'
  }
  if (lossMax != null && (!Number.isFinite(lossMax) || lossMax < 0 || lossMax > 100)) {
    errors['output.export.lossMax'] = '丢包上限必须在 0 到 100 之间（留空表示关闭）'
  }
  if (speedMin != null && (!Number.isFinite(speedMin) || speedMin < 0)) {
    errors['output.export.speedMin'] = '网速下限必须为非负数（留空表示关闭）'
  }
}

/** 校验 EdgeTunnel 上传模式；空串表示使用后端默认。 */
function validateEdgeTunnel(edge: ConfigFile['output']['edgeTunnel'], errors: ConfigErrors): void {
  if (edge.mode !== '' && edge.mode !== 'overwrite' && edge.mode !== 'append') {
    errors['output.edgeTunnel.mode'] = `上传模式仅支持 overwrite 或 append，实际为“${edge.mode}”`
  }
}

/**
 * 校验整份 v2 配置。
 *
 * 不修改传入对象；收集全部错误而非遇到首个即返回，便于一次展示并跳转首个
 * 出错 tab。`firstErrorKey` 由 `ERROR_ORDER` 决定，保证同一配置首错稳定。
 */
export function validateConfig(config: ConfigFile): ConfigValidationResult {
  const errors: ConfigErrors = {}
  validateRoot(config, errors)
  validateOfficial(config.official, errors)
  validateNsb(config.nsb, errors)
  validateRuntime(config.runtime, errors)
  validateExport(config.output.export, errors)
  validateEdgeTunnel(config.output.edgeTunnel, errors)

  const firstErrorKey =
    ERROR_ORDER.find((key) => key in errors) ?? Object.keys(errors)[0] ?? null
  return { errors, firstErrorKey }
}
