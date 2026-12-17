/*
 * 结果导出来源与行构建。
 *
 * 从 results store 的结果集合派生导出源（官方扫描/官方测试/非标），并复用
 * `lib/export.ts` 的行构建；测速结果按页面展示同样的合并规则合并（last-wins），
 * 保证本地预览与用户看到的表格一致。
 */

import { mergeNSBSpeed } from './nsb'
import { mergeTestAndSpeed } from './official'
import {
  sortNSBResultsByPriorities,
  sortTestResultsByPriorities,
  type SortMetric,
} from './resultSort'
import { DEFAULT_EXPORT_FORM, nsbRows, officialRows, type ExportForm, type ExportRow } from './export'
import type { ConfigFile, NSBResult, ScanResult, TestResult } from './ws/protocol'

/** 可导出的结果来源。 */
export type ExportSource = 'officialScan' | 'officialTest' | 'nsb'

/** 来源选项（含可用性与行数）。 */
export interface ExportSourceOption {
  value: ExportSource
  label: string
  available: boolean
  count: number
}

/** 结果导出的原始输入（均为 store 的只读快照）。 */
export interface ResultExportInput {
  officialScan: readonly ScanResult[]
  officialTest: readonly TestResult[]
  nsb: readonly NSBResult[]
  officialSpeed: readonly TestResult[]
  nsbSpeed: readonly TestResult[]
  /** 官方扫描实际生效的扫描方式；`null` 表示无记录，回退 `nsbScanMode`。 */
  officialScanMode: string | null
  /** 官方测试实际生效的扫描方式；`null` 表示无记录，回退 `nsbScanMode`。 */
  officialTestMode: string | null
  /** 非标来源使用的全局配置扫描方式（NSB 无独立扫描方式控件）。 */
  nsbScanMode: string
  /** 官方详细测试已应用的三级排序优先级；空数组表示默认排序。 */
  officialSortPriorities: readonly SortMetric[]
  /** 非标结果已应用的三级排序优先级；空数组表示默认排序。 */
  nsbSortPriorities: readonly SortMetric[]
}

/** 来源展示文案。 */
const SOURCE_LABELS: Record<ExportSource, string> = {
  officialScan: '官方扫描',
  officialTest: '官方测试',
  nsb: '非标',
}

/** 合并官方测速结果（与官方页展示一致）。 */
function mergedOfficialTests(input: ResultExportInput): TestResult[] {
  return mergeTestAndSpeed(input.officialTest, input.officialSpeed)
}

/** 合并非标测速结果；合格阈值仅用于重算标记，不影响导出速度文本。 */
function mergedNsbResults(input: ResultExportInput): NSBResult[] {
  return mergeNSBSpeed(input.nsb, input.nsbSpeed, 0.1)
}

/** 构建来源选项；count 为合并测速后的实际导出行数。 */
export function exportSourceOptions(input: ResultExportInput): ExportSourceOption[] {
  const counts: Record<ExportSource, number> = {
    officialScan: input.officialScan.length,
    officialTest: mergedOfficialTests(input).length,
    nsb: mergedNsbResults(input).length,
  }
  return (Object.keys(SOURCE_LABELS) as ExportSource[]).map((value) => ({
    value,
    label: SOURCE_LABELS[value],
    available: counts[value] > 0,
    count: counts[value],
  }))
}

/**
 * 选择默认来源。
 *
 * 官方页优先官方测试、其次官方扫描；非标页优先非标。若首选不可用，则按该页面
 * 的优先级回退到任一可用来源；全部为空时返回首选值（弹窗通常不会在无结果时打开）。
 */
export function selectDefaultSource(
  page: 'official' | 'nsb',
  options: readonly ExportSourceOption[],
): ExportSource {
  const preferred: ExportSource[] =
    page === 'official' ? ['officialTest', 'officialScan', 'nsb'] : ['nsb', 'officialTest', 'officialScan']
  const available = options.find((option) => option.available)
  return preferred.find((source) => options.some((option) => option.value === source && option.available)) ??
    available?.value ??
    preferred[0]
}

/** 按来源构建导出主行（官方/非标行规则见 `lib/export.ts`）。 */
export function exportRowsForSource(source: ExportSource, input: ResultExportInput): ExportRow[] {
  switch (source) {
    case 'officialTest': {
      // 官方测试优先使用其实际生效的扫描方式，无记录时回退全局配置。
      const tests = mergedOfficialTests(input)
      // 应用三级排序时预排序并禁止 officialRows 再次默认排序，保证导出行序与表格一致。
      const sorted =
        input.officialSortPriorities.length > 0
          ? sortTestResultsByPriorities(tests, input.officialSortPriorities)
          : tests
      return officialRows(
        input.officialScan,
        sorted,
        input.officialTestMode ?? input.nsbScanMode,
        input.officialSortPriorities.length > 0,
      )
    }
    case 'officialScan':
      return officialRows(input.officialScan, [], input.officialScanMode ?? input.nsbScanMode)
    case 'nsb': {
      // 与 v1 对齐：仅当存在 NSB 测速结果才输出速度列，否则未测速行统一 `-`。
      const merged = mergedNsbResults(input)
      const sorted =
        input.nsbSortPriorities.length > 0
          ? sortNSBResultsByPriorities(merged, input.nsbSortPriorities)
          : merged
      return nsbRows(sorted, input.nsbScanMode, input.nsbSpeed.length > 0)
    }
    default:
      return []
  }
}

/** 来源对应的合格阈值：官方取 `official.speed.minMB`，非标取 `nsb.speed.minMB`。 */
export function exportSpeedMin(source: ExportSource, config: ConfigFile | null): number {
  const value =
    source === 'nsb' ? config?.nsb?.speed?.minMB : config?.official?.speed?.minMB
  return typeof value === 'number' && value > 0 ? value : 0.1
}

/** 从已保存配置读取导出表单；缺省或非法值回退可展示的默认项。 */
export function exportFormFromConfig(config: ConfigFile | null): ExportForm {
  const saved = config?.output?.export
  if (!saved) {
    return { ...DEFAULT_EXPORT_FORM }
  }
  return {
    format: saved.format === 'csv' ? 'csv' : 'txt',
    file: saved.file ?? '',
    fields: saved.fields ?? '',
    custom: saved.custom ?? '',
    ipType:
      saved.ipType === 'ipv4' || saved.ipType === 'ipv6' ? saved.ipType : 'all',
    qualified:
      saved.qualified === 'qualified' || saved.qualified === 'unqualified'
        ? saved.qualified
        : 'all',
    v6Bracket: Boolean(saved.v6Bracket),
    separator: saved.separator ?? '',
    startRow:
      typeof saved.startRow === 'number' && Number.isSafeInteger(saved.startRow)
        ? saved.startRow
        : 1,
    endRow:
      typeof saved.endRow === 'number' && Number.isSafeInteger(saved.endRow) ? saved.endRow : 0,
    latencyMax:
      typeof saved.latencyMax === 'number' && Number.isSafeInteger(saved.latencyMax)
        ? saved.latencyMax
        : null,
    lossMax:
      typeof saved.lossMax === 'number' && Number.isFinite(saved.lossMax) ? saved.lossMax : null,
    speedMin:
      typeof saved.speedMin === 'number' && Number.isFinite(saved.speedMin) ? saved.speedMin : null,
  }
}
