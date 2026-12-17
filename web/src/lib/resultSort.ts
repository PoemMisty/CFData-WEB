/*
 * 结果三级排序纯逻辑。
 *
 * 复刻 v1 “筛选排序”的排序语义：可在丢包率、延迟、网速中按选择顺序组合最多三级
 * 优先级；丢包率与延迟按从低到高，网速按可用且从高到低（未测速排在测速失败之前）。
 * 无法解析的数值统一排到末尾。排序稳定，等值项保持原始到达顺序。
 *
 * 该模块同时被表格展示与导出/复制/上传复用，确保三者顺序一致。
 */

import type { NSBResult, TestResult } from './ws/protocol'

/** 可排序指标：丢包率、延迟、网速。 */
export type SortMetric = 'loss' | 'latency' | 'speed'

/** 全部可排序指标（用于渲染优先级下拉）。 */
export const SORT_METRICS: readonly SortMetric[] = ['loss', 'latency', 'speed']

/** 指标中文标签。 */
export const SORT_METRIC_LABELS: Record<SortMetric, string> = {
  loss: '丢包率',
  latency: '延迟',
  speed: '网速',
}

/** 一个结果用于排序的标准化字段。 */
export interface SortFieldValues {
  /** 丢包率展示文本（可为百分比字符串或小数形式）。 */
  lossRate: string
  /** 延迟展示文本；官方为 [min,max,avg]，非标为单值。 */
  latency: string | readonly string[]
  /** 网速展示文本（如 "12.34MB/s"、"未测速"）。 */
  speed: string
}

/** 无法解析时使用的最大安全整数，确保其排在有效值之后。 */
const INVALID = Number.MAX_SAFE_INTEGER

/**
 * 规范化优先级列表：过滤非法值、按首次出现去重、最多保留三项。
 *
 * 与 v1 `getSortPriorities` 一致：重复选择不会重复参与比较，先出现者优先。
 */
export function normalizeSortPriorities(values: readonly string[]): SortMetric[] {
  const result: SortMetric[] = []
  for (const value of values) {
    if ((value === 'loss' || value === 'latency' || value === 'speed') && !result.includes(value)) {
      result.push(value)
    }
  }
  return result.slice(0, 3)
}

/** 把数值展示文本解析为排序值；去掉百分号与 ms 后缀，无法解析返回 INVALID。 */
function parseSortNumber(value: string | null | undefined): number {
  const text = String(value ?? '')
    .trim()
    .replace('%', '')
    .replace(/ms$/i, '')
    .trim()
  const parsed = Number.parseFloat(text)
  return Number.isFinite(parsed) ? parsed : INVALID
}

/** 解析网速：rank=0 有效（值越大越靠前），rank=1 未测速，rank=2 测速失败。 */
function parseSortSpeed(value: string | null | undefined): { rank: number; value: number } {
  const text = String(value ?? '').trim()
  if (text === '' || text === '-' || text === '未测速') {
    return { rank: 1, value: 0 }
  }
  if (text.includes('MB/s')) {
    const parsed = Number.parseFloat(text)
    if (Number.isFinite(parsed)) {
      return { rank: 0, value: parsed }
    }
  }
  return { rank: 2, value: 0 }
}

/** 比较延迟：逐分量升序；官方按 [min,max,avg]，非标按单值。 */
function compareLatency(a: SortFieldValues['latency'], b: SortFieldValues['latency']): number {
  const left = Array.isArray(a) ? a : [a]
  const right = Array.isArray(b) ? b : [b]
  const length = Math.max(left.length, right.length)
  for (let i = 0; i < length; i += 1) {
    const leftValue = parseSortNumber(left[i])
    const rightValue = parseSortNumber(right[i])
    if (leftValue !== rightValue) {
      return leftValue - rightValue
    }
  }
  return 0
}

/** 比较单个指标。 */
function compareMetric(a: SortFieldValues, b: SortFieldValues, metric: SortMetric): number {
  switch (metric) {
    case 'loss':
      return parseSortNumber(a.lossRate) - parseSortNumber(b.lossRate)
    case 'latency':
      return compareLatency(a.latency, b.latency)
    case 'speed': {
      const left = parseSortSpeed(a.speed)
      const right = parseSortSpeed(b.speed)
      if (left.rank !== right.rank) {
        return left.rank - right.rank
      }
      // 仅有效网速按数值从高到低；未测速/失败内部保持等值，交由下一优先级决定。
      if (left.rank === 0 && left.value !== right.value) {
        return right.value - left.value
      }
      return 0
    }
  }
}

/** 按优先级比较两组标准化字段；全部相等返回 0。 */
export function compareSortFields(
  a: SortFieldValues,
  b: SortFieldValues,
  priorities: readonly SortMetric[],
): number {
  for (const metric of priorities) {
    const result = compareMetric(a, b, metric)
    if (result !== 0) {
      return result
    }
  }
  return 0
}

/**
 * 按优先级稳定排序任意列表。
 *
 * priorities 为空时原样返回副本（保持默认排序由调用方另行处理）。排序键相同时
 * 退回原始索引，保证稳定。
 */
export function sortByPriorities<T>(
  items: readonly T[],
  priorities: readonly SortMetric[],
  fields: (item: T) => SortFieldValues,
): T[] {
  if (priorities.length === 0) {
    return [...items]
  }
  return items
    .map((item, index) => ({ item, index }))
    .sort((left, right) => {
      const result = compareSortFields(fields(left.item), fields(right.item), priorities)
      return result !== 0 ? result : left.index - right.index
    })
    .map((entry) => entry.item)
}

/** 构造官方详细测试的排序字段。 */
export function testSortFields(item: TestResult): SortFieldValues {
  return {
    lossRate: `${(item.lossRate || 0) * 100}%`,
    latency: [item.minLatency, item.maxLatency, item.avgLatency],
    speed: item.speed,
  }
}

/** 构造非标结果的排序字段。 */
export function nsbSortFields(item: NSBResult): SortFieldValues {
  return {
    lossRate: item.lossRate ?? '',
    latency: item.latency ?? '',
    speed: item.speed ?? '',
  }
}

/** 按优先级排序官方详细测试行。 */
export function sortTestResultsByPriorities(
  rows: readonly TestResult[],
  priorities: readonly SortMetric[],
): TestResult[] {
  return sortByPriorities(rows, priorities, testSortFields)
}

/** 按优先级排序非标结果行。 */
export function sortNSBResultsByPriorities(
  rows: readonly NSBResult[],
  priorities: readonly SortMetric[],
): NSBResult[] {
  return sortByPriorities(rows, priorities, nsbSortFields)
}
