import { computed, type ComputedRef, type Ref } from 'vue'
import { dcKey, summarizeDataCenters, type DataCenterSummary } from '../lib/official'
import type { ScanResult, TestResult } from '../lib/ws/protocol'

/** 官方页数据中心派生汇总。 */
export interface OfficialDataCentersApi {
  /** 按数据中心聚合的扫描汇总；无扫描结果时为空数组。 */
  dcSummary: ComputedRef<DataCenterSummary[]>
  /** 已有测试结果的数据中心键（去重保序），用于控制“测速”可用性。 */
  speedableDcs: ComputedRef<string[]>
}

/**
 * 官方页数据中心派生数据。
 *
 * @param scanResults 已排序的扫描结果，用于按数据中心聚合出 DC 卡片。
 * @param mergedTestRows 合并测速后的全部测试行，用于统计“已有测试结果”的数据中心。
 * @returns `dcSummary` 与 `speedableDcs` 两个只读派生值，键名与页面既有 API 一致。
 *
 * `dcSummary` 的分组键和 `speedableDcs` 的元素统一使用归一化 `dcKey`，保证同一
 * 数据中心在 DC 卡片、详细测试表与测速可用性判断中键值一致；去重集合只在各
 * computed 内部创建，不引入跨调用共享状态。
 */
export function useOfficialDataCenters(
  scanResults: Ref<ScanResult[]>,
  mergedTestRows: Ref<TestResult[]>,
): OfficialDataCentersApi {
  /** 按数据中心聚合的扫描汇总；无扫描结果时为空数组。 */
  const dcSummary = computed(() => summarizeDataCenters(scanResults.value))
  /** 已有测试结果的数据中心键（去重保序），用于控制“测速”可用性。 */
  const speedableDcs = computed(() => {
    const seen = new Set<string>()
    const keys: string[] = []
    for (const row of mergedTestRows.value) {
      const key = dcKey(row.dc)
      if (!seen.has(key)) {
        seen.add(key)
        keys.push(key)
      }
    }
    return keys
  })

  return { dcSummary, speedableDcs }
}
