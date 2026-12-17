import { computed, ref, watch, type ComputedRef, type Ref } from 'vue'
import { dcKey, dcLabel } from '../lib/official'
import type { TestResult } from '../lib/ws/protocol'

/** 官方详细测试表的 DC 下拉筛选状态与派生行。 */
export interface OfficialTestDcApi {
  /** 当前 DC 下拉筛选值；`all` 表示全部数据中心。 */
  testDc: Ref<string>
  /** DC 下拉选项：首项“全部数据中心”，其余按归一化键去重并排序。 */
  testDcOptions: ComputedRef<Array<{ value: string; label: string }>>
  /** 批量测速作用行：跟随 DC 筛选，但不受合格过滤影响。 */
  scopedTestRows: ComputedRef<TestResult[]>
  /** 表格实际展示行：同时受合格过滤与 DC 筛选约束。 */
  visibleTestRows: ComputedRef<TestResult[]>
}

/**
 * 官方详细测试的 DC 下拉筛选。
 *
 * @param mergedTestRows 合并测速后的全部测试行（不含合格过滤），用于生成下拉选项、
 *   统计批量测速范围；同时作为 DC 选项的数据源，保证选项不受合格过滤影响。
 * @param testRows 已应用合格过滤的测试行，用于计算最终展示行。
 *
 * 展示与筛选键统一使用归一化 `dcKey`（去空白、大写），label 用 `dcLabel(dcKey())`，
 * 因此 `'hkg '` 显示为 `HKG`、空 DC 显示“未知”，与选项值保持一致。结果清空或所选
 * DC 消失时回退 `all`，避免筛选停留在不存在的选项。
 */
export function useOfficialTestDc(
  mergedTestRows: Ref<TestResult[]>,
  testRows: Ref<TestResult[]>,
): OfficialTestDcApi {
  const testDc = ref<string>('all')

  /**
   * 从全部测试行按归一化 DC 键去重生成选项。
   *
   * 选项值即 `dcKey`，label 用归一化键再经 `dcLabel` 转展示文案；先收集再去重后
   * 按 label 稳定排序，最后插入“全部数据中心”哨兵项。
   */
  const testDcOptions = computed<Array<{ value: string; label: string }>>(() => {
    const seen = new Set<string>()
    const options: Array<{ value: string; label: string }> = []
    for (const row of mergedTestRows.value) {
      const key = dcKey(row.dc)
      if (seen.has(key)) {
        continue
      }
      seen.add(key)
      options.push({ value: key, label: dcLabel(key) })
    }
    options.sort((left, right) => left.label.localeCompare(right.label))
    return [{ value: 'all', label: '全部数据中心' }, ...options]
  })

  /** 批量测速/继续测速的作用范围：跟随 DC 下拉筛选，不受合格过滤影响。 */
  const scopedTestRows = computed(() =>
    testDc.value === 'all'
      ? mergedTestRows.value
      : mergedTestRows.value.filter((row) => dcKey(row.dc) === testDc.value),
  )

  /** 详细测试表实际展示行：先应用合格过滤（`testRows`），再按 DC 筛选。 */
  const visibleTestRows = computed(() =>
    testDc.value === 'all'
      ? testRows.value
      : testRows.value.filter((row) => dcKey(row.dc) === testDc.value),
  )

  // 结果清空或所选 DC 消失时回退“全部”，避免筛选停留在不存在的选项。
  watch(testDcOptions, (options) => {
    if (testDc.value !== 'all' && !options.some((option) => option.value === testDc.value)) {
      testDc.value = 'all'
    }
  })

  return { testDc, testDcOptions, scopedTestRows, visibleTestRows }
}
