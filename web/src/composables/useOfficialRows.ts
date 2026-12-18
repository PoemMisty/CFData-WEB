import { computed, ref, watch, type ComputedRef, type Ref } from 'vue'
import {
  filterTestRows,
  mergeTestAndSpeed,
  sortScanResults,
  sortTestResults,
  type OfficialForm,
  type TestFilter,
} from '../lib/official'
import {
  OFFICIAL_TEST_LABEL,
  mergeOfficialProgress,
  resolveSpeedOwner,
} from '../lib/progress'
import { sortTestResultsByPriorities } from '../lib/resultSort'
import type { ScanResult, TaskSnapshot, TestResult } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useTaskStore } from '../stores/task'

/** 官方页派生行与任务进度。 */
export interface OfficialRowsApi {
  scanResults: ComputedRef<ScanResult[]>
  mergedTestRows: ComputedRef<TestResult[]>
  testRows: ComputedRef<TestResult[]>
  compactResults: ComputedRef<ScanResult[]>
  officialProgress: ComputedRef<TaskSnapshot | null>
  officialRunning: ComputedRef<boolean>
  otherRunning: ComputedRef<boolean>
  hasResults: ComputedRef<boolean>
  /** 扫描结果卡片是否已收起；默认收起，可手动切换。 */
  scanCollapsed: Ref<boolean>
  /** 切换扫描结果卡片的收起/展开状态。 */
  toggleScan: () => void
  dismissProgress: () => void
}

/** 结果 store 类型别名，供内部辅助函数复用。 */
type ResultsApi = ReturnType<typeof useResultsStore>
/** 进度 store 类型别名。 */
type ProgressApi = ReturnType<typeof useProgressStore>
/** 任务 store 类型别名。 */
type TaskApi = ReturnType<typeof useTaskStore>

/**
 * 计算官方详细测试合并行：测速按 ip:port 合并进测试表，并按三级优先级或默认排序。
 *
 * @param results 结果 store（提供 officialTest/speed/officialSortPriorities）。
 * @returns 合并排序后的测试行。
 */
function computeMergedTestRows(results: ResultsApi): TestResult[] {
  const merged = mergeTestAndSpeed(results.officialTest, results.speedFor('official'))
  // 用户应用三级排序后按优先级排序，否则保持默认（平均延迟升序）。
  return results.officialSortPriorities.length > 0
    ? sortTestResultsByPriorities(merged, results.officialSortPriorities)
    : sortTestResults(merged)
}

/** 当前快照是否应由官方页进度卡片展示（正式/精简任务或归属官方的测速）。 */
function isOfficialProgressSnapshot(snapshot: TaskSnapshot, speedIsOfficial: boolean): boolean {
  return snapshot.mode === 'official' || snapshot.mode === 'compact' || speedIsOfficial
}

/** 当前快照是否归属官方的运行态（决定开始按钮 loading 与其他任务提示）。 */
function isOfficialRunningSnapshot(snapshot: TaskSnapshot, speedIsOfficial: boolean): boolean {
  return snapshot.mode === 'official' || speedIsOfficial
}

/**
 * 合成官方页展示进度；本地隐藏、空快照或归属其它页面时返回 null。
 *
 * @param snapshot 当前任务快照。
 * @param dismissed 用户是否在本页手动隐藏了进度。
 * @param speedIsOfficial 当前测速是否归属官方页。
 * @param progress 进度 store（提供保留的扫描/测试/测速统计）。
 * @returns 展示用进度快照或 null。
 */
function computeOfficialProgress(
  snapshot: TaskSnapshot | null,
  dismissed: boolean,
  speedIsOfficial: boolean,
  progress: ProgressApi,
): TaskSnapshot | null {
  if (!snapshot || dismissed) {
    return null
  }
  if (!isOfficialProgressSnapshot(snapshot, speedIsOfficial)) {
    return null
  }
  return mergeOfficialProgress(snapshot, {
    scan: progress.officialScan,
    testCount: progress.officialTestCount,
    speed: progress.officialSpeed,
  })
}

/**
 * 合成官方页运行态标记：本页是否运行、其它页是否运行。
 *
 * `compact`（地址库精简）不计入官方运行态，避免精简时误判官方运行或提示其他任务。
 *
 * @param running 全局任务是否运行。
 * @param snapshot 当前任务快照。
 * @param speedIsOfficial 当前测速是否归属官方页。
 * @returns 本页与其它页运行标记。
 */
function computeOfficialRunningFlags(
  running: boolean,
  snapshot: TaskSnapshot | null,
  speedIsOfficial: boolean,
): { officialRunning: boolean; otherRunning: boolean } {
  const owned = !!snapshot && isOfficialRunningSnapshot(snapshot, speedIsOfficial)
  return {
    officialRunning: running && owned,
    otherRunning: running && !!snapshot && snapshot.mode !== 'compact' && !owned,
  }
}

/**
 * 注册官方进度基准同步 watcher（须在 setup 内调用）。
 *
 * 使用 `flush: 'sync'` 保证同快照触发的 computed 先看到最新保留统计，避免详细
 * 测试/测速的 0 值字段短暂覆盖扫描基准；仅记录归属本页的官方任务与官方测速。
 */
function registerOfficialProgressRecording(
  task: TaskApi,
  results: ResultsApi,
  progress: ProgressApi,
): void {
  watch(
    () => task.current,
    (snapshot) => {
      if (!snapshot) {
        return
      }
      if (snapshot.mode === 'official') {
        if (snapshot.label === OFFICIAL_TEST_LABEL) {
          progress.recordOfficialTest(snapshot)
        } else {
          progress.recordOfficialScan(snapshot)
        }
      } else if (
        snapshot.mode === 'speed' &&
        resolveSpeedOwner(snapshot, results.speedOwner) === 'official'
      ) {
        progress.recordOfficialSpeed(snapshot)
      }
    },
    { immediate: true, flush: 'sync' },
  )
}

/**
 * 注册官方进度可见性与扫描收起状态 watcher（须在 setup 内调用）。
 *
 * 新运行任务/结束事件恢复被本地隐藏的进度；详细测试结束强制收起扫描结果卡；
 * 扫描结果长度归零时复位默认收起，使用同步 flush 避免同 tick 清空后立刻追加
 * 错过 N→0→M 归零瞬间而残留展开态。
 */
function registerOfficialProgressVisibility(
  task: TaskApi,
  scanResults: ComputedRef<ScanResult[]>,
  scanCollapsed: Ref<boolean>,
  progressDismissed: Ref<boolean>,
): void {
  watch(
    () => task.current,
    (next, previous) => {
      if (next !== previous && next?.running) {
        progressDismissed.value = false
      }
    },
  )
  watch(
    () => task.lastEnded,
    (ended) => {
      progressDismissed.value = false
      // “官方详细测试”结束时强制收起扫描结果：即使测试期间用户手动展开过，
      // 测试结束也让结果页回到默认收起，突出详细测试结果。按 mode+精确 label
      // 判定，避免扫描/测速任务误触发；当前无扫描结果时卡片本就不渲染。
      if (
        ended?.snapshot.mode === 'official' &&
        ended.snapshot.label === OFFICIAL_TEST_LABEL &&
        scanResults.value.length > 0
      ) {
        scanCollapsed.value = true
      }
    },
  )
  watch(
    () => scanResults.value.length,
    (length) => {
      if (length === 0) {
        scanCollapsed.value = true
      }
    },
    { flush: 'sync' },
  )
}

/**
 * 官方页结果派生与进度可见性。
 *
 * 扫描按延迟升序；测试默认按平均延迟升序，应用三级排序后按用户优先级。测速结果
 * 按 ip:port 合并进测试表。地址库精简命中（compact）单独成集合，不混入官方扫描/测试
 * 结果。清空结果时本地隐藏旧进度而不调用 task.clear，避免误清非官方任务历史。
 */
export function useOfficialRows(
  form: Ref<OfficialForm>,
  testFilter: Ref<TestFilter>,
): OfficialRowsApi {
  const task = useTaskStore()
  const results = useResultsStore()
  const progress = useProgressStore()
  const progressDismissed = ref(false)
  const scanCollapsed = ref(true)
  const scanResults = computed(() => sortScanResults(results.officialScan))
  const mergedTestRows = computed(() => computeMergedTestRows(results))
  const testRows = computed(() =>
    filterTestRows(mergedTestRows.value, testFilter.value, form.value.speedMinMB ?? 0.1),
  )
  /** 地址库精简命中：按到达顺序保留，单独展示、不并入官方扫描/测试。 */
  const compactResults = computed(() => results.compact)
  /**
   * 当前任务是否归属官方页展示。
   *
   * 测速任务与结束事件共用 `resolveSpeedOwner`：优先合法 `params.section`，缺失
   * 或非法才回退 `results.speedOwner`，仍无则默认为官方；避免进行中展示与结束
   * 清空归属不一致。
   */
  const speedIsOfficial = computed(
    () =>
      task.current?.mode === 'speed' &&
      resolveSpeedOwner(task.current, results.speedOwner) === 'official',
  )
  /**
   * 当前官方页展示的进度快照：用保留的扫描基准与测试/测速叠加统计合成，
   * 避免详情测试/测速的 0 值扫描字段覆盖扫描结果。
   */
  const officialProgress = computed(() =>
    computeOfficialProgress(
      task.current,
      progressDismissed.value,
      speedIsOfficial.value,
      progress,
    ),
  )
  const runningFlags = computed(() =>
    computeOfficialRunningFlags(task.running, task.current, speedIsOfficial.value),
  )
  const officialRunning = computed(() => runningFlags.value.officialRunning)
  const otherRunning = computed(() => runningFlags.value.otherRunning)
  const hasResults = computed(
    () =>
      scanResults.value.length > 0 ||
      mergedTestRows.value.length > 0 ||
      compactResults.value.length > 0,
  )

  /** 本地隐藏当前进度；下一次进度/结束事件会自动恢复。 */
  function dismissProgress(): void {
    progressDismissed.value = true
  }

  /** 手动切换扫描结果卡片收起状态；与 DC 下拉筛选互不影响。 */
  function toggleScan(): void {
    scanCollapsed.value = !scanCollapsed.value
  }

  registerOfficialProgressRecording(task, results, progress)
  registerOfficialProgressVisibility(task, scanResults, scanCollapsed, progressDismissed)

  return {
    scanResults,
    mergedTestRows,
    testRows,
    compactResults,
    officialProgress,
    officialRunning,
    otherRunning,
    hasResults,
    scanCollapsed,
    toggleScan,
    dismissProgress,
  }
}
