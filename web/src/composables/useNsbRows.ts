import { computed, ref, watch, type ComputedRef, type Ref } from 'vue'
import {
  mergeNSBSpeed,
  nsbRowVisible,
  sortNSBRows,
  type NSBForm,
  type NSBIPTypeFilter,
  type NSBQualifiedFilter,
} from '../lib/nsb'
import {
  buildRetainedNsbProgress,
  mergeNsbProgress,
  resolveSpeedOwner,
} from '../lib/progress'
import { sortNSBResultsByPriorities } from '../lib/resultSort'
import type { NSBResult, TaskSnapshot } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useTaskStore } from '../stores/task'

/** 非标页派生行与任务进度。 */
export interface NSBRowsApi {
  mergedRows: ComputedRef<NSBResult[]>
  visibleRows: ComputedRef<NSBResult[]>
  /** 主线进度卡片（扫描/测速，保留扫描基准并叠加测速统计）。 */
  nsbProgress: ComputedRef<TaskSnapshot | null>
  /** 独立链路复验进度卡片；仅在链路复验任务运行期间展示。 */
  nsbReallinkProgress: ComputedRef<TaskSnapshot | null>
  nsbRunning: ComputedRef<boolean>
  otherRunning: ComputedRef<boolean>
  hasResults: ComputedRef<boolean>
  dismissProgress: () => void
}

/** 结果 store 类型别名，供内部辅助函数复用。 */
type ResultsApi = ReturnType<typeof useResultsStore>
/** 进度 store 类型别名。 */
type ProgressApi = ReturnType<typeof useProgressStore>
/** 任务 store 类型别名。 */
type TaskApi = ReturnType<typeof useTaskStore>

/**
 * 合并非标测试结果与测速行，并按三级优先级或默认延迟升序排序。
 *
 * @param results 结果 store。
 * @param minMB 测速合格阈值（MB/s）。
 * @returns 合并排序后的非标结果行。
 */
function computeMergedNsbRows(results: ResultsApi, minMB: number): NSBResult[] {
  const merged = mergeNSBSpeed(results.nsb, results.speedFor('nsb'), minMB)
  // 用户应用三级排序后按优先级排序，否则保持默认（延迟升序）。
  return results.nsbSortPriorities.length > 0
    ? sortNSBResultsByPriorities(merged, results.nsbSortPriorities)
    : sortNSBRows(merged)
}

/**
 * 任务快照是否归属非标页展示。
 *
 * 复验在非标页发起并作用于非标结果，故其进度与运行态也归属本页，从而禁用
 * 开始/表单并展示“链路复验进度”。
 */
function isNsbOwnedSnapshot(snapshot: TaskSnapshot | null, speedOwnedByNsb: boolean): boolean {
  return (
    snapshot?.mode === 'nsb' ||
    snapshot?.mode === 'reallink' ||
    (snapshot?.mode === 'speed' && speedOwnedByNsb)
  )
}

/**
 * 合成非标主线进度展示快照。
 *
 * - 非标扫描/归属非标的测速：展示实时快照并叠加保留基准；
 * - 链路复验运行中：隐藏主线卡片，仅展示独立复验卡片；
 * - 链路复验结束后（成功/失败/停止）：恢复主线卡片，按保留的扫描/测速基准展示。
 */
function buildNsbMainProgress(
  snapshot: TaskSnapshot,
  progress: ProgressApi,
  speedOwnedByNsb: boolean,
): TaskSnapshot | null {
  if (snapshot.mode === 'nsb' || (snapshot.mode === 'speed' && speedOwnedByNsb)) {
    return mergeNsbProgress(snapshot, {
      scan: progress.nsbScan,
      speed: progress.nsbSpeed,
    })
  }
  if (snapshot.mode === 'reallink') {
    // 复验运行中隐藏主线卡片，结束（success/failure/stopped/panic）后恢复。
    if (snapshot.running) {
      return null
    }
    return buildRetainedNsbProgress({
      scan: progress.nsbScan,
      speed: progress.nsbSpeed,
    })
  }
  return null
}

/**
 * 注册非标进度基准同步 watcher（须在 setup 内调用）。
 *
 * 使用 `flush: 'sync'` 确保 computed 读取到最新保留统计，避免测速快照的 0 值扫描
 * 字段覆盖已完成的非标扫描基准；链路复验快照单独保存供独立卡片展示。
 */
function registerNsbProgressRecording(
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
      if (snapshot.mode === 'nsb') {
        progress.recordNsbScan(snapshot)
      } else if (
        snapshot.mode === 'speed' &&
        resolveSpeedOwner(snapshot, results.speedOwner) === 'nsb'
      ) {
        progress.recordNsbSpeed(snapshot)
      } else if (snapshot.mode === 'reallink') {
        progress.recordNsbReallink(snapshot)
      }
    },
    { immediate: true, flush: 'sync' },
  )
}

/**
 * 注册非标进度本地隐藏恢复 watcher（须在 setup 内调用）。
 *
 * 新运行任务或任何结束事件到达时恢复被本地隐藏的进度。
 */
function registerNsbProgressVisibility(
  task: TaskApi,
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
    () => {
      progressDismissed.value = false
    },
  )
}

/**
 * 非标结果派生与进度可见性。
 *
 * 行默认按延迟升序，应用三级排序后按用户优先级；NSB 测速结果按 `ip:port` 合并
 * （last-wins）。清空结果时本地隐藏旧进度而不调用 task.clear，避免误清官方任务历史。
 */
export function useNsbRows(
  form: Ref<NSBForm>,
  ipTypeFilter: Ref<NSBIPTypeFilter>,
  qualifiedFilter: Ref<NSBQualifiedFilter>,
): NSBRowsApi {
  const task = useTaskStore()
  const results = useResultsStore()
  const progress = useProgressStore()
  const progressDismissed = ref(false)
  const minMB = computed(() => form.value.speedMinMB ?? 0.1)
  const mergedRows = computed(() => computeMergedNsbRows(results, minMB.value))
  const visibleRows = computed(() =>
    mergedRows.value.filter((row) =>
      nsbRowVisible(row, ipTypeFilter.value, qualifiedFilter.value, minMB.value),
    ),
  )
  /**
   * 当前测速任务是否归属非标页。
   *
   * 与结束事件共用 `resolveSpeedOwner`（合法 `params.section` 优先 → 回退
   * `results.speedOwner` → 默认官方），保证进行中进度展示、记录与结束清空归属一致。
   */
  const speedOwnedByNsb = computed(
    () =>
      task.current?.mode === 'speed' &&
      resolveSpeedOwner(task.current, results.speedOwner) === 'nsb',
  )
  /** 当前是否由非标页展示：nsb 任务、链路复验任务，或归属非标的测速任务。 */
  const ownedByNsb = computed(() =>
    isNsbOwnedSnapshot(task.current, speedOwnedByNsb.value),
  )
  const nsbProgress = computed(() => {
    if (progressDismissed.value) {
      return null
    }
    const snapshot = task.current
    return snapshot ? buildNsbMainProgress(snapshot, progress, speedOwnedByNsb.value) : null
  })
  /**
   * 独立链路复验卡片：仅当当前任务仍是运行中的 reallink 时展示。
   *
   * 复验结束（成功完成、失败、主动停止或异常）后 task.current 更新为终态快照，
   * 此时隐藏复验卡片并由主线卡片恢复展示；清空结果重置 `nsbReallink` 也会隐藏。
   */
  const nsbReallinkProgress = computed(() => {
    if (progressDismissed.value) {
      return null
    }
    const snapshot = task.current
    if (snapshot?.mode !== 'reallink' || !snapshot.running) {
      return null
    }
    return progress.nsbReallink ?? snapshot
  })
  const nsbRunning = computed(() => task.running && ownedByNsb.value)
  const otherRunning = computed(() => task.running && !ownedByNsb.value)
  const hasResults = computed(() => mergedRows.value.length > 0)

  /** 本地隐藏当前进度；下一次进度/结束事件会自动恢复。 */
  function dismissProgress(): void {
    progressDismissed.value = true
  }

  registerNsbProgressRecording(task, results, progress)
  registerNsbProgressVisibility(task, progressDismissed)

  return {
    mergedRows,
    visibleRows,
    nsbProgress,
    nsbReallinkProgress,
    nsbRunning,
    otherRunning,
    hasResults,
    dismissProgress,
  }
}
