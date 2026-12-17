import { computed, type ComputedRef, type Ref } from 'vue'
import type { OfficialAction } from './useOfficialPending'
import type { ScanResult, TestResult } from '../lib/ws/protocol'
import { useConnectionStore } from '../stores/connection'
import { useTaskStore } from '../stores/task'

/** 官方页操作可用性（受连接、任务与本地 pending 共同约束）。 */
export interface OfficialAvailabilityApi {
  canStart: ComputedRef<boolean>
  canTest: ComputedRef<boolean>
  canSpeed: ComputedRef<boolean>
  canCompact: ComputedRef<boolean>
  canStop: ComputedRef<boolean>
}

/**
 * 计算官方页操作可用性。
 *
 * `canStart` 同时排除未连接、任务运行与本地 pending；测试/测速分别要求存在扫描
 * 结果/底层测试行（不受合格过滤影响）；精简与扫描同样只受连接、任务与 pending
 * 约束（不依赖既有结果），因此直接复用 `canStart`。停止仅要求已连接且任务运行。
 */
export function useOfficialAvailability(
  pending: Ref<OfficialAction | null>,
  scanResults: Ref<ScanResult[]>,
  mergedTestRows: Ref<TestResult[]>,
): OfficialAvailabilityApi {
  const connection = useConnectionStore()
  const task = useTaskStore()
  const canStart = computed(
    () => connection.connected && !task.running && pending.value === null,
  )
  const canTest = computed(() => canStart.value && scanResults.value.length > 0)
  const canSpeed = computed(() => canStart.value && mergedTestRows.value.length > 0)
  // 精简无额外前置条件，与扫描同构，直接复用 canStart 避免重复表达式漂移。
  const canCompact = canStart
  const canStop = computed(() => connection.connected && task.running)
  return { canStart, canTest, canSpeed, canCompact, canStop }
}
