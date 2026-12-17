import { computed, type ComputedRef, type Ref } from 'vue'
import type { NSBResult } from '../lib/ws/protocol'
import type { OfficialAction } from './useOfficialPending'
import { useConnectionStore } from '../stores/connection'
import { useTaskStore } from '../stores/task'

/** 非标页操作可用性（受连接、任务与本地 pending 共同约束）。 */
export interface NSBAvailabilityApi {
  canStart: ComputedRef<boolean>
  canSpeed: ComputedRef<boolean>
  /** 链路复验：已连接、无任务运行、无 pending，且存在非标结果。 */
  canReallink: ComputedRef<boolean>
  canStop: ComputedRef<boolean>
}

/**
 * 计算非标页操作可用性。
 *
 * `canStart` 排除未连接、任意任务运行与本地 pending；测速与链路复验均要求存在合并
 * 行（不受展示过滤影响）；停止仅要求已连接且任务运行。
 */
export function useNsbAvailability(
  pending: Ref<OfficialAction | null>,
  mergedRows: Ref<NSBResult[]>,
): NSBAvailabilityApi {
  const connection = useConnectionStore()
  const task = useTaskStore()
  const canStart = computed(
    () => connection.connected && !task.running && pending.value === null,
  )
  const canSpeed = computed(() => canStart.value && mergedRows.value.length > 0)
  // 复验以最近一次非标结果为目标，故与测速一样要求存在合并行；其余约束同开始。
  const canReallink = computed(() => canStart.value && mergedRows.value.length > 0)
  const canStop = computed(() => connection.connected && task.running)
  return { canStart, canSpeed, canReallink, canStop }
}
