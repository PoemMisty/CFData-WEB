import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type { TaskEndedPayload, TaskSnapshot } from '../lib/ws/protocol'

/** 默认任务结束历史条数上限。 */
export const DEFAULT_TASK_HISTORY_LIMIT = 50

/**
 * 结束事件去重键的固定保留条数。
 *
 * 独立于 `historyLimit`：调用 setHistoryLimit 收缩历史时，去重窗口仍保留最近
 * 50 条键，避免旧重复事件在历史被裁剪后重新入列。集合按插入顺序淘汰最旧键。
 */
const ENDED_KEY_LIMIT = 50

/**
 * 任务 store：当前任务、后台任务与结束历史。
 *
 * 各命名空间（official/nsb/compact/reallink/speed）的进度与完成事件
 * 共用同一 reducer，具体模式由 snapshot.mode 区分。
 */
export const useTaskStore = defineStore('task', () => {
  const current = ref<TaskSnapshot | null>(null)
  const background = ref<TaskSnapshot | null>(null)
  const lastEnded = ref<TaskEndedPayload | null>(null)
  const history = ref<TaskEndedPayload[]>([])
  const historyLimit = ref(DEFAULT_TASK_HISTORY_LIMIT)
  /** 已处理结束事件的 `startedAt|outcome` 键，按插入顺序保留最近若干条。 */
  const endedKeys = new Set<string>()

  /** 是否有任务正在运行。 */
  const running = computed(() => current.value?.running === true)

  /** 应用进度快照。 */
  function applyProgress(snapshot: TaskSnapshot): void {
    current.value = snapshot
  }

  /** 应用主动查询到的当前快照。 */
  function applySnapshot(snapshot: TaskSnapshot): void {
    current.value = snapshot
  }

  /** 设置或清除后台任务快照。 */
  function setBackground(snapshot: TaskSnapshot | null): void {
    background.value = snapshot
  }

  /**
   * 应用任务结束事件，并清除匹配的后台任务。
   *
   * 去重：以 `startedAt|outcome` 为键记录最近处理过的结束事件，兼容乱序/延迟到达
   * 的重复事件（后端可能同时下发命名空间 complete 与 task/ended）。命中重复时
   * 直接忽略，避免重复入历史，也避免旧快照回退 current。
   */
  function applyEnded(payload: TaskEndedPayload): void {
    const key = endedKey(payload)
    if (endedKeys.has(key)) {
      return
    }
    endedKeys.add(key)
    if (endedKeys.size > ENDED_KEY_LIMIT) {
      const oldest = endedKeys.values().next().value
      if (oldest !== undefined) {
        endedKeys.delete(oldest)
      }
    }
    lastEnded.value = payload
    current.value = payload.snapshot
    history.value.unshift(payload)
    const overflow = history.value.length - historyLimit.value
    if (overflow > 0) {
      history.value.splice(historyLimit.value, overflow)
    }
    if (background.value && isSameTask(background.value, payload.snapshot)) {
      background.value = null
    }
  }

  /** 清空任务状态与历史。 */
  function clear(): void {
    current.value = null
    background.value = null
    lastEnded.value = null
    history.value = []
    endedKeys.clear()
  }

  /** 调整历史上限并立即裁剪。 */
  function setHistoryLimit(next: number): void {
    historyLimit.value = Math.max(1, Math.floor(next))
    if (history.value.length > historyLimit.value) {
      history.value.splice(historyLimit.value)
    }
  }

  return {
    current,
    background,
    lastEnded,
    history,
    historyLimit,
    running,
    applyProgress,
    applySnapshot,
    setBackground,
    applyEnded,
    clear,
    setHistoryLimit,
  }
})

/** 判断两个快照是否属于同一任务（标签+模式）。 */
function isSameTask(left: TaskSnapshot, right: TaskSnapshot): boolean {
  return left.label === right.label && left.mode === right.mode
}

/** 生成结束事件去重键：同一 startedAt 且同一 outcome 视为同一事件。 */
function endedKey(payload: TaskEndedPayload): string {
  return `${payload.snapshot.startedAt}|${payload.outcome}`
}
