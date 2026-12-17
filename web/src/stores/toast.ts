import { ref } from 'vue'
import { defineStore } from 'pinia'

/** 提示语气。 */
export type ToastTone = 'success' | 'error' | 'info'

/** 单条提示。 */
export interface ToastItem {
  id: number
  tone: ToastTone
  message: string
  duration: number
}

/** 默认提示停留时长（毫秒）。 */
export const DEFAULT_TOAST_DURATION = 3200

/**
 * 提示 store：集中管理提示队列与自动消失定时器。
 *
 * 状态与计时器都在 store 闭包内，避免模块级可变全局。
 */
export const useToastStore = defineStore('toast', () => {
  const items = ref<ToastItem[]>([])
  const timers = new Map<number, ReturnType<typeof setTimeout>>()
  let sequence = 0

  /** 移除指定提示并清理其定时器。 */
  function dismiss(id: number): void {
    const timer = timers.get(id)
    if (timer !== undefined) {
      clearTimeout(timer)
      timers.delete(id)
    }
    items.value = items.value.filter((item) => item.id !== id)
  }

  /** 追加一条提示；duration=0 表示不自动消失。返回提示 id。 */
  function push(tone: ToastTone, message: string, duration = DEFAULT_TOAST_DURATION): number {
    sequence += 1
    const id = sequence
    items.value.push({ id, tone, message, duration })
    if (duration > 0) {
      timers.set(
        id,
        setTimeout(() => dismiss(id), duration),
      )
    }
    return id
  }

  /** 清空全部提示。 */
  function clear(): void {
    for (const timer of timers.values()) {
      clearTimeout(timer)
    }
    timers.clear()
    items.value = []
  }

  return { items, push, dismiss, clear }
})
