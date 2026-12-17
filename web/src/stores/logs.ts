import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type { LogEntry, LogLevel } from '../lib/ws/protocol'

/** 默认日志缓冲区上限。 */
export const DEFAULT_LOG_LIMIT = 1000

/** 日志过滤级别（all 表示不过滤）。 */
export type LogLevelFilter = LogLevel | 'all'

/** 带稳定内部 id 的日志条目；id 单调递增，供列表 `:key` 使用，避免裁剪后整表重建。 */
export type LogEntryWithId = LogEntry & { id: number }

/**
 * 运行日志 store：有界缓冲与按级别过滤。
 *
 * entries 保留按到达顺序的最近 N 条；filtered 只用于展示，不修改源数据。
 * 每条记录在入队时分配单调递增的内部 `id`（不随缓冲裁剪/清空重置），用于稳定列表 key。
 */
export const useLogsStore = defineStore('logs', () => {
  const entries = ref<LogEntryWithId[]>([])
  const limit = ref(DEFAULT_LOG_LIMIT)
  const level = ref<LogLevelFilter>('all')

  /** 下一条日志的内部 id；单调递增，跨裁剪与清空保持唯一。 */
  let nextId = 1

  /** 当前展示的日志（按级别过滤）。 */
  const filtered = computed<LogEntryWithId[]>(() => {
    if (level.value === 'all') {
      return entries.value
    }
    return entries.value.filter((entry) => entry.level === level.value)
  })

  /** 追加一条日志并分配稳定 id；超出上限时丢弃最旧记录。 */
  function push(entry: LogEntry): void {
    entries.value.push({ ...entry, id: nextId })
    nextId += 1
    const overflow = entries.value.length - limit.value
    if (overflow > 0) {
      entries.value.splice(0, overflow)
    }
  }

  /** 清空日志。 */
  function clear(): void {
    entries.value = []
  }

  /** 设置展示级别。 */
  function setLevel(next: LogLevelFilter): void {
    level.value = next
  }

  /** 调整缓冲上限；调小后立即裁剪。 */
  function setLimit(next: number): void {
    limit.value = Math.max(1, Math.floor(next))
    const overflow = entries.value.length - limit.value
    if (overflow > 0) {
      entries.value.splice(0, overflow)
    }
  }

  return { entries, limit, level, filtered, push, clear, setLevel, setLimit }
})
