import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { LogEntry } from '../lib/ws/protocol'
import { useLogsStore } from './logs'

/** 构造一条日志。 */
function entry(level: LogEntry['level'], message: string): LogEntry {
  return { time: '2026-01-01T00:00:00Z', level, message }
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('logs store', () => {
  it('按上限环形丢弃最旧记录', () => {
    const store = useLogsStore()
    store.setLimit(3)
    for (let index = 1; index <= 5; index += 1) {
      store.push(entry('info', `m${index}`))
    }
    expect(store.entries.map((item) => item.message)).toEqual(['m3', 'm4', 'm5'])
  })

  it('分配单调递增 id，裁剪后保留条目 id 不变', () => {
    const store = useLogsStore()
    store.setLimit(3)
    for (let index = 1; index <= 5; index += 1) {
      store.push(entry('info', `m${index}`))
    }
    const ids = store.entries.map((item) => item.id)
    expect(ids).toEqual([...ids].sort((a, b) => a - b))
    expect(new Set(ids).size).toBe(ids.length)
    expect(ids).toEqual([3, 4, 5])

    store.clear()
    store.push(entry('info', 'after'))
    // 清空后不重置 id，避免与旧 key 冲突。
    expect(store.entries[0].id).toBe(6)
  })

  it('按级别过滤且不影响源数据', () => {
    const store = useLogsStore()
    store.push(entry('info', 'a'))
    store.push(entry('error', 'b'))
    store.push(entry('error', 'c'))

    store.setLevel('error')
    expect(store.filtered.map((item) => item.message)).toEqual(['b', 'c'])
    expect(store.entries).toHaveLength(3)
  })

  it('调小上限立即裁剪，clear 清空', () => {
    const store = useLogsStore()
    store.setLimit(10)
    for (let index = 0; index < 5; index += 1) {
      store.push(entry('info', `m${index}`))
    }
    store.setLimit(2)
    expect(store.entries).toHaveLength(2)

    store.clear()
    expect(store.entries).toHaveLength(0)
  })
})
