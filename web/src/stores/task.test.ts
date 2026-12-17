import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { TaskEndedPayload, TaskSnapshot } from '../lib/ws/protocol'
import { useTaskStore } from './task'

/** 构造任务快照（只填必要字段）。 */
function snapshot(overrides: Partial<TaskSnapshot> = {}): TaskSnapshot {
  return {
    label: '官方扫描',
    mode: 'official',
    phase: '扫描中',
    message: '',
    current: 0,
    total: 0,
    percent: 0,
    resultCount: 0,
    speedCount: 0,
    scanTotal: 0,
    scanSuccess: 0,
    scanFailed: 0,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: 0,
    running: true,
    startedAt: '',
    updatedAt: '',
    ...overrides,
  }
}

/** 构造任务结束负载。 */
function ended(outcome: TaskEndedPayload['outcome'], overrides: Partial<TaskSnapshot> = {}): TaskEndedPayload {
  return { outcome, snapshot: snapshot({ running: false, ...overrides }) }
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('task store', () => {
  it('进度快照更新 current 与 running', () => {
    const store = useTaskStore()
    store.applyProgress(snapshot({ percent: 40 }))
    expect(store.current?.percent).toBe(40)
    expect(store.running).toBe(true)
  })

  it('结束事件写入 lastEnded/current/history 并清除匹配后台任务', () => {
    const store = useTaskStore()
    store.setBackground(snapshot())
    store.applyEnded(ended('complete', { percent: 100 }))

    expect(store.lastEnded?.outcome).toBe('complete')
    expect(store.current?.running).toBe(false)
    expect(store.history).toHaveLength(1)
    expect(store.background).toBeNull()
  })

  it('不匹配的后台任务保留', () => {
    const store = useTaskStore()
    store.setBackground(snapshot({ label: '非标扫描', mode: 'nsb' }))
    store.applyEnded(ended('stopped'))
    expect(store.background).not.toBeNull()
  })

  it('历史按上限裁剪', () => {
    const store = useTaskStore()
    store.setHistoryLimit(2)
    for (let index = 0; index < 4; index += 1) {
      store.applyEnded(ended('complete', { percent: index, startedAt: `t${index}` }))
    }
    expect(store.history).toHaveLength(2)
    expect(store.history[0].snapshot.percent).toBe(3)
  })

  it('同一任务同一 outcome 的重复结束事件只处理一次', () => {
    const store = useTaskStore()
    const payload = ended('complete', { startedAt: 't1', percent: 100 })
    store.applyEnded(payload)
    store.applyEnded({ ...payload, snapshot: { ...payload.snapshot, percent: 99 } })

    expect(store.history).toHaveLength(1)
    expect(store.current?.percent).toBe(100)
  })

  it('乱序到达后延迟重复不会重复入历史或回退 current', () => {
    const store = useTaskStore()
    store.applyEnded(ended('complete', { startedAt: 't2', percent: 100 }))
    store.applyEnded(ended('stopped', { startedAt: 't1', percent: 50 }))

    // t2 的重复事件延迟到达：既不能再次入历史，也不能把 current 回退到旧快照。
    store.applyEnded(ended('complete', { startedAt: 't2', percent: 100 }))

    expect(store.history).toHaveLength(2)
    expect(store.lastEnded?.snapshot.startedAt).toBe('t1')
    expect(store.current?.startedAt).toBe('t1')
  })

  it('去重窗口固定为 50，不随 historyLimit 收缩', () => {
    const store = useTaskStore()
    store.setHistoryLimit(1)
    store.applyEnded(ended('complete', { startedAt: 't1' }))
    store.applyEnded(ended('complete', { startedAt: 't2' }))

    // 历史已裁剪到 1 条，但 t1 的键仍在固定去重窗口内。
    store.applyEnded(ended('complete', { startedAt: 't1' }))

    expect(store.history).toHaveLength(1)
    expect(store.history[0].snapshot.startedAt).toBe('t2')
    expect(store.current?.startedAt).toBe('t2')
  })

  it('去重窗口达到上限后淘汰最旧键，仍保留最近 50 条', () => {
    const store = useTaskStore()
    for (let index = 1; index <= 51; index += 1) {
      store.applyEnded(ended('complete', { startedAt: `k${index}` }))
    }

    // k2 属最近 50 条（k2..k51），重复到达应被去重忽略；若窗口被误改为 2 则此处会失败。
    store.applyEnded(ended('complete', { startedAt: 'k2' }))
    expect(store.current?.startedAt).toBe('k51')

    // 最旧的 k1 已随窗口淘汰，重复到达视为新事件重新处理。
    store.applyEnded(ended('complete', { startedAt: 'k1' }))
    expect(store.current?.startedAt).toBe('k1')
    expect(store.history[0].snapshot.startedAt).toBe('k1')
    expect(store.history).toHaveLength(50)
  })

  it('clear 重置全部任务状态', () => {
    const store = useTaskStore()
    store.applyProgress(snapshot())
    store.setBackground(snapshot())
    store.applyEnded(ended('panic'))

    store.clear()
    expect(store.current).toBeNull()
    expect(store.background).toBeNull()
    expect(store.lastEnded).toBeNull()
    expect(store.history).toHaveLength(0)
  })
})
