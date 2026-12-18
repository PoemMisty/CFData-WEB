import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import {
  SPEED_ABNORMAL_FALLBACK_TEXT,
  SPEED_CLEARED_TOAST_TEXT,
  SPEED_RATE_LIMITED_TEXT,
  speedAbnormalToast,
} from '../lib/progress'
import type { TaskSnapshot } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useTaskStore } from '../stores/task'
import { useToastStore } from '../stores/toast'
import {
  handleSpeedLifecycleEnd,
  installSpeedEndedDispatcher,
} from './useSpeedEnded'

/** 构造测速结束快照夹具（默认一键测速 kind=all，全部失败）。 */
function snapshot(overrides: Partial<TaskSnapshot> = {}): TaskSnapshot {
  return {
    label: '测速',
    mode: 'speed',
    phase: '测速完成',
    message: '',
    current: 1,
    total: 1,
    percent: 100,
    resultCount: 0,
    speedCount: 0,
    scanTotal: 0,
    scanSuccess: 0,
    scanFailed: 0,
    speedTotal: 1,
    speedSuccess: 0,
    speedFailed: 1,
    speedQualified: 0,
    testCount: 0,
    dcCount: 0,
    running: false,
    startedAt: 'speed-1',
    updatedAt: 'u1',
    params: { kind: 'all' },
    ...overrides,
  }
}

/** 准备两个页面的结果行，便于验证归属隔离。 */
function seedResults(): void {
  const results = useResultsStore()
  results.append('officialScan', {
    ip: '1.1.1.1',
    port: 443,
    dc: '',
    dcCountry: '',
    region: '',
    city: '',
    latencyStr: '',
  })
  results.append('officialTest', {
    ip: '2.2.2.2',
    port: 443,
    dc: '',
    dcCountry: '',
    region: '',
    city: '',
    minLatency: '',
    maxLatency: '',
    avgLatency: '',
    lossRate: 0,
    speed: '',
  })
  results.append('nsb', { ip: '3.3.3.3', port: '443' })
  results.append('nsbSpeed', {
    ip: '3.3.3.3',
    port: 443,
    dc: '',
    dcCountry: '',
    region: '',
    city: '',
    minLatency: '',
    maxLatency: '',
    avgLatency: '',
    lossRate: 0,
    speed: '',
  })
  results.append('reallink', { ip: '4.4.4.4', port: '443' })
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('handleSpeedLifecycleEnd', () => {
  it('用户主动停止仅提示任务已停止，不清空结果也不标记失败提示', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'stopped',
      snapshot: snapshot({ phase: '测速失败', speedTotal: 2, speedFailed: 2 }),
    })

    expect(results.officialTest).toHaveLength(1)
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: false, nsb: false })
    expect(toast.items.map((item) => item.message)).toEqual(['任务已停止'])
  })

  it('一键官方测速全部失败只清官方结果，保留非标结果并展示全失败提示与持久条', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'complete',
      snapshot: snapshot({ speedTotal: 3, speedSuccess: 0, speedFailed: 3 }),
    })

    expect(results.officialTest).toEqual([])
    expect(results.officialSpeed).toEqual([])
    expect(results.officialScan).toHaveLength(1)
    expect(results.nsb).toHaveLength(1)
    expect(results.nsbSpeed).toHaveLength(1)
    expect(results.reallink).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: true, nsb: false })
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]).toEqual(
      expect.objectContaining({ tone: 'error', message: SPEED_CLEARED_TOAST_TEXT }),
    )
  })

  it('一键非标测速全部失败只清非标结果/测速/复验残留，保留官方结果', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('nsb', {
      outcome: 'complete',
      snapshot: snapshot({ speedTotal: 2, speedSuccess: 0, speedFailed: 2 }),
    })

    expect(results.nsb).toEqual([])
    expect(results.nsbSpeed).toEqual([])
    expect(results.reallink).toEqual([])
    expect(results.officialScan).toHaveLength(1)
    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: false, nsb: true })
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]?.message).toBe(SPEED_CLEARED_TOAST_TEXT)
  })

  it('task 级失败（phase=测速失败）不清空，按快照 message 或兜底展示错误 toast', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'complete',
      snapshot: snapshot({
        phase: '测速失败',
        message: '批量测速失败，请查看服务端日志',
        speedTotal: 2,
        speedFailed: 2,
      }),
    })
    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared.official).toBe(false)
    expect(toast.items[0]).toEqual(
      expect.objectContaining({ tone: 'error', message: '批量测速失败，请查看服务端日志' }),
    )

    handleSpeedLifecycleEnd('nsb', {
      outcome: 'complete',
      snapshot: snapshot({ phase: '测速失败', message: '', speedTotal: 1, speedFailed: 1 }),
    })
    expect(results.nsb).toHaveLength(1)
    expect(toast.items[1]).toEqual(
      expect.objectContaining({ tone: 'error', message: '测速失败' }),
    )
  })

  it('测速异常结束不清空结果，仅提示脱敏后的普通异常', () => {
    seedResults()
    const results = useResultsStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'panic',
      error: 'worker crashed',
      snapshot: snapshot({ running: true, speedSuccess: 1, speedFailed: 0 }),
    })

    expect(results.officialTest).toHaveLength(1)
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]).toEqual(
      expect.objectContaining({ tone: 'error', message: '任务异常：worker crashed' }),
    )
    expect(toast.items[0]?.message).not.toContain('前端结果已清空')
  })

  it('测速异常错误文本含代理 userinfo 时先脱敏且不附带清空指引', () => {
    expect(speedAbnormalToast('连接 socks5://user:p@ss@host:1080 失败')).toBe(
      '任务异常：连接 socks5://****@host:1080 失败',
    )
    expect(speedAbnormalToast('')).toBe(SPEED_ABNORMAL_FALLBACK_TEXT)
  })

  it('有成功的正常完成保留结果并使用页面成功文案', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'complete',
      snapshot: snapshot({ speedTotal: 2, speedSuccess: 1, speedFailed: 1, speedQualified: 0 }),
    })
    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared.official).toBe(false)
    expect(toast.items[0]?.message).toBe('官方测速完成')

    handleSpeedLifecycleEnd('nsb', {
      outcome: 'complete',
      snapshot: snapshot({ speedTotal: 2, speedSuccess: 1, speedFailed: 1 }),
    })
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared.nsb).toBe(false)
    expect(toast.items[1]?.message).toBe('非标测速完成')
  })

  it('单点/继续/数据中心测速全部失败时不清空，仅展示错误 toast', () => {
    for (const kind of ['single', 'continue', 'dc']) {
      setActivePinia(createPinia())
      seedResults()
      const results = useResultsStore()
      const progress = useProgressStore()
      const toast = useToastStore()

      handleSpeedLifecycleEnd('official', {
        outcome: 'complete',
        snapshot: snapshot({
          params: { kind },
          message: '批量测速完成，成功 0 个',
          speedTotal: 2,
          speedSuccess: 0,
          speedFailed: 2,
        }),
      })

      expect(results.officialTest).toHaveLength(1)
      expect(progress.speedCleared.official).toBe(false)
      expect(toast.items[0]).toEqual(
        expect.objectContaining({ tone: 'error', message: '批量测速完成，成功 0 个' }),
      )
    }
  })

  it('单点成功未达阈值不清空并提示完成', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'complete',
      snapshot: snapshot({
        params: { kind: 'single' },
        speedTotal: 1,
        speedSuccess: 1,
        speedFailed: 0,
        speedQualified: 0,
      }),
    })

    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared.official).toBe(false)
    expect(toast.items[0]?.message).toBe('官方测速完成')
  })

  it('限流提前停止只展示 V1 限流文案，即使一键测速全部失败也不清空', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('nsb', {
      outcome: 'complete',
      rateLimited: true,
      snapshot: snapshot({
        message: `批量测速完成，成功 0 个；${SPEED_RATE_LIMITED_TEXT}`,
        speedTotal: 2,
        speedSuccess: 0,
        speedFailed: 2,
      }),
    })

    expect(results.nsb).toHaveLength(1)
    expect(results.nsbSpeed).toHaveLength(1)
    expect(progress.speedCleared.nsb).toBe(false)
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]).toEqual(
      expect.objectContaining({ tone: 'info', message: SPEED_RATE_LIMITED_TEXT }),
    )
  })
})

describe('installSpeedEndedDispatcher 全局常驻调度', () => {
  it('无页面挂载仍按 speedOwner 处理一键全失败并在重复结束事件下去重', () => {
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    const stop = installSpeedEndedDispatcher(task)

    results.append('officialTest', {
      ip: '2.2.2.2',
      port: 443,
      dc: '',
      dcCountry: '',
      region: '',
      city: '',
      minLatency: '',
      maxLatency: '',
      avgLatency: '',
      lossRate: 0,
      speed: '',
    })
    results.append('nsb', { ip: '3.3.3.3', port: '443' })
    results.setSpeedOwner('official')

    const payload = {
      outcome: 'complete' as const,
      snapshot: snapshot({
        running: false,
        speedTotal: 2,
        speedSuccess: 0,
        speedFailed: 2,
        startedAt: 'global-fail',
      }),
    }
    task.applyEnded(payload)
    // 重复事件（speed/complete 与 task/ended 同键）仅处理一次。
    task.applyEnded(payload)

    expect(results.officialTest).toEqual([])
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: true, nsb: false })
    expect(toast.items.filter((item) => item.message === SPEED_CLEARED_TOAST_TEXT)).toHaveLength(1)

    results.setSpeedOwner('nsb')
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        running: false,
        speedTotal: 1,
        speedSuccess: 0,
        speedFailed: 1,
        startedAt: 'global-nsb-all-failed',
      }),
    })

    expect(results.nsb).toEqual([])
    expect(progress.speedCleared).toEqual({ official: true, nsb: true })
    expect(toast.items.filter((item) => item.message === SPEED_CLEARED_TOAST_TEXT)).toHaveLength(2)
    stop()
  })

  it('全局调度保留 stopped 语义：不清空、不标记失败，仅提示任务已停止', () => {
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    const stop = installSpeedEndedDispatcher(task)
    seedResults()
    results.setSpeedOwner('nsb')

    task.applyEnded({
      outcome: 'stopped',
      snapshot: snapshot({
        phase: '测速失败',
        running: false,
        speedTotal: 2,
        speedFailed: 2,
        startedAt: 'global-stop',
      }),
    })

    expect(results.officialTest).toHaveLength(1)
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: false, nsb: false })
    expect(toast.items.map((item) => item.message)).toEqual(['任务已停止'])
    stop()
  })

  it('speedOwner=null 时按 params.section=nsb 仅清非标结果', () => {
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    const stop = installSpeedEndedDispatcher(task)
    seedResults()
    expect(results.speedOwner).toBeNull()

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        params: { section: 'nsb', kind: 'all' },
        speedTotal: 2,
        speedSuccess: 0,
        speedFailed: 2,
        startedAt: 'section-nsb',
      }),
    })

    expect(results.nsb).toEqual([])
    expect(results.nsbSpeed).toEqual([])
    expect(results.reallink).toEqual([])
    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: false, nsb: true })
    expect(toast.items.map((item) => item.message)).toEqual([SPEED_CLEARED_TOAST_TEXT])
    stop()
  })

  it('speedOwner=null 时按 params.section=official 仅清官方结果', () => {
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    const stop = installSpeedEndedDispatcher(task)
    seedResults()
    expect(results.speedOwner).toBeNull()

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        params: { section: 'official', kind: 'all' },
        speedTotal: 2,
        speedSuccess: 0,
        speedFailed: 2,
        startedAt: 'section-official',
      }),
    })

    expect(results.officialTest).toEqual([])
    expect(results.officialSpeed).toEqual([])
    expect(results.officialScan).toHaveLength(1)
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: true, nsb: false })
    expect(toast.items.map((item) => item.message)).toEqual([SPEED_CLEARED_TOAST_TEXT])
    stop()
  })

  it.each([
    ['缺 params', undefined],
    ['缺 params.section', { kind: 'all' }],
    ['非法 params.section', { section: 'invalid', kind: 'all' }],
  ])('speedOwner=null 且%s 时默认归属官方，仅清官方并挂官方提示', (_label, params) => {
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    const stop = installSpeedEndedDispatcher(task)
    seedResults()
    expect(results.speedOwner).toBeNull()

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        ...(params === undefined ? {} : { params: params as Record<string, unknown> }),
        speedTotal: 2,
        speedSuccess: 0,
        speedFailed: 2,
        startedAt: 'section-default-official',
      }),
    })

    expect(results.officialTest).toEqual([])
    expect(results.officialSpeed).toEqual([])
    expect(results.officialScan).toHaveLength(1)
    // 非标结果与复验残留必须保持不受影响。
    expect(results.nsb).toHaveLength(1)
    expect(results.nsbSpeed).toHaveLength(1)
    expect(results.reallink).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: true, nsb: false })
    expect(toast.items.map((item) => item.message)).toEqual([SPEED_CLEARED_TOAST_TEXT])
    stop()
  })

  it('params.section 优先于当前 speedOwner，非法或缺失 section 才回退', () => {
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    const stop = installSpeedEndedDispatcher(task)
    seedResults()
    results.setSpeedOwner('official')

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        params: { section: 'nsb', kind: 'all' },
        speedTotal: 1,
        speedSuccess: 0,
        speedFailed: 1,
        startedAt: 'section-priority',
      }),
    })
    expect(results.nsb).toEqual([])
    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: false, nsb: true })

    // 非法 section 忽略，回退 speedOwner=official。
    results.setSpeedOwner('official')
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        params: { section: 'invalid', kind: 'all' },
        speedTotal: 1,
        speedSuccess: 0,
        speedFailed: 1,
        startedAt: 'section-invalid',
      }),
    })
    expect(results.officialTest).toEqual([])
    expect(progress.speedCleared).toEqual({ official: true, nsb: true })
    expect(toast.items.filter((item) => item.message === SPEED_CLEARED_TOAST_TEXT)).toHaveLength(2)
    stop()
  })
})
