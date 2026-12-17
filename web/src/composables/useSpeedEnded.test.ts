import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import {
  SPEED_CLEARED_TOAST_TEXT,
  SPEED_RATE_LIMITED_TEXT,
  speedAbnormalClearedToast,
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

/** 构造测速结束快照夹具。 */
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
    speedSuccess: 1,
    speedFailed: 0,
    speedQualified: 1,
    testCount: 0,
    dcCount: 0,
    running: false,
    startedAt: 'speed-1',
    updatedAt: 'u1',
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
      snapshot: snapshot({ phase: '测速失败', speedQualified: 0 }),
    })

    expect(results.officialTest).toHaveLength(1)
    expect(results.officialSpeed).toHaveLength(0)
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: false, nsb: false })
    expect(toast.items.map((item) => item.message)).toEqual(['任务已停止'])
  })

  it('官方测速阶段失败只清官方结果，保留非标结果并仅发一条失败 toast', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'complete',
      snapshot: snapshot({ phase: '测速失败', speedQualified: 5 }),
    })

    expect(results.officialTest).toEqual([])
    expect(results.officialSpeed).toEqual([])
    expect(results.officialScan).toHaveLength(1)
    expect(results.nsb).toHaveLength(1)
    expect(results.nsbSpeed).toHaveLength(1)
    expect(results.reallink).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: true, nsb: false })
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]?.message).toBe(SPEED_CLEARED_TOAST_TEXT)
    expect(toast.items[0]?.tone).toBe('error')
  })

  it('非标测速无合格结果只清非标结果/测速/复验残留，保留官方结果', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('nsb', {
      outcome: 'complete',
      snapshot: snapshot({ phase: '测速完成', speedQualified: 0 }),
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

  it('测速异常结束清空并提示脱敏错误原因与清空/恢复指引，不叠加通用异常/完成提示', () => {
    seedResults()
    const results = useResultsStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'panic',
      error: 'worker crashed',
      snapshot: snapshot({ running: true, speedQualified: 1 }),
    })

    expect(results.officialTest).toEqual([])
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]).toEqual(
      expect.objectContaining({
        tone: 'error',
        message: '任务异常：worker crashed；前端结果已清空，可使用“上次结果”恢复',
      }),
    )
  })

  it('测速异常错误文本含代理 userinfo 时先脱敏并保留指引', () => {
    expect(
      speedAbnormalClearedToast('连接 socks5://user:p@ss@host:1080 失败'),
    ).toBe('任务异常：连接 socks5://****@host:1080 失败；前端结果已清空，可使用“上次结果”恢复')
    expect(speedAbnormalClearedToast('')).toBe(
      '任务异常结束；前端结果已清空，可使用“上次结果”恢复',
    )
  })

  it('有合格结果的正常完成保持结果并使用页面成功文案', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'complete',
      snapshot: snapshot({ speedQualified: 2 }),
    })
    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared.official).toBe(false)
    expect(toast.items[0]?.message).toBe('官方测速完成')

    handleSpeedLifecycleEnd('nsb', {
      outcome: 'complete',
      snapshot: snapshot({ speedQualified: 2 }),
    })
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared.nsb).toBe(false)
    expect(toast.items[1]?.message).toBe('非标测速完成')
  })

  it('官方测速限流提前停止且有可用结果时保留结果并仅提示 V1 限流文案', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('official', {
      outcome: 'complete',
      rateLimited: true,
      snapshot: snapshot({
        phase: '测速完成',
        message: `批量测速完成，成功 1 个；${SPEED_RATE_LIMITED_TEXT}`,
        speedQualified: 1,
      }),
    })

    expect(results.officialTest).toHaveLength(1)
    expect(results.officialSpeed).toHaveLength(0)
    expect(progress.speedCleared.official).toBe(false)
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]).toEqual(
      expect.objectContaining({ tone: 'info', message: SPEED_RATE_LIMITED_TEXT }),
    )
  })

  it('限流提前停止且无合格结果时仍清空并把限流与清空提示合并为单条错误 toast', () => {
    seedResults()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()

    handleSpeedLifecycleEnd('nsb', {
      outcome: 'complete',
      rateLimited: true,
      snapshot: snapshot({
        phase: '测速完成',
        message: `批量测速完成，成功 0 个；${SPEED_RATE_LIMITED_TEXT}`,
        speedQualified: 0,
      }),
    })

    expect(results.nsb).toEqual([])
    expect(results.nsbSpeed).toEqual([])
    expect(results.reallink).toEqual([])
    expect(results.officialTest).toHaveLength(1)
    expect(progress.speedCleared.nsb).toBe(true)
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]).toEqual(
      expect.objectContaining({
        tone: 'error',
        message: `${SPEED_RATE_LIMITED_TEXT}；${SPEED_CLEARED_TOAST_TEXT}`,
      }),
    )
  })
})

describe('installSpeedEndedDispatcher 全局常驻调度', () => {
  it('无页面挂载仍按 speedOwner 处理官方/非标测速失败并在重复结束事件下去重', () => {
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
        phase: '测速失败',
        running: false,
        speedQualified: 0,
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
        phase: '测速完成',
        running: false,
        speedQualified: 0,
        startedAt: 'global-nsb-zero',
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
        speedQualified: 0,
        startedAt: 'global-stop',
      }),
    })

    expect(results.officialTest).toHaveLength(1)
    expect(results.nsb).toHaveLength(1)
    expect(progress.speedCleared).toEqual({ official: false, nsb: false })
    expect(toast.items.map((item) => item.message)).toEqual(['任务已停止'])
    stop()
  })
})
