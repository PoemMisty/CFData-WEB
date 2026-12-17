import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { DEFAULT_NSB_FORM, validateNSBForm, type NSBForm } from '../lib/nsb'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useNsbActions } from './useNsbActions'
import type { OfficialAction } from './useOfficialPending'

/** 构造非标动作依赖；guard 由用例注入以便观察调用顺序。 */
function setup() {
  const form = ref<NSBForm>({ ...DEFAULT_NSB_FORM, inputMode: 'mixed', mixed: '1.1.1.1:443' })
  const pending = ref<OfficialAction | null>(null)
  const send = vi.fn<(type: string, data?: unknown) => boolean>(() => true)
  const guard = vi.fn<(proceed: () => void, cancel?: () => void) => void>()
  const actions = useNsbActions({
    pending,
    canStart: ref(true),
    canReallink: ref(true),
    canStop: ref(true),
    form,
    validate: () => validateNSBForm(form.value).value,
    begin: (action) => {
      pending.value = action
    },
    settle: () => {
      pending.value = null
    },
    dismissProgress: vi.fn(),
    send,
    guard,
  })
  return { actions, send, guard }
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('useNsbActions 动作级代理守卫', () => {
  it('startScan 先经 guard，放行后才发送 nsb/start', () => {
    const { actions, send, guard } = setup()
    let proceed: (() => void) | null = null
    guard.mockImplementation((next) => {
      proceed = next
    })

    actions.startScan()

    expect(guard).toHaveBeenCalledTimes(1)
    expect(send).not.toHaveBeenCalled()
    proceed!()
    expect(send).toHaveBeenCalledWith('nsb/start', expect.objectContaining({ config: expect.anything() }))
  })

  it('reallinkStart 先经 guard，放行后才发送 reallink/start', () => {
    const { actions, send, guard } = setup()
    let proceed: (() => void) | null = null
    guard.mockImplementation((next) => {
      proceed = next
    })

    actions.reallinkStart()

    expect(guard).toHaveBeenCalledTimes(1)
    expect(send).not.toHaveBeenCalled()
    proceed!()
    expect(send).toHaveBeenCalledWith('reallink/start', expect.objectContaining({ config: expect.anything() }))
  })
})

describe('useNsbActions 进度与提示重置', () => {
  it('开始扫描/开始复验/清空结果会重建或清除非标进度保留，不影响官方状态', () => {
    const { actions, guard } = setup()
    guard.mockImplementation((proceed) => proceed())
    const progress = useProgressStore()
    const results = useResultsStore()
    const snapshot = {
      label: '非标优选扫描',
      mode: 'nsb',
      phase: '扫描中',
      message: '',
      current: 1,
      total: 2,
      percent: 50,
      resultCount: 0,
      speedCount: 0,
      scanTotal: 2,
      scanSuccess: 1,
      scanFailed: 0,
      speedTotal: 0,
      speedSuccess: 0,
      speedFailed: 0,
      speedQualified: 0,
      testCount: 0,
      dcCount: 0,
      running: true,
      startedAt: 'n',
      updatedAt: 'u',
    }

    progress.recordOfficialScan({ ...snapshot, mode: 'official' })
    progress.recordNsbScan(snapshot)
    progress.recordNsbSpeed({ ...snapshot, mode: 'speed' })
    progress.recordNsbReallink({ ...snapshot, mode: 'reallink' })
    progress.markSpeedFailure('nsb')
    progress.markSpeedFailure('official')
    actions.reallinkStart()
    expect(progress.nsbReallink).toBeNull()
    expect(progress.nsbScan).not.toBeNull()
    expect(progress.nsbSpeed).not.toBeNull()
    expect(progress.speedCleared.nsb).toBe(true)

    progress.recordNsbReallink({ ...snapshot, mode: 'reallink' })
    results.append('nsb', { ip: '1.1.1.1', port: '443' })
    results.append('officialScan', {
      ip: '9.9.9.9',
      port: 443,
      dc: '',
      dcCountry: '',
      region: '',
      city: '',
      latencyStr: '',
    })
    actions.startScan()
    expect(progress.nsbScan).toBeNull()
    expect(progress.nsbSpeed).toBeNull()
    expect(progress.nsbReallink).toBeNull()
    expect(progress.speedCleared.nsb).toBe(false)
    expect(progress.officialScan).not.toBeNull()
    expect(progress.speedCleared.official).toBe(true)
    expect(results.officialScan).toHaveLength(1)

    progress.recordNsbScan(snapshot)
    progress.markSpeedFailure('nsb')
    results.append('nsb', { ip: '2.2.2.2', port: '443' })
    actions.clearAll()
    expect(progress.nsbScan).toBeNull()
    expect(progress.nsbSpeed).toBeNull()
    expect(progress.nsbReallink).toBeNull()
    expect(progress.speedCleared.nsb).toBe(false)
    expect(progress.officialScan).not.toBeNull()
    expect(results.officialScan).toHaveLength(1)
  })
})
