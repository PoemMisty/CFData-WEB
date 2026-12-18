import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { DEFAULT_OFFICIAL_FORM, type OfficialForm } from '../lib/official'
import type { TestResult } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'
import { useOfficialSpeed } from './useOfficialSpeed'
import type { OfficialAction } from './useOfficialPending'

/** 构造官方测速依赖；测试行含一个 HKG 结果且未测速。 */
function setup() {
  const form = ref<OfficialForm>({ ...DEFAULT_OFFICIAL_FORM, speedUrl: '' })
  const mergedTestRows = ref<TestResult[]>([
    { ip: '1.1.1.1', port: 443, dc: 'HKG', speed: '' } as unknown as TestResult,
  ])
  const pending = ref<OfficialAction | null>(null)
  const send = vi.fn<(type: string, data?: unknown) => boolean>(() => true)
  const guard = vi.fn<(proceed: () => void, cancel?: () => void) => void>()
  const actions = useOfficialSpeed({
    form,
    mergedTestRows,
    pending,
    canSpeed: ref(true),
    begin: (action) => {
      pending.value = action
    },
    settle: () => {
      pending.value = null
    },
    send,
    guard,
  })
  return { actions, send, guard, pending }
}

/** 让 guard 挂起并返回放行函数。 */
function deferGuard(guard: ReturnType<typeof setup>['guard']): () => void {
  let proceed: (() => void) | null = null
  guard.mockImplementation((next) => {
    proceed = next
  })
  return () => proceed!()
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('useOfficialSpeed 动作级代理守卫', () => {
  it('speedOne 先经 guard 再发送 speed/start', () => {
    const { actions, send, guard } = setup()
    const proceed = deferGuard(guard)
    actions.speedOne({ ip: '1.1.1.1', port: 443 })
    expect(guard).toHaveBeenCalledTimes(1)
    expect(send).not.toHaveBeenCalled()
    proceed()
    expect(send).toHaveBeenCalledWith('speed/start', expect.objectContaining({ ip: '1.1.1.1' }))
  })

  it('speedAll 先经 guard 再发送 speed/batch（kind=all）', () => {
    const { actions, send, guard } = setup()
    const proceed = deferGuard(guard)
    actions.speedAll()
    expect(guard).toHaveBeenCalledTimes(1)
    expect(send).not.toHaveBeenCalled()
    proceed()
    expect(send).toHaveBeenCalledWith(
      'speed/batch',
      expect.objectContaining({ mode: 'official', kind: 'all' }),
    )
  })

  it('speedContinue 先经 guard 再发送 speed/batch（kind=continue）', () => {
    const { actions, send, guard } = setup()
    const proceed = deferGuard(guard)
    actions.speedContinue()
    expect(guard).toHaveBeenCalledTimes(1)
    expect(send).not.toHaveBeenCalled()
    proceed()
    expect(send).toHaveBeenCalledWith(
      'speed/batch',
      expect.objectContaining({ mode: 'official', kind: 'continue' }),
    )
  })

  it('speedDC 先经 guard 再发送 speed/batch（kind=dc）', () => {
    const { actions, send, guard } = setup()
    const proceed = deferGuard(guard)
    actions.speedDC('HKG')
    expect(guard).toHaveBeenCalledTimes(1)
    expect(send).not.toHaveBeenCalled()
    proceed()
    expect(send).toHaveBeenCalledWith(
      'speed/batch',
      expect.objectContaining({ mode: 'official', kind: 'dc' }),
    )
  })
})

describe('useOfficialSpeed 失败提示复位', () => {
  it('单行/批量/继续/DC 测速发送成功后清除官方测速结束清空提示且不影响非标', () => {
    const { actions, guard, pending } = setup()
    guard.mockImplementation((proceed) => proceed())
    const progress = useProgressStore()
    progress.markSpeedFailure('nsb')

    for (const run of [
      () => actions.speedOne({ ip: '1.1.1.1', port: 443 }),
      () => actions.speedAll(),
      () => actions.speedContinue(),
      () => actions.speedDC('HKG'),
    ]) {
      pending.value = null
      progress.markSpeedFailure('official')
      run()
      expect(progress.speedCleared.official).toBe(false)
      expect(progress.speedCleared.nsb).toBe(true)
    }
  })
})
