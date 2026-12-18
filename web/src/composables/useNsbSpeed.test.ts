import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { DEFAULT_NSB_FORM, type NSBForm } from '../lib/nsb'
import type { NSBResult } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'
import { useNsbSpeed } from './useNsbSpeed'
import type { OfficialAction } from './useOfficialPending'

/** 构造非标测速依赖；含一个未测速结果。 */
function setup() {
  const form = ref<NSBForm>({ ...DEFAULT_NSB_FORM, speedUrl: '' })
  const mergedRows = ref<NSBResult[]>([
    { ip: '1.1.1.1', port: '443', speed: '' } as unknown as NSBResult,
  ])
  const pending = ref<OfficialAction | null>(null)
  const send = vi.fn<(type: string, data?: unknown) => boolean>(() => true)
  const guard = vi.fn<(proceed: () => void, cancel?: () => void) => void>()
  const actions = useNsbSpeed({
    form,
    mergedRows,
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
  return { actions, send, guard, pending, form }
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

describe('useNsbSpeed 动作级代理守卫', () => {
  it('speedOne 先经 guard 再发送 speed/start', () => {
    const { actions, send, guard } = setup()
    const proceed = deferGuard(guard)
    actions.speedOne({ ip: '1.1.1.1', port: '443' } as unknown as NSBResult)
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
      expect.objectContaining({ mode: 'nsb', kind: 'all', tls: true }),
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
      expect.objectContaining({ mode: 'nsb', kind: 'continue', tls: true }),
    )
  })

  it('speedOne 与批量 payload 携带当前表单 tls（未保存编辑立即生效）', () => {
    const { actions, send, form, guard, pending } = setup()
    guard.mockImplementation((proceed) => proceed())
    form.value = { ...form.value, tls: false }
    actions.speedOne({ ip: '1.1.1.1', port: '443' } as unknown as NSBResult)
    expect(send).toHaveBeenCalledWith(
      'speed/start',
      expect.objectContaining({ ip: '1.1.1.1', port: 443, mode: 'nsb', tls: false }),
    )
    send.mockClear()
    pending.value = null
    actions.speedAll()
    expect(send).toHaveBeenCalledWith(
      'speed/batch',
      expect.objectContaining({ mode: 'nsb', kind: 'all', tls: false }),
    )
  })
})

describe('useNsbSpeed 失败提示复位', () => {
  it('单行/批量/继续测速发送成功后清除非标测速结束清空提示且不影响官方', () => {
    const { actions, guard, pending } = setup()
    guard.mockImplementation((proceed) => proceed())
    const progress = useProgressStore()
    progress.markSpeedFailure('official')

    for (const run of [
      () => actions.speedOne({ ip: '1.1.1.1', port: '443' } as unknown as NSBResult),
      () => actions.speedAll(),
      () => actions.speedContinue(),
    ]) {
      pending.value = null
      progress.markSpeedFailure('nsb')
      run()
      expect(progress.speedCleared.nsb).toBe(false)
      expect(progress.speedCleared.official).toBe(true)
    }
  })
})
