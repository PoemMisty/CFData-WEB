import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { nextTick, ref } from 'vue'
import { APP_READY_EVENT, installAppReadySignal } from './appReady'

beforeEach(() => {
  document.documentElement.removeAttribute('data-cfdata-ready')
})

afterEach(() => {
  document.documentElement.removeAttribute('data-cfdata-ready')
})

describe('installAppReadySignal', () => {
  it('连接且配置加载后才标记并派发一次', async () => {
    const connected = ref(false)
    const loaded = ref(false)
    const events: Event[] = []
    const onReady = (event: Event): void => {
      events.push(event)
    }
    window.addEventListener(APP_READY_EVENT, onReady)
    const stop = installAppReadySignal(() => connected.value, () => loaded.value)

    expect(document.documentElement.dataset.cfdataReady).toBeUndefined()
    loaded.value = true
    await nextTick()
    expect(events).toHaveLength(0)

    connected.value = true
    await nextTick()
    expect(document.documentElement.dataset.cfdataReady).toBe('true')
    expect(events).toHaveLength(1)

    // 断开重连不应重复派发。
    connected.value = false
    await nextTick()
    connected.value = true
    await nextTick()
    expect(events).toHaveLength(1)

    stop()
    window.removeEventListener(APP_READY_EVENT, onReady)
  })

  it('已就绪文档不重复派发', () => {
    document.documentElement.dataset.cfdataReady = 'true'
    const connected = ref(true)
    const loaded = ref(true)
    const events: Event[] = []
    const onReady = (event: Event): void => {
      events.push(event)
    }
    window.addEventListener(APP_READY_EVENT, onReady)
    const stop = installAppReadySignal(() => connected.value, () => loaded.value)

    expect(events).toHaveLength(0)
    stop()
    window.removeEventListener(APP_READY_EVENT, onReady)
  })
})
