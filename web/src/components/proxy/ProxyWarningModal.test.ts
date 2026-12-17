import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import type { WsClient } from '../../lib/ws/client'
import ProxyWarningModal from './ProxyWarningModal.vue'
import {
  PROXY_WARNING_COUNTDOWN_SECONDS,
  useProxyCountryStore,
} from '../../stores/proxyCountry'

let pinia: Pinia
let wrapper: VueWrapper | null = null

beforeEach(() => {
  pinia = createPinia()
  setActivePinia(pinia)
  vi.useFakeTimers()
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
  vi.useRealTimers()
})

/** 构造只实现 request 的假客户端，按 type 返回或抛错。 */
function fakeClient(request: () => Promise<unknown>): WsClient {
  return { status: 'open', request: vi.fn(request) } as unknown as WsClient
}

/** 挂载弹窗并取回 store 实例。 */
function mountModal() {
  wrapper = mount(ProxyWarningModal, {
    global: { plugins: [pinia] },
    attachTo: document.body,
  })
  return useProxyCountryStore()
}

/** 通过 guard 触发告警弹窗并返回待放行 spy。 */
async function openViaGuard(store: ReturnType<typeof useProxyCountryStore>, request: () => Promise<unknown>) {
  const proceed = vi.fn()
  store.guard(fakeClient(request), proceed)
  await vi.advanceTimersByTimeAsync(0)
  return proceed
}

describe('ProxyWarningModal', () => {
  it('告警时展示网络标签，倒计时结束前禁用强制继续', async () => {
    const store = mountModal()
    await openViaGuard(store, async () => ({ cfCountry: 'HK', proxyWarning: true, geoCheckOK: true }))
    await nextTick()

    const panel = document.body.querySelector('[data-testid="proxy-warning-modal"]')
    expect(panel?.textContent).toContain('HK')
    expect(panel?.textContent).toContain('代理/VPN')

    const force = document.body.querySelector('.ui-modal__footer .ui-button--danger') as HTMLButtonElement
    expect(force.disabled).toBe(true)
    expect(force.textContent).toContain(`${PROXY_WARNING_COUNTDOWN_SECONDS}s`)
  })

  it('倒计时结束后点击强制继续放行本次动作并关闭弹窗', async () => {
    const store = mountModal()
    const proceed = await openViaGuard(store, async () => ({ cfCountry: 'US', proxyWarning: true }))
    await nextTick()

    await vi.advanceTimersByTimeAsync(PROXY_WARNING_COUNTDOWN_SECONDS * 1000)
    await nextTick()

    const force = document.body.querySelector('.ui-modal__footer .ui-button--danger') as HTMLButtonElement
    expect(force.disabled).toBe(false)
    force.click()
    await nextTick()

    expect(proceed).toHaveBeenCalledTimes(1)
    expect(store.modalOpen).toBe(false)
  })

  it('点击停止关闭弹窗且不放行', async () => {
    const store = mountModal()
    const proceed = await openViaGuard(store, async () => ({ cfCountry: 'HK', proxyWarning: true }))
    await nextTick()

    const stop = document.body.querySelector('.ui-modal__footer .ui-button--secondary') as HTMLButtonElement
    stop.click()
    await nextTick()

    expect(store.modalOpen).toBe(false)
    expect(proceed).not.toHaveBeenCalled()
  })

  it('检测失败时展示失败文案与未知标签', async () => {
    const store = mountModal()
    await openViaGuard(store, async () => {
      throw new Error('timeout')
    })
    await nextTick()

    const panel = document.body.querySelector('[data-testid="proxy-warning-modal"]')
    expect(panel?.textContent).toContain('地区验证失败')
    expect(panel?.textContent).toContain('未知')
  })
})
