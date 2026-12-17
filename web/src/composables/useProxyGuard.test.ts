import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import { useConnectionStore } from '../stores/connection'
import { useToastStore } from '../stores/toast'
import { useProxyGuard, type ProxyGuardApi } from './useProxyGuard'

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
  vi.useRealTimers()
})

/** 构造可切换状态、并记录 system/proxy_country 请求的假客户端。 */
function fakeClient(status: 'open' | 'closed' = 'open') {
  const statusHandlers: Array<(next: string) => void> = []
  const client = {
    status,
    request: vi.fn(async (type: string) => {
      if (type === 'system/proxy_country') {
        return { cfCountry: 'CN', proxyWarning: false, geoCheckOK: true }
      }
      return {}
    }),
    onStatus: vi.fn((handler: (next: string) => void) => {
      statusHandlers.push(handler)
      handler(status)
      return () => {}
    }),
    onProtocolError: vi.fn(() => () => {}),
  } as unknown as WsClient
  return { client, statusHandlers }
}

/**
 * 在真实组件实例内调用 useProxyGuard，避免 onBeforeUnmount 在组件外调用产生告警。
 *
 * 返回组合式 API 与卸载函数；卸载会触发 onBeforeUnmount 分支。
 */
function mountGuard(): { guard: ProxyGuardApi; unmount: () => void } {
  let api!: ProxyGuardApi
  const Host = defineComponent({
    setup() {
      api = useProxyGuard()
      return () => h('div')
    },
  })
  wrapper = mount(Host, { global: { plugins: [pinia] } })
  return { guard: api, unmount: () => wrapper?.unmount() }
}

describe('useProxyGuard', () => {
  it('守卫通过 connection.client 请求检测并放行动作', async () => {
    const connection = useConnectionStore()
    const { client } = fakeClient('open')
    connection.setClient(client)

    const { guard } = mountGuard()
    const proceed = vi.fn()
    guard.guard(proceed)
    // 检测在途期间给出即时反馈。
    expect(useToastStore().items.some((item) => item.message === '正在检测网络环境…')).toBe(true)
    await vi.advanceTimersByTimeAsync(0)

    expect(proceed).toHaveBeenCalledTimes(1)
    expect(client.request).toHaveBeenCalledWith('system/proxy_country', undefined, {
      timeoutMs: 8000,
    })
  })
})
