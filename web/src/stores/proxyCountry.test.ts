import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import type { ProxyCountryPayload } from '../lib/ws/protocol'
import {
  PROXY_COUNTRY_TIMEOUT_MS,
  PROXY_WARNING_COUNTDOWN_SECONDS,
  useProxyCountryStore,
} from './proxyCountry'

/** 构造只实现 request/status 的假客户端，记录请求类型。 */
function fakeClient(
  request: (type: string) => Promise<unknown>,
  status: 'open' | 'closed' = 'open',
): { client: WsClient; types: string[] } {
  const types: string[] = []
  const client = {
    status,
    request: vi.fn(async (type: string) => {
      types.push(type)
      return request(type)
    }),
  } as unknown as WsClient
  return { client, types }
}

/** 允许标签负载。 */
function allowed(): ProxyCountryPayload {
  return { cfCountry: 'CN', proxyWarning: false, geoCheckOK: true }
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
})

describe('proxyCountry store', () => {
  it('服务端返回 SKIPPED 时直接放行且不弹窗', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const { client, types } = fakeClient(async () => ({
      cfCountry: 'SKIPPED',
      proxyWarning: false,
      skipGeoCheck: true,
    }))
    store.guard(client, proceed)
    await vi.advanceTimersByTimeAsync(0)
    expect(proceed).toHaveBeenCalledTimes(1)
    expect(types).toEqual(['system/proxy_country'])
    expect(store.modalOpen).toBe(false)
  })

  it('无客户端时直接放行，交由动作自身连接校验拦截', () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    store.guard(null, proceed)
    expect(proceed).toHaveBeenCalledTimes(1)
  })

  it('请求返回无告警时缓存结果并放行', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const { client } = fakeClient(async () => allowed())
    store.guard(client, proceed)
    await vi.advanceTimersByTimeAsync(0)
    expect(proceed).toHaveBeenCalledTimes(1)
    expect(store.last).toEqual(allowed())
    expect(store.modalOpen).toBe(false)
  })

  it('请求返回告警时打开弹窗并启动倒计时', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const payload: ProxyCountryPayload = { cfCountry: 'HK', proxyWarning: true, geoCheckOK: true }
    const { client } = fakeClient(async () => payload)
    store.guard(client, proceed)
    await vi.advanceTimersByTimeAsync(0)

    expect(proceed).not.toHaveBeenCalled()
    expect(store.modalOpen).toBe(true)
    expect(store.country).toBe('HK')
    expect(store.failed).toBe(false)
    expect(store.secondsLeft).toBe(PROXY_WARNING_COUNTDOWN_SECONDS)
    expect(store.forceEnabled).toBe(false)
  })

  it('倒计时归零后允许强制继续且仅放行一次', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const { client } = fakeClient(async () => ({ cfCountry: 'US', proxyWarning: true }))
    store.guard(client, proceed)
    await vi.advanceTimersByTimeAsync(0)

    // 倒计时未结束前点击无效。
    store.confirmForce()
    expect(proceed).not.toHaveBeenCalled()
    expect(store.secondsLeft).toBe(PROXY_WARNING_COUNTDOWN_SECONDS)

    await vi.advanceTimersByTimeAsync(PROXY_WARNING_COUNTDOWN_SECONDS * 1000)
    expect(store.secondsLeft).toBe(0)
    expect(store.forceEnabled).toBe(true)

    store.confirmForce()
    expect(proceed).toHaveBeenCalledTimes(1)
    expect(store.modalOpen).toBe(false)

    // 再次点击不应重复放行。
    store.confirmForce()
    expect(proceed).toHaveBeenCalledTimes(1)
  })

  it('停止按钮关闭弹窗且不放行，并调用取消回调复位调用方状态', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const cancel = vi.fn()
    const { client } = fakeClient(async () => ({ cfCountry: 'HK', proxyWarning: true }))
    store.guard(client, proceed, cancel)
    await vi.advanceTimersByTimeAsync(0)

    store.cancel()
    expect(store.modalOpen).toBe(false)
    expect(store.secondsLeft).toBe(0)
    expect(proceed).not.toHaveBeenCalled()
    expect(cancel).toHaveBeenCalledTimes(1)
  })

  it('强制继续只放行、不调用取消回调', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const cancel = vi.fn()
    const { client } = fakeClient(async () => ({ cfCountry: 'HK', proxyWarning: true }))
    store.guard(client, proceed, cancel)
    await vi.advanceTimersByTimeAsync(0)

    await vi.advanceTimersByTimeAsync(PROXY_WARNING_COUNTDOWN_SECONDS * 1000)
    store.confirmForce()
    expect(proceed).toHaveBeenCalledTimes(1)
    expect(cancel).not.toHaveBeenCalled()
  })

  it('请求失败时按检测失败告警，标签显示未知且可强制继续', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const { client } = fakeClient(async () => {
      throw new Error('timeout')
    })
    store.guard(client, proceed)
    await vi.advanceTimersByTimeAsync(0)

    expect(store.modalOpen).toBe(true)
    expect(store.failed).toBe(true)
    expect(store.country).toBe('')
    expect(proceed).not.toHaveBeenCalled()

    await vi.advanceTimersByTimeAsync(PROXY_WARNING_COUNTDOWN_SECONDS * 1000)
    store.confirmForce()
    expect(proceed).toHaveBeenCalledTimes(1)
  })

  it('响应缺少 proxyWarning 字段时按检测失败处理', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    const { client } = fakeClient(async () => ({}))
    store.guard(client, proceed)
    await vi.advanceTimersByTimeAsync(0)
    expect(store.modalOpen).toBe(true)
    expect(store.failed).toBe(true)
  })

  it('在途检测被取消后回包不再放行或弹窗', async () => {
    const store = useProxyCountryStore()
    const proceed = vi.fn()
    let resolveRequest: ((value: unknown) => void) | null = null
    const client = {
      status: 'open',
      request: vi.fn(
        () =>
          new Promise<unknown>((resolve) => {
            resolveRequest = resolve
          }),
      ),
    } as unknown as WsClient
    store.guard(client, proceed)
    await vi.advanceTimersByTimeAsync(0)

    // 模拟断线/离开页面：取消在途守卫。
    store.cancel()
    expect(resolveRequest).not.toBeNull()
    resolveRequest!({ cfCountry: 'HK', proxyWarning: true, geoCheckOK: true })
    await vi.advanceTimersByTimeAsync(0)

    expect(proceed).not.toHaveBeenCalled()
    expect(store.modalOpen).toBe(false)
  })

  it('守卫请求使用 8 秒超时', async () => {
    const store = useProxyCountryStore()
    const { client } = fakeClient(async () => allowed())
    const spy = vi.spyOn(client, 'request')
    store.guard(client, vi.fn())
    await vi.advanceTimersByTimeAsync(0)
    expect(spy).toHaveBeenCalledWith('system/proxy_country', undefined, {
      timeoutMs: PROXY_COUNTRY_TIMEOUT_MS,
    })
  })

  it('弹窗打开期间忽略新的守卫，避免覆盖待放行动作', async () => {
    const store = useProxyCountryStore()
    const first = vi.fn()
    const second = vi.fn()
    const { client, types } = fakeClient(async () => ({ cfCountry: 'HK', proxyWarning: true }))
    store.guard(client, first)
    await vi.advanceTimersByTimeAsync(0)
    expect(store.modalOpen).toBe(true)

    store.guard(client, second)
    expect(types).toHaveLength(1)
    expect(second).not.toHaveBeenCalled()

    await vi.advanceTimersByTimeAsync(PROXY_WARNING_COUNTDOWN_SECONDS * 1000)
    store.confirmForce()
    expect(first).toHaveBeenCalledTimes(1)
    expect(second).not.toHaveBeenCalled()
  })
})
