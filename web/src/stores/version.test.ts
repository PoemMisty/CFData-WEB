import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import { useConnectionStore } from './connection'
import { useVersionStore } from './version'

/** 构造可控状态与 request 的假客户端；`status` 决定连接是否可用。 */
function fakeClient(
  request: (type: string) => Promise<unknown>,
  status: 'open' | 'closed' = 'open',
): WsClient {
  return {
    status,
    attempt: 0,
    onStatus: () => () => {},
    onProtocolError: () => () => {},
    request,
  } as unknown as WsClient
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('version store', () => {
  it('后台检查成功写入 latest/hasUpdate/url', async () => {
    const connection = useConnectionStore()
    connection.setClient(
      fakeClient(async () => ({
        current: '1.0.0',
        latest: 'v1.1.0',
        hasUpdate: true,
        url: 'https://example.com/release',
      })),
    )
    const store = useVersionStore()

    await store.check()

    expect(store.latest).toBe('v1.1.0')
    expect(store.hasUpdate).toBe(true)
    expect(store.url).toBe('https://example.com/release')
    expect(store.checked).toBe(true)
  })

  it('丢弃非 http(s) 的 release 链接', async () => {
    const connection = useConnectionStore()
    connection.setClient(
      fakeClient(async () => ({
        current: '1.0.0',
        latest: 'v1.1.0',
        hasUpdate: true,
        url: 'javascript:alert(1)',
      })),
    )
    const store = useVersionStore()

    await store.check()

    expect(store.url).toBe('')
    expect(store.hasUpdate).toBe(true)
  })

  it('未连接时不发起请求', async () => {
    const connection = useConnectionStore()
    const request = vi.fn(async () => ({ current: '', latest: '', hasUpdate: false }))
    connection.setClient(fakeClient(request, 'closed'))
    const store = useVersionStore()

    await store.check()

    expect(request).not.toHaveBeenCalled()
    expect(store.checked).toBe(false)
  })

  it('负载非法时保持静默且不标记已检查', async () => {
    const connection = useConnectionStore()
    connection.setClient(fakeClient(async () => ({ latest: 1 })))
    const store = useVersionStore()

    await store.check()

    expect(store.hasUpdate).toBe(false)
    expect(store.checked).toBe(false)
  })

  it('成功后再次 check 不重复请求', async () => {
    const connection = useConnectionStore()
    const request = vi.fn(async () => ({
      current: '1.0.0',
      latest: 'v1.1.0',
      hasUpdate: true,
      url: 'https://example.com/release',
    }))
    connection.setClient(fakeClient(request))
    const store = useVersionStore()
    await store.check()
    await store.check()

    expect(request).toHaveBeenCalledTimes(1)
  })

  it('检查失败后允许重试并静默保留旧值', async () => {
    const connection = useConnectionStore()
    const request = vi
      .fn()
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValueOnce({
        current: '1.0.0',
        latest: 'v1.2.0',
        hasUpdate: true,
        url: 'https://example.com/release',
      })
    connection.setClient(fakeClient(request))
    const store = useVersionStore()

    await store.check()
    expect(store.checked).toBe(false)
    expect(store.hasUpdate).toBe(false)

    await store.check()
    expect(request).toHaveBeenCalledTimes(2)
    expect(store.checked).toBe(true)
    expect(store.latest).toBe('v1.2.0')
  })
})
