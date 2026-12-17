import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import { useProxyStore } from './proxy'

/** 构造带可控 request 的假客户端。 */
function fakeClient(request: (type: string, data?: unknown) => Promise<unknown>): WsClient {
  return { request } as unknown as WsClient
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('proxy store', () => {
  it('load 应用 proxy/data 并清除错误', async () => {
    const store = useProxyStore()
    store.setClient(
      fakeClient(async () => ({ proxy: 'socks5://127.0.0.1:1080' })),
    )

    await expect(store.load()).resolves.toBe(true)
    expect(store.effective).toBe('socks5://127.0.0.1:1080')
    expect(store.lastError).toBeNull()
    expect(store.loadingGet).toBe(false)
    expect(store.loadingSet).toBe(false)
  })

  it('读取与应用 loading 相互独立', async () => {
    const store = useProxyStore()
    let release: (value: unknown) => void = () => {}
    store.setClient(
      fakeClient(
        () =>
          new Promise((resolve) => {
            release = resolve
          }),
      ),
    )

    const pending = store.load()
    expect(store.loadingGet).toBe(true)
    expect(store.loadingSet).toBe(false)
    release({ proxy: '' })
    await expect(pending).resolves.toBe(true)
    expect(store.loadingGet).toBe(false)

    const pendingSet = store.apply('socks5://10.0.0.1:1080')
    expect(store.loadingSet).toBe(true)
    expect(store.loadingGet).toBe(false)
    release({ success: true })
    await expect(pendingSet).resolves.toBe(true)
    expect(store.loadingSet).toBe(false)
  })

  it('load 失败返回 false 并记录脱敏错误', async () => {
    const store = useProxyStore()
    store.setClient(
      fakeClient(async () => {
        throw new Error('读取失败 socks5://user:secret@127.0.0.1:1080')
      }),
    )

    await expect(store.load()).resolves.toBe(false)
    expect(store.effective).toBeNull()
    expect(store.lastError).toContain('读取失败')
    expect(store.lastError).not.toContain('secret')
    expect(store.lastError).toContain('****@')
  })

  it('apply 成功携带 proxy 负载并更新 effective', async () => {
    const store = useProxyStore()
    const request = vi.fn(async () => ({ success: true, message: '已应用' }))
    store.setClient(fakeClient(request))

    await expect(store.apply('socks5://10.0.0.1:1080')).resolves.toBe(true)
    expect(request).toHaveBeenCalledWith('proxy/set', { proxy: 'socks5://10.0.0.1:1080' })
    expect(store.effective).toBe('socks5://10.0.0.1:1080')
    expect(store.lastSaved).toEqual({ success: true, message: '已应用' })
    expect(store.lastAction).toBe('set')
  })

  it('apply 成功后再 load 仍保留最近一次应用回执', async () => {
    const store = useProxyStore()
    store.setClient(
      fakeClient(async (type) => {
        if (type === 'proxy/get') {
          return { proxy: 'socks5://old:1080' }
        }
        return { success: true, message: '已应用' }
      }),
    )

    await expect(store.apply('socks5://new:1080')).resolves.toBe(true)
    const saved = store.lastSaved

    await expect(store.load()).resolves.toBe(true)
    expect(store.lastSaved).toEqual(saved)
    expect(store.lastAction).toBe('get')
  })

  it('任一动作进行中拒绝另一动作，避免响应相互覆盖', async () => {
    const store = useProxyStore()
    let release: (value: unknown) => void = () => {}
    store.setClient(
      fakeClient(
        () =>
          new Promise((resolve) => {
            release = resolve
          }),
      ),
    )

    const pendingLoad = store.load()
    expect(store.loadingGet).toBe(true)
    await expect(store.apply('socks5://10.0.0.1:1080')).resolves.toBe(false)
    expect(store.loadingSet).toBe(false)
    release({ proxy: '' })
    await expect(pendingLoad).resolves.toBe(true)

    const pendingSet = store.apply('socks5://10.0.0.1:1080')
    expect(store.loadingSet).toBe(true)
    await expect(store.load()).resolves.toBe(false)
    expect(store.loadingGet).toBe(false)
    release({ success: true })
    await expect(pendingSet).resolves.toBe(true)
  })

  it('apply 回包缺失或 success 非布尔时给出可读错误而非崩溃', async () => {
    const store = useProxyStore()
    store.setClient(fakeClient(async () => null))

    await expect(store.apply('socks5://10.0.0.1:1080')).resolves.toBe(false)
    expect(store.effective).toBeNull()
    expect(store.lastSaved).toBeNull()
    expect(store.lastError).toContain('代理回执缺少 success')
  })

  it('apply 后端返回失败时保留旧 effective 并记录错误', async () => {
    const store = useProxyStore()
    store.setClient(
      fakeClient(async (type) => {
        if (type === 'proxy/get') {
          return { proxy: 'socks5://old:1080' }
        }
        return { success: false, message: '代理不可用' }
      }),
    )
    await store.load()

    await expect(store.apply('socks5://new:1080')).resolves.toBe(false)
    expect(store.effective).toBe('socks5://old:1080')
    expect(store.lastSaved).toEqual({ success: false, message: '代理不可用' })
    expect(store.lastError).toBe('代理不可用')
  })

  it('apply 异常返回 false 且不更新 effective', async () => {
    const store = useProxyStore()
    store.setClient(
      fakeClient(async () => {
        throw new Error('WebSocket 未连接')
      }),
    )

    await expect(store.apply('socks5://10.0.0.1:1080')).resolves.toBe(false)
    expect(store.effective).toBeNull()
    expect(store.lastSaved).toBeNull()
    expect(store.lastError).toBe('WebSocket 未连接')
  })

  it('未注入客户端时 load/apply 安全回退', async () => {
    const store = useProxyStore()

    await expect(store.load()).resolves.toBe(false)
    expect(store.lastError).toContain('未注入')
    await expect(store.apply('socks5://10.0.0.1:1080')).resolves.toBe(false)
    expect(store.lastError).toContain('未注入')
  })
})
