import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { WsClient } from '../lib/ws/client'
import { FakeWebSocket } from '../lib/ws/testing'
import { useConnectionStore } from './connection'

/** 创建注入假工厂的客户端（关闭重连以简化状态断言）。 */
function fakeClient(): WsClient {
  return new WsClient({
    url: 'ws://test/ws',
    factory: (url) => new FakeWebSocket(url).asWebSocket(),
    reconnect: { enabled: false },
  })
}

beforeEach(() => {
  setActivePinia(createPinia())
  FakeWebSocket.reset()
})

afterEach(() => {
  vi.useRealTimers()
})

describe('connection store', () => {
  it('映射客户端连接状态与 connected 派生值', () => {
    const store = useConnectionStore()
    store.setClient(fakeClient())

    store.connect()
    expect(store.status).toBe('connecting')
    expect(store.connected).toBe(false)

    FakeWebSocket.latest().emitOpen()
    expect(store.status).toBe('open')
    expect(store.connected).toBe(true)
    expect(store.lastError).toBeNull()

    store.disconnect()
    expect(store.status).toBe('closed')
    expect(store.connected).toBe(false)
    store.dispose()
  })

  it('协议错误写入 lastError', () => {
    const store = useConnectionStore()
    store.setClient(fakeClient())
    store.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()

    socket.emitMessage('not-json')
    expect(store.lastError).toContain('非法协议消息')
    store.dispose()
  })

  it('dispose 后回到 idle 并释放客户端', () => {
    const store = useConnectionStore()
    store.setClient(fakeClient())
    store.connect()
    FakeWebSocket.latest().emitOpen()

    store.dispose()
    expect(store.status).toBe('idle')
    expect(store.attempt).toBe(0)
    expect(store.client).toBeNull()
  })

  it('dispose 不释放外部注入的 client', () => {
    const store = useConnectionStore()
    const client = fakeClient()
    const spy = vi.spyOn(client, 'dispose')
    store.setClient(client)

    store.dispose()
    expect(spy).not.toHaveBeenCalled()
    expect(store.client).toBeNull()
  })

  it('reconnect 强制断开旧连接并建立新连接', () => {
    const store = useConnectionStore()
    store.setClient(fakeClient())
    store.connect()
    FakeWebSocket.latest().emitOpen()
    expect(FakeWebSocket.instances).toHaveLength(1)

    store.reconnect()
    expect(store.status).toBe('connecting')
    expect(FakeWebSocket.instances).toHaveLength(2)

    FakeWebSocket.latest().emitOpen()
    expect(store.status).toBe('open')
    store.dispose()
  })

  it('连续失败时 store.attempt 随状态通知递增', () => {
    vi.useFakeTimers()
    const store = useConnectionStore()
    store.setClient(
      new WsClient({
        url: 'ws://test/ws',
        factory: (url) => new FakeWebSocket(url).asWebSocket(),
        reconnect: { baseDelayMs: 1000, factor: 2, maxDelayMs: 10_000, jitter: 0 },
      }),
    )
    store.connect()
    FakeWebSocket.latest().emitOpen()
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1000)
    FakeWebSocket.latest().emitClose()

    expect(store.attempt).toBe(2)
    store.dispose()
  })
})
