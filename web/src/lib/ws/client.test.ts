import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { WsClient, WsRequestError, type ReconnectOptions } from './client'
import { FakeWebSocket } from './testing'

/** 创建一个使用假 WebSocket 工厂的客户端。 */
function makeClient(reconnect?: ReconnectOptions): { client: WsClient; factory: (url: string) => WebSocket } {
  const factory = (url: string): WebSocket => new FakeWebSocket(url).asWebSocket()
  const client = new WsClient({
    url: 'ws://test/ws',
    factory,
    reconnect,
  })
  return { client, factory }
}

beforeEach(() => {
  FakeWebSocket.reset()
  vi.useRealTimers()
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('WsClient 生命周期', () => {
  it('连接状态经 connecting → open 转换', () => {
    const { client } = makeClient()
    const states: string[] = []
    client.onStatus((status) => states.push(status))

    client.connect()
    expect(client.status).toBe('connecting')
    FakeWebSocket.latest().emitOpen()
    expect(client.status).toBe('open')
    expect(states).toEqual(['idle', 'connecting', 'open'])

    client.dispose()
  })

  it('send 在 open 时编码标准信封并返回 true', () => {
    const { client } = makeClient()
    client.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()

    expect(client.send('task/query', { a: 1 })).toBe(true)
    expect(socket.envelopeAt()).toMatchObject({ v: 2, type: 'task/query', data: { a: 1 } })
  })

  it('未连接时 send 返回 false 且不发送', () => {
    const { client } = makeClient()
    expect(client.send('task/query')).toBe(false)
    client.dispose()
  })

  it('连接关闭时拒绝挂起请求（kind=transport）', async () => {
    const { client } = makeClient({ enabled: false })
    client.connect()
    FakeWebSocket.latest().emitOpen()

    const promise = client.request('config/get')
    const caught = promise.catch((error: unknown) => error)
    FakeWebSocket.latest().emitClose()
    const error = (await caught) as WsRequestError
    expect(error).toBeInstanceOf(WsRequestError)
    expect(error.kind).toBe('transport')
    expect(error.message).toBe('连接已关闭')
    client.dispose()
  })

  it('底层 error 事件上报协议错误且不改变 open 状态', () => {
    const { client } = makeClient({ enabled: false })
    client.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()
    const onError = vi.fn()
    client.onProtocolError(onError)

    socket.emitError()
    expect(onError).toHaveBeenCalledTimes(1)
    expect(client.status).toBe('open')
    client.dispose()
  })
})

describe('WsClient 请求关联', () => {
  it('同 id 响应 resolve', async () => {
    const { client } = makeClient()
    client.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()

    const promise = client.request<{ config: string }>('config/get')
    const id = socket.envelopeAt()?.id as string
    expect(typeof id).toBe('string')
    socket.emitMessage({ v: 2, type: 'config/data', id, data: { config: 'x' } })

    await expect(promise).resolves.toEqual({ config: 'x' })
    client.dispose()
  })

  it('超时 reject（kind=transport）', async () => {
    vi.useFakeTimers()
    const { client } = makeClient()
    client.connect()
    FakeWebSocket.latest().emitOpen()

    const promise = client.request('config/get', undefined, { timeoutMs: 100 })
    const caught = promise.catch((error: unknown) => error)
    await vi.advanceTimersByTimeAsync(100)
    const error = (await caught) as WsRequestError
    expect(error).toBeInstanceOf(WsRequestError)
    expect(error.kind).toBe('transport')
    expect(error.message).toContain('请求超时')
    client.dispose()
  })

  it('system/error 带同 id 时以消息 reject（kind=server）', async () => {
    const { client } = makeClient()
    client.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()

    const promise = client.request('config/save', { config: {} })
    const caught = promise.catch((error: unknown) => error)
    const id = socket.envelopeAt()?.id as string
    socket.emitMessage({ v: 2, type: 'system/error', id, data: { message: '保存失败' } })
    const error = (await caught) as WsRequestError
    expect(error).toBeInstanceOf(WsRequestError)
    expect(error.kind).toBe('server')
    expect(error.message).toBe('保存失败')
    client.dispose()
  })
})

describe('WsClient 事件分发', () => {
  it('精确类型与命名空间通配均能分发', () => {
    const { client } = makeClient()
    client.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()

    const exact = vi.fn()
    const wildcard = vi.fn()
    const other = vi.fn()
    client.on('official/result', exact)
    client.on('official/*', wildcard)
    client.on('nsb/result', other)

    socket.emitMessage({ v: 2, type: 'official/result', data: { n: 1 } })
    expect(exact).toHaveBeenCalledTimes(1)
    expect(wildcard).toHaveBeenCalledTimes(1)
    expect(other).not.toHaveBeenCalled()
    client.dispose()
  })

  it('取消订阅后不再收到事件', () => {
    const { client } = makeClient()
    client.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()

    const handler = vi.fn()
    const off = client.on('system/log', handler)
    off()
    socket.emitMessage({ v: 2, type: 'system/log', data: {} })
    expect(handler).not.toHaveBeenCalled()
    client.dispose()
  })

  it('非法 JSON 与非法信封被忽略并回调协议错误', () => {
    const { client } = makeClient()
    client.connect()
    const socket = FakeWebSocket.latest()
    socket.emitOpen()

    const handler = vi.fn()
    const onError = vi.fn()
    client.on('system/log', handler)
    client.onProtocolError(onError)

    socket.emitMessage('not-json')
    socket.emitMessage({ v: 1, type: 'system/log', data: {} })
    expect(handler).not.toHaveBeenCalled()
    expect(onError).toHaveBeenCalledTimes(2)
    client.dispose()
  })
})

describe('WsClient 重连', () => {
  it('非手动关闭按指数退避重连，成功后触发 onOpen', () => {
    vi.useFakeTimers()
    const { client } = makeClient({
      baseDelayMs: 1000,
      factor: 2,
      maxDelayMs: 10_000,
      jitter: 0,
    })
    const opened = vi.fn()
    client.onOpen(opened)
    client.connect()
    FakeWebSocket.latest().emitOpen()
    expect(opened).toHaveBeenCalledTimes(1)

    FakeWebSocket.latest().emitClose()
    expect(client.status).toBe('reconnecting')
    expect(FakeWebSocket.instances).toHaveLength(1)

    vi.advanceTimersByTime(1000)
    expect(FakeWebSocket.instances).toHaveLength(2)
    FakeWebSocket.latest().emitOpen()
    expect(client.status).toBe('open')
    expect(opened).toHaveBeenCalledTimes(2)

    client.dispose()
  })

  it('连续失败时退避时间翻倍', () => {
    vi.useFakeTimers()
    const { client } = makeClient({
      baseDelayMs: 1000,
      factor: 2,
      maxDelayMs: 10_000,
      jitter: 0,
    })
    client.connect()
    FakeWebSocket.latest().emitOpen()
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1000)
    expect(FakeWebSocket.instances).toHaveLength(2)

    // 第二次未成功即再次关闭：下次延迟应为 2000ms。
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1999)
    expect(FakeWebSocket.instances).toHaveLength(2)
    vi.advanceTimersByTime(1)
    expect(FakeWebSocket.instances).toHaveLength(3)

    client.dispose()
  })

  it('手动 disconnect 后不再重连', () => {
    vi.useFakeTimers()
    const { client } = makeClient({ baseDelayMs: 10, jitter: 0 })
    client.connect()
    FakeWebSocket.latest().emitOpen()

    client.disconnect()
    expect(client.status).toBe('closed')
    vi.advanceTimersByTime(1000)
    expect(FakeWebSocket.instances).toHaveLength(1)
    client.dispose()
  })

  it('dispose 清理挂起请求与定时器', async () => {
    vi.useFakeTimers()
    const { client } = makeClient({ baseDelayMs: 10, jitter: 0 })
    client.connect()
    FakeWebSocket.latest().emitOpen()

    const promise = client.request('config/get')
    const assertion = expect(promise).rejects.toThrow('客户端已释放')
    client.dispose()
    await assertion
    vi.advanceTimersByTime(1000)
    expect(FakeWebSocket.instances).toHaveLength(1)
  })

  it('旧 socket 的异步 close 不会清空新连接或重复重连', async () => {
    const { client } = makeClient({ enabled: false })
    client.connect()
    const oldSocket = FakeWebSocket.latest()
    oldSocket.emitOpen()
    oldSocket.deferClose = true

    // 同一 tick 内断开并重连：旧 socket 的 close 延后派发。
    client.disconnect()
    client.connect()
    expect(FakeWebSocket.instances).toHaveLength(2)
    FakeWebSocket.latest().emitOpen()
    await Promise.resolve()

    expect(client.status).toBe('open')
    expect(FakeWebSocket.instances).toHaveLength(2)
    client.dispose()
  })

  it('连续失败时 attempt 递增并通过状态回调同步（即使状态不变）', () => {
    vi.useFakeTimers()
    const { client } = makeClient({ baseDelayMs: 1000, factor: 2, maxDelayMs: 10_000, jitter: 0 })
    const attempts: number[] = []
    client.onStatus(() => attempts.push(client.attempt))

    client.connect()
    FakeWebSocket.latest().emitOpen()
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1000)
    FakeWebSocket.latest().emitClose()

    expect(client.attempt).toBe(2)
    expect(attempts).toContain(2)
    client.dispose()
  })

  it('maxDelayMs 是包含抖动后的最终上限', () => {
    vi.useFakeTimers()
    const { client } = makeClient({ baseDelayMs: 1000, factor: 10, maxDelayMs: 1500, jitter: 0 })
    client.connect()
    FakeWebSocket.latest().emitOpen()

    // 第 1 次：指数值 1000。
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(999)
    expect(FakeWebSocket.instances).toHaveLength(1)
    vi.advanceTimersByTime(1)
    expect(FakeWebSocket.instances).toHaveLength(2)

    // 第 2 次：指数值 10000 被上限 1500 截断。
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1499)
    expect(FakeWebSocket.instances).toHaveLength(2)
    vi.advanceTimersByTime(1)
    expect(FakeWebSocket.instances).toHaveLength(3)

    // 第 3 次：仍为 1500。
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1499)
    expect(FakeWebSocket.instances).toHaveLength(3)
    vi.advanceTimersByTime(1)
    expect(FakeWebSocket.instances).toHaveLength(4)

    client.dispose()
  })

  it('正抖动叠加后仍被 maxDelayMs 截断', () => {
    vi.useFakeTimers()
    // Math.random 返回 1 时抖动为正向最大，验证不会突破上限。
    vi.spyOn(Math, 'random').mockReturnValue(1)
    const { client } = makeClient({ baseDelayMs: 1000, factor: 10, maxDelayMs: 1500, jitter: 0.2 })
    client.connect()
    FakeWebSocket.latest().emitOpen()

    // 第 1 次：指数值 1000 + 抖动 200 = 1200。
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1199)
    expect(FakeWebSocket.instances).toHaveLength(1)
    vi.advanceTimersByTime(1)
    expect(FakeWebSocket.instances).toHaveLength(2)

    // 第 2 次：指数值截断到 1500，抖动 +300 后再次截断回 1500。
    FakeWebSocket.latest().emitClose()
    vi.advanceTimersByTime(1499)
    expect(FakeWebSocket.instances).toHaveLength(2)
    vi.advanceTimersByTime(1)
    expect(FakeWebSocket.instances).toHaveLength(3)

    client.dispose()
  })
})
