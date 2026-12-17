/*
 * 测试用假 WebSocket。
 *
 * 实现 WsClient 依赖的最小接口（addEventListener/send/close），并提供
 * 手动触发 open/message/close/error 的辅助方法；实例记录在静态数组中便于断言。
 * 该文件只被测试导入，不参与运行时逻辑。
 */

/** 事件监听器签名。 */
type FakeListener = (event: unknown) => void

/** 记录已发送帧并允许手动驱动生命周期事件的假 WebSocket。 */
export class FakeWebSocket {
  /** 所有已创建实例（按创建顺序），用于断言重连次数。 */
  static instances: FakeWebSocket[] = []

  /** 连接地址。 */
  readonly url: string
  /** 已发送的原始帧。 */
  readonly sent: string[] = []
  /** 连接就绪状态（1=OPEN，3=CLOSED），仅用于模拟。 */
  readyState = 0
  /** 设为 true 时 close 通过微任务异步派发，用于模拟陈旧 socket 竞态。 */
  deferClose = false

  private readonly listeners = new Map<string, Set<FakeListener>>()

  constructor(url: string) {
    this.url = url
    FakeWebSocket.instances.push(this)
  }

  /** 清空实例记录（测试间隔离）。 */
  static reset(): void {
    FakeWebSocket.instances = []
  }

  /** 取最近创建的实例。 */
  static latest(): FakeWebSocket {
    const instance = FakeWebSocket.instances[FakeWebSocket.instances.length - 1]
    if (!instance) {
      throw new Error('尚未创建 FakeWebSocket 实例')
    }
    return instance
  }

  /** 注册事件监听。 */
  addEventListener(type: string, handler: FakeListener): void {
    let set = this.listeners.get(type)
    if (!set) {
      set = new Set()
      this.listeners.set(type, set)
    }
    set.add(handler)
  }

  /** 移除事件监听。 */
  removeEventListener(type: string, handler: FakeListener): void {
    this.listeners.get(type)?.delete(handler)
  }

  /** 记录发送帧（不真正传输）。 */
  send(data: string): void {
    this.sent.push(data)
  }

  /** 关闭连接并触发 close 事件（deferClose 时异步派发）。 */
  close(): void {
    this.readyState = 3
    if (this.deferClose) {
      queueMicrotask(() => this.emit('close', {}))
      return
    }
    this.emit('close', {})
  }

  /** 触发 open。 */
  emitOpen(): void {
    this.readyState = 1
    this.emit('open', {})
  }

  /** 触发 message；data 为字符串或对象（对象会被 JSON 序列化）。 */
  emitMessage(data: unknown): void {
    const payload = typeof data === 'string' ? data : JSON.stringify(data)
    this.emit('message', { data: payload })
  }

  /** 触发 close。 */
  emitClose(): void {
    this.readyState = 3
    this.emit('close', {})
  }

  /** 触发 error。 */
  emitError(): void {
    this.emit('error', {})
  }

  /** 解析并返回指定序号的发送帧（默认最后一条）。 */
  envelopeAt(index = this.sent.length - 1): Record<string, unknown> | undefined {
    const raw = this.sent[index]
    return raw ? (JSON.parse(raw) as Record<string, unknown>) : undefined
  }

  /** 转为工厂可用的 WebSocket 类型。 */
  asWebSocket(): WebSocket {
    return this as unknown as WebSocket
  }

  private emit(type: string, event: unknown): void {
    const set = this.listeners.get(type)
    if (!set) {
      return
    }
    for (const handler of Array.from(set)) {
      handler(event)
    }
  }
}
