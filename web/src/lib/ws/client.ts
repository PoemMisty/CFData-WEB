/*
 * WebSocket v2 传输层。
 *
 * - 同源连接（默认由 location 推导 ws/wss + /ws），工厂可注入以便测试；
 * - 状态机：idle | connecting | open | reconnecting | closed；
 * - 请求以唯一 id 关联响应，事件按 type 或命名空间通配分发；
 * - 自动重连使用指数退避 + 抖动；maxDelayMs 为包含抖动后的最终上限；
 *   手动断开不再重连；
 * - 每个 socket 的事件处理器绑定创建时的实例，并校验仍是当前 socket，
 *   避免替换/关闭后旧 socket 的异步事件污染新连接；
 * - 所有定时器/监听/挂起请求在 disconnect/dispose 时清理，无模块级可变状态。
 */

import {
  PROTOCOL_VERSION,
  parseEnvelope,
  type Envelope,
  type SystemErrorPayload,
} from './protocol'

/** 连接状态。 */
export type WsStatus = 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed'

/** 状态订阅回调。 */
export type StatusHandler = (status: WsStatus) => void

/** 事件处理器；锁外调用，异常由客户端捕获。 */
export type MessageHandler<T = unknown> = (data: T, envelope: Envelope<T>) => void

/** 协议/连接错误回调。 */
export type ProtocolErrorHandler = (error: Error, raw?: unknown) => void

/** 取消订阅函数。 */
export type Unsubscribe = () => void

/** 自动重连参数。 */
export interface ReconnectOptions {
  enabled?: boolean
  baseDelayMs?: number
  maxDelayMs?: number
  factor?: number
  /** 抖动比例（0–1），在退避延迟上做 ±jitter 的随机浮动。 */
  jitter?: number
}

/** WsClient 构造参数。 */
export interface WsClientOptions {
  url?: string
  factory?: (url: string) => WebSocket
  reconnect?: ReconnectOptions
}

/** 请求选项。timeoutMs<=0 表示不设超时。 */
export interface RequestOptions {
  timeoutMs?: number
}

/** 请求失败来源：server 表示后端 system/error，transport 表示连接/超时/发送等。 */
export type WsRequestErrorKind = 'server' | 'transport'

/**
 * 请求失败的结构化错误。
 *
 * message 保持与既有文案一致，便于兼容现有提示与测试；上层可据 `kind` 区分后端
 * 业务错误（原样展示 message）与传输错误（统一友好文案）。
 */
export class WsRequestError extends Error {
  readonly kind: WsRequestErrorKind

  constructor(message: string, kind: WsRequestErrorKind) {
    super(message)
    this.name = 'WsRequestError'
    this.kind = kind
  }
}

/** 单条挂起请求。 */
interface PendingRequest {
  resolve: (value: unknown) => void
  reject: (reason: Error) => void
  timer: ReturnType<typeof setTimeout> | null
}

/** 已注册的事件处理器条目。 */
interface EventSubscription {
  pattern: string
  handler: MessageHandler
}

/** 绑定到某个具体 socket 的事件处理器集合，便于替换/关闭时摘除。 */
interface SocketHandlers {
  open: () => void
  message: (event: MessageEvent) => void
  close: () => void
  error: (event: Event) => void
}

const DEFAULT_REQUEST_TIMEOUT_MS = 15_000

const DEFAULT_RECONNECT: Required<ReconnectOptions> = {
  enabled: true,
  baseDelayMs: 1000,
  maxDelayMs: 30_000,
  factor: 2,
  jitter: 0.2,
}

/** 把未知错误值转为 Error。 */
function toError(value: unknown, fallback = '未知错误'): Error {
  if (value instanceof Error) {
    return value
  }
  if (typeof value === 'string' && value) {
    return new Error(value)
  }
  return new Error(fallback)
}

/** 由当前页面地址推导同源 WebSocket 地址（不硬编码端口）。 */
export function defaultWsUrl(): string {
  if (typeof window === 'undefined' || !window.location) {
    return 'ws://localhost/ws'
  }
  const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  return `${scheme}//${window.location.host}/ws`
}

/** 提取 system/error 中的可读消息。 */
function errorMessageFrom(data: unknown): string {
  if (typeof data === 'object' && data !== null) {
    const payload = data as Partial<SystemErrorPayload>
    if (typeof payload.message === 'string' && payload.message) {
      return payload.message
    }
  }
  return '请求失败'
}

/**
 * WS v2 客户端。
 *
 * 一个实例对应一条逻辑连接；通过 connect/disconnect 控制生命周期。
 * 该类不访问任何模块级可变状态，可安全注入假 WebSocket 工厂测试。
 */
export class WsClient {
  private readonly url: string
  private readonly factory: (url: string) => WebSocket
  private readonly reconnectOptions: Required<ReconnectOptions>

  private socket: WebSocket | null = null
  private socketHandlers: SocketHandlers | null = null
  private currentStatus: WsStatus = 'idle'
  private manualClose = false
  private disposed = false
  private reconnectAttempt = 0
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private nextRequestId = 0

  private readonly statusHandlers = new Set<StatusHandler>()
  private readonly openHandlers = new Set<() => void>()
  private readonly protocolErrorHandlers = new Set<ProtocolErrorHandler>()
  private readonly eventSubscriptions: EventSubscription[] = []
  private readonly pending = new Map<string, PendingRequest>()

  constructor(options: WsClientOptions = {}) {
    this.url = options.url ?? defaultWsUrl()
    this.factory = options.factory ?? ((url) => new WebSocket(url))
    this.reconnectOptions = { ...DEFAULT_RECONNECT, ...options.reconnect }
  }

  /** 当前连接状态。 */
  get status(): WsStatus {
    return this.currentStatus
  }

  /** 当前连续重连次数（成功连接后归零）。 */
  get attempt(): number {
    return this.reconnectAttempt
  }

  /** 订阅状态变化，注册时立即回调当前状态。 */
  onStatus(handler: StatusHandler): Unsubscribe {
    this.statusHandlers.add(handler)
    handler(this.currentStatus)
    return () => {
      this.statusHandlers.delete(handler)
    }
  }

  /** 订阅成功连接（含重连成功）；用于重连后重新拉取快照。 */
  onOpen(handler: () => void): Unsubscribe {
    this.openHandlers.add(handler)
    return () => {
      this.openHandlers.delete(handler)
    }
  }

  /** 订阅协议/连接错误。 */
  onProtocolError(handler: ProtocolErrorHandler): Unsubscribe {
    this.protocolErrorHandlers.add(handler)
    return () => {
      this.protocolErrorHandlers.delete(handler)
    }
  }

  /** 建立连接；已连接/连接中时忽略。 */
  connect(): void {
    if (this.disposed) {
      return
    }
    this.manualClose = false
    if (this.currentStatus === 'open' || this.currentStatus === 'connecting') {
      return
    }
    this.clearReconnectTimer()
    this.reconnectAttempt = 0
    this.openSocket('connecting')
  }

  /** 手动断开，并禁止后续自动重连。 */
  disconnect(): void {
    this.manualClose = true
    this.clearReconnectTimer()
    this.rejectPending(new WsRequestError('连接已关闭', 'transport'))
    // 先摘除监听再关闭，旧 socket 的异步 close 不会影响后续新连接。
    this.releaseCurrentSocket(true)
    this.setStatus('closed')
  }

  /** 释放客户端：清理定时器、监听与挂起请求。 */
  dispose(): void {
    this.disposed = true
    this.manualClose = true
    this.clearReconnectTimer()
    this.rejectPending(new WsRequestError('客户端已释放', 'transport'))
    this.releaseCurrentSocket(true)
    this.statusHandlers.clear()
    this.openHandlers.clear()
    this.protocolErrorHandlers.clear()
    this.eventSubscriptions.length = 0
    this.currentStatus = 'closed'
  }

  /**
   * 发送上行消息。
   *
   * 仅在连接 open 且底层 socket 可用时发送；返回 false 表示未发送（不抛错），
   * 便于上层决定重试或提示。
   */
  send(type: string, data?: unknown, id?: string): boolean {
    if (this.currentStatus !== 'open' || !this.socket) {
      return false
    }
    const envelope: Envelope = { v: PROTOCOL_VERSION, type, data: data ?? null }
    if (id !== undefined) {
      envelope.id = id
    }
    try {
      this.socket.send(JSON.stringify(envelope))
      return true
    } catch (error) {
      this.reportProtocolError(toError(error, '发送失败'))
      return false
    }
  }

  /**
   * 发出请求并等待同 id 响应。
   *
   * 未连接时立即 reject；超时或连接关闭同样 reject。system/error 带同 id 时
   * 以其中 message reject。
   */
  request<T = unknown>(type: string, data?: unknown, options: RequestOptions = {}): Promise<T> {
    if (this.disposed) {
      return Promise.reject(new WsRequestError('客户端已释放', 'transport'))
    }
    if (this.currentStatus !== 'open') {
      return Promise.reject(new WsRequestError('WebSocket 未连接', 'transport'))
    }
    const id = this.makeRequestId()
    return new Promise<T>((resolve, reject) => {
      const timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS
      let timer: ReturnType<typeof setTimeout> | null = null
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!this.pending.delete(id)) {
            return
          }
          reject(new WsRequestError(`请求超时: ${type}`, 'transport'))
        }, timeoutMs)
      }
      this.pending.set(id, { resolve: resolve as (value: unknown) => void, reject, timer })
      if (!this.send(type, data, id)) {
        this.pending.delete(id)
        if (timer) {
          clearTimeout(timer)
        }
        reject(new WsRequestError('发送失败', 'transport'))
      }
    })
  }

  /**
   * 订阅下行事件。
   *
   * type 支持精确匹配（如 `system/log`）与尾部通配（如 `official/*`）。
   */
  on<T = unknown>(type: string, handler: MessageHandler<T>): Unsubscribe {
    const subscription: EventSubscription = {
      pattern: type,
      handler: handler as MessageHandler,
    }
    this.eventSubscriptions.push(subscription)
    return () => {
      const index = this.eventSubscriptions.indexOf(subscription)
      if (index >= 0) {
        this.eventSubscriptions.splice(index, 1)
      }
    }
  }

  /** 生成唯一请求 id（实例内单调递增）。 */
  private makeRequestId(): string {
    this.nextRequestId += 1
    return `c-${this.nextRequestId}`
  }

  /** 创建底层 socket 并挂载事件处理；处理器绑定创建时的 socket 实例。 */
  private openSocket(status: WsStatus): void {
    if (this.disposed || this.socket) {
      return
    }
    this.setStatus(status)
    let socket: WebSocket
    try {
      socket = this.factory(this.url)
    } catch (error) {
      this.reportProtocolError(toError(error, '创建 WebSocket 失败'))
      this.scheduleReconnect()
      return
    }
    this.socket = socket
    // 每次事件都确认仍是当前 socket，陈旧实例的事件直接丢弃。
    const isCurrent = (): boolean => socket === this.socket
    const handlers: SocketHandlers = {
      open: () => {
        if (isCurrent()) {
          this.handleOpen()
        }
      },
      message: (event) => {
        if (isCurrent()) {
          this.handleMessage(event)
        }
      },
      close: () => {
        if (isCurrent()) {
          this.handleClose()
        }
      },
      error: (event) => {
        if (isCurrent()) {
          this.handleError(event)
        }
      },
    }
    this.socketHandlers = handlers
    socket.addEventListener('open', handlers.open)
    socket.addEventListener('message', handlers.message)
    socket.addEventListener('close', handlers.close)
    socket.addEventListener('error', handlers.error)
  }

  private readonly handleOpen = (): void => {
    this.reconnectAttempt = 0
    this.setStatus('open')
    for (const handler of Array.from(this.openHandlers)) {
      try {
        handler()
      } catch (error) {
        this.reportProtocolError(toError(error, 'onOpen 回调失败'))
      }
    }
  }

  private readonly handleMessage = (event: MessageEvent): void => {
    const envelope = parseEnvelope(event.data)
    if (!envelope) {
      this.reportProtocolError(new Error('非法协议消息'), event.data)
      return
    }
    const id = typeof envelope.id === 'string' ? envelope.id : ''
    if (id && this.pending.has(id)) {
      this.settle(id, envelope)
      return
    }
    this.dispatch(envelope)
  }

  private readonly handleClose = (): void => {
    // 自然关闭：摘除监听并清空当前 socket，再决定是否重连。
    this.releaseCurrentSocket(false)
    this.rejectPending(new WsRequestError('连接已关闭', 'transport'))
    if (this.disposed || this.manualClose) {
      this.setStatus('closed')
      return
    }
    this.scheduleReconnect()
  }

  private readonly handleError = (event: Event): void => {
    this.reportProtocolError(new Error('WebSocket 连接错误'), event)
  }

  /** 以响应信封结算挂起请求。 */
  private settle(id: string, envelope: Envelope): void {
    const request = this.pending.get(id)
    if (!request) {
      return
    }
    this.pending.delete(id)
    if (request.timer) {
      clearTimeout(request.timer)
    }
    if (envelope.type === 'system/error') {
      request.reject(new WsRequestError(errorMessageFrom(envelope.data), 'server'))
      return
    }
    request.resolve(envelope.data)
  }

  /** 分发给匹配的事件订阅者。 */
  private dispatch(envelope: Envelope): void {
    for (const subscription of Array.from(this.eventSubscriptions)) {
      if (!this.matches(subscription.pattern, envelope.type)) {
        continue
      }
      try {
        subscription.handler(envelope.data, envelope)
      } catch (error) {
        this.reportProtocolError(toError(error, '事件处理器失败'), envelope)
      }
    }
  }

  /** 判断订阅模式是否匹配消息类型。 */
  private matches(pattern: string, type: string): boolean {
    if (pattern.endsWith('*')) {
      return type.startsWith(pattern.slice(0, -1))
    }
    return pattern === type
  }

  /**
   * 规划下一次重连（指数退避 + 抖动 + 上限）。
   *
   * maxDelayMs 是包含抖动后的最终上限：先对指数值封顶，再叠加抖动并再次 clamp，
   * 保证任何随机浮动都不会突破上限。即使状态仍为 reconnecting 也强制通知，
   * 以便订阅方同步最新的 attempt。
   */
  private scheduleReconnect(): void {
    if (this.disposed || this.manualClose) {
      this.setStatus('closed')
      return
    }
    const options = this.reconnectOptions
    if (!options.enabled) {
      this.setStatus('closed')
      return
    }
    this.reconnectAttempt += 1
    const exponential = Math.min(
      options.maxDelayMs,
      options.baseDelayMs * Math.pow(options.factor, this.reconnectAttempt - 1),
    )
    const jitter = exponential * options.jitter * (Math.random() * 2 - 1)
    const delay = Math.max(0, Math.min(options.maxDelayMs, Math.round(exponential + jitter)))
    this.setStatus('reconnecting', true)
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      this.openSocket('reconnecting')
    }, delay)
  }

  /** 摘除当前 socket 的监听并清空引用；可选择主动 close。 */
  private releaseCurrentSocket(close: boolean): void {
    const socket = this.socket
    const handlers = this.socketHandlers
    this.socket = null
    this.socketHandlers = null
    if (socket && handlers) {
      socket.removeEventListener('open', handlers.open)
      socket.removeEventListener('message', handlers.message)
      socket.removeEventListener('close', handlers.close)
      socket.removeEventListener('error', handlers.error)
    }
    if (close && socket) {
      try {
        socket.close()
      } catch {
        // 忽略关闭异常，状态仍需收敛。
      }
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
  }

  /** 拒绝并清空所有挂起请求。 */
  private rejectPending(error: Error): void {
    for (const request of this.pending.values()) {
      if (request.timer) {
        clearTimeout(request.timer)
      }
      request.reject(error)
    }
    this.pending.clear()
  }

  private setStatus(next: WsStatus, force = false): void {
    if (!force && this.currentStatus === next) {
      return
    }
    this.currentStatus = next
    for (const handler of Array.from(this.statusHandlers)) {
      try {
        handler(next)
      } catch (error) {
        this.reportProtocolError(toError(error, '状态回调失败'))
      }
    }
  }

  private reportProtocolError(error: Error, raw?: unknown): void {
    for (const handler of Array.from(this.protocolErrorHandlers)) {
      try {
        handler(error, raw)
      } catch {
        // 错误回调自身异常不应影响客户端运行。
      }
    }
  }
}
