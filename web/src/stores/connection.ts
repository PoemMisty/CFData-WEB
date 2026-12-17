import { computed, ref, shallowRef } from 'vue'
import { defineStore } from 'pinia'
import { WsClient, type Unsubscribe, type WsStatus } from '../lib/ws/client'

/**
 * 连接 store：包装 WsClient 的状态与生命周期。
 *
 * client 默认在首次使用时惰性创建；测试可通过 setClient 注入带假工厂的实例。
 * 不在模块顶层创建 WebSocket，也不持有模块级可变状态。
 */
export const useConnectionStore = defineStore('connection', () => {
  const client = shallowRef<WsClient | null>(null)
  const status = ref<WsStatus>('idle')
  const lastError = ref<string | null>(null)
  const attempt = ref(0)
  const connected = computed(() => status.value === 'open')

  let detach: Unsubscribe | null = null
  let ownsClient = false

  /** 订阅客户端状态与错误；先解绑旧订阅。 */
  function attach(target: WsClient): void {
    detach?.()
    const unsubscribeStatus = target.onStatus((next) => {
      status.value = next
      attempt.value = target.attempt
      if (next === 'open') {
        lastError.value = null
      }
    })
    const unsubscribeError = target.onProtocolError((error) => {
      lastError.value = error.message
    })
    detach = () => {
      unsubscribeStatus()
      unsubscribeError()
    }
    status.value = target.status
    attempt.value = target.attempt
  }

  /** 返回当前客户端；不存在时惰性创建。 */
  function ensureClient(): WsClient {
    if (!client.value) {
      client.value = new WsClient()
      ownsClient = true
      attach(client.value)
    }
    return client.value
  }

  /** 注入外部客户端（测试或接入层）；替换时释放此前由本 store 创建的实例。 */
  function setClient(next: WsClient): void {
    if (client.value === next) {
      return
    }
    detach?.()
    if (client.value && ownsClient) {
      client.value.dispose()
    }
    client.value = next
    ownsClient = false
    attach(next)
  }

  /** 建立连接（已连接时忽略）。 */
  function connect(): void {
    lastError.value = null
    ensureClient().connect()
  }

  /** 手动断开并停止自动重连。 */
  function disconnect(): void {
    client.value?.disconnect()
  }

  /**
   * 强制重连：先断开当前连接（停止自动重连并拒绝挂起请求），再建立新连接。
   *
   * 与 `connect()` 的幂等语义不同，用于连接徽标点击等显式用户操作；
   * 旧 socket 由客户端身份守卫安全丢弃，不会污染新连接。
   */
  function reconnect(): void {
    const target = ensureClient()
    target.disconnect()
    lastError.value = null
    target.connect()
  }

  /** 释放订阅与客户端；仅释放本 store 自建实例，不 dispose 外部注入的 client。 */
  function dispose(): void {
    detach?.()
    detach = null
    if (client.value && ownsClient) {
      client.value.dispose()
    }
    client.value = null
    ownsClient = false
    status.value = 'idle'
    attempt.value = 0
  }

  return {
    client,
    status,
    lastError,
    attempt,
    connected,
    ensureClient,
    setClient,
    connect,
    disconnect,
    reconnect,
    dispose,
  }
})
