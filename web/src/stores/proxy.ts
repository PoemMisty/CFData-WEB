import { ref } from 'vue'
import { defineStore } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import type { ProxyDataPayload, ProxySavedPayload } from '../lib/ws/protocol'
import { redactProxyUserinfo } from '../lib/proxy'

/** 从异常中提取可读文本。 */
function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/** 对服务端/异常文本做代理 userinfo 脱敏后展示。 */
function safeText(text: string): string {
  return redactProxyUserinfo(text)
}

/**
 * 管理面代理 store：通过带 `id` 的请求/响应读写运行时生效代理。
 *
 * 与 `config` store 的 `network.proxy`（持久化配置）职责区分：本 store 只反映
 * 后端当前运行期实际生效的代理值，并提供读取/应用动作。client 由接入层注入，
 * 未注入或未连接时安全回退（返回 false 且记录错误文本），不抛异常。
 *
 * `effective` 语义：读取成功时为后端当前运行期值；`apply` 成功后为“最近一次成功应用
 * 的输入值”。前端不自动回拉，避免无后端实现时挂起；归一化（如补全 scheme）留待 M5，
 * 需要时由用户再次读取。
 *
 * 并发约束：`loadingGet`/`loadingSet` 分别表示读取/应用请求进行中，UI 应按动作
 * 分别禁用对应按钮，避免任一请求时误判另一动作仍在加载或重复提交。store 亦拒绝
 * 任一动作进行中发起的另一动作（返回 `false`），防止读取结果覆盖正在应用的状态。
 *
 * `lastAction` 记录**最近一次完成**的动作，供 UI 在“读取成功/应用成功/失败”之间
 * 选择展示；动作一开始会先置 `null`，避免加载期间复用上一次的成功态而掩盖失败。
 * `lastSaved` 单独保留最近一次应用回执，读取不会清空它。
 */
export const useProxyStore = defineStore('proxy', () => {
  /** 当前运行时生效的代理；`null` 表示尚未读取。 */
  const effective = ref<string | null>(null)
  /** `proxy/get` 读取请求进行中。 */
  const loadingGet = ref(false)
  /** `proxy/set` 应用请求进行中。 */
  const loadingSet = ref(false)
  /** 最近一次 `proxy/saved` 回包（成功或失败）；读取不会清空。 */
  const lastSaved = ref<ProxySavedPayload | null>(null)
  /** 最近一次读取/应用失败文本（已脱敏）。 */
  const lastError = ref<string | null>(null)
  /** 最近一次完成的动作，用于 UI 区分读取/应用成功文案。 */
  const lastAction = ref<'get' | 'set' | null>(null)

  let client: WsClient | null = null

  /** 注入用于请求的客户端；传 `null` 解除注入。 */
  function setClient(next: WsClient | null): void {
    client = next
  }

  /**
   * 读取运行时生效代理（`proxy/get`）。
   *
   * 成功时写入 `effective` 并清除错误；失败/未注入/未连接时保留旧值并记录错误，
   * 返回 `false`。
   */
  async function load(): Promise<boolean> {
    if (!client) {
      lastError.value = 'WebSocket 客户端未注入'
      return false
    }
    // 并发保护：应用请求进行中不允许读取，避免返回值覆盖正在应用的状态。
    if (loadingGet.value || loadingSet.value) {
      return false
    }
    // 动作一开始即清除上次完成动作：加载/应用进行中不再复用旧 `lastAction`
    // 渲染“已读取/已应用”成功态，避免掩盖上一次失败（见 UI 状态守卫）。
    lastAction.value = null
    loadingGet.value = true
    lastError.value = null
    try {
      const payload = await client.request<ProxyDataPayload>('proxy/get')
      if (!payload || typeof payload.proxy !== 'string') {
        throw new Error('代理响应缺少 proxy')
      }
      effective.value = payload.proxy
      lastAction.value = 'get'
      return true
    } catch (error) {
      lastError.value = safeText(errorText(error))
      lastAction.value = 'get'
      return false
    } finally {
      loadingGet.value = false
    }
  }

  /**
   * 应用代理到运行时（`proxy/set`）。
   *
   * `proxy` 为空串表示清除管理面代理。成功时同步 `effective` 并清除错误；
   * 后端返回 `success=false` 或请求异常时保留旧的 `effective` 并记录错误，返回 false。
   */
  async function apply(proxy: string): Promise<boolean> {
    if (!client) {
      lastError.value = 'WebSocket 客户端未注入'
      return false
    }
    // 并发保护：读取请求进行中不允许应用，避免两路响应相互覆盖。
    if (loadingGet.value || loadingSet.value) {
      return false
    }
    // 同 load：动作开始即清除上次完成动作，避免应用进行中仍显示旧的“已读取”成功态。
    lastAction.value = null
    loadingSet.value = true
    lastError.value = null
    lastSaved.value = null
    try {
      const payload = await client.request<ProxySavedPayload>('proxy/set', { proxy })
      // 对齐 load：回包缺失或 success 非布尔时给可读错误，避免解引用 null 崩溃。
      if (!payload || typeof payload.success !== 'boolean') {
        throw new Error('代理回执缺少 success')
      }
      lastSaved.value = {
        success: payload.success,
        message: payload.message ? safeText(payload.message) : undefined,
      }
      lastAction.value = 'set'
      if (!payload.success) {
        lastError.value = safeText(payload.message ?? '应用代理失败')
        return false
      }
      effective.value = proxy
      return true
    } catch (error) {
      lastSaved.value = null
      lastError.value = safeText(errorText(error))
      lastAction.value = 'set'
      return false
    } finally {
      loadingSet.value = false
    }
  }

  return {
    effective,
    loadingGet,
    loadingSet,
    lastSaved,
    lastError,
    lastAction,
    setClient,
    load,
    apply,
  }
})
