import { ref } from 'vue'
import { defineStore } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import type {
  CacheClearResult,
  ConfigDataPayload,
  ConfigFile,
  ConfigSavedPayload,
  ResetConfigResult,
} from '../lib/ws/protocol'
import { redactProxyUserinfo } from '../lib/proxy'
import { normalizeRelinkConfig } from '../lib/nsb'

/**
 * 从异常中提取可读文本并脱敏代理 userinfo。
 *
 * 错误消息可能回显含 userinfo 的代理 URL（如 `socks5://user:p@ss@host:1080`），
 * 该文本会经 SettingsView toast 展示，故在唯一出口统一脱敏，避免口令泄露。
 */
function errorText(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error)
  return redactProxyUserinfo(message)
}

/**
 * 配置 store：持有当前配置、脏标记，并通过注入的 WsClient 读写后端。
 *
 * client 由接入层通过 setClient 注入，避免 store 直接创建连接。
 */
export const useConfigStore = defineStore('config', () => {
  const config = ref<ConfigFile | null>(null)
  /** 后端下发的调试日志文件实际路径；未提供时为空串。 */
  const debugLogPath = ref('')
  const loaded = ref(false)
  const dirty = ref(false)
  const loading = ref(false)
  const lastError = ref<string | null>(null)
  const lastMessage = ref<string | null>(null)
  const lastReset = ref<ResetConfigResult | null>(null)
  /** 最近一次“清理本地缓存”结果；供设置页展示，不影响配置状态。 */
  const lastCacheClear = ref<CacheClearResult | null>(null)
  /**
   * 重连 `config/init` 因保留未保存编辑而产生的可见提示。
   *
   * 与 `lastMessage`（保存/重置成功）区分，避免被后续成功提示覆盖而丢失“编辑已保留”信息；
   * 显式加载、保存成功或重置成功后清空。
   */
  const initNotice = ref<string | null>(null)

  let client: WsClient | null = null

  /** 注入用于请求的客户端。 */
  function setClient(next: WsClient | null): void {
    client = next
  }

  /**
   * 应用后端下发的配置（config/data 与显式加载结果），会覆盖当前编辑。
   *
   * 缺少 debugLogPath 字段时视为空串清空旧路径，避免重连/切换服务端后残留过期路径。
   */
  function applyConfig(next: ConfigFile, nextDebugLogPath?: string): void {
    debugLogPath.value = nextDebugLogPath ?? ''
    config.value = next
    loaded.value = true
    dirty.value = false
    lastError.value = null
    initNotice.value = null
  }

  /**
   * 应用连接建立时主动下发的 `config/init`。
   *
   * 重连可能随时到达，若把服务端旧值直接覆盖本地草稿会静默丢失用户编辑。
   * 因此存在未保存修改时保留草稿，仅给出可见提示；否则等同 `applyConfig`。
   * 显式 `config/get`（加载/重载）仍走 `applyConfig`，可主动覆盖草稿。
   * 日志文件路径属于运行期元信息而非草稿内容，无论是否保留编辑都会更新。
   */
  function applyInit(next: ConfigFile, nextDebugLogPath?: string): void {
    const nextPath = nextDebugLogPath ?? ''
    debugLogPath.value = nextPath
    if (dirty.value && config.value) {
      initNotice.value = '连接已重建：检测到未保存修改，已保留当前编辑'
      return
    }
    applyConfig(next, nextPath)
  }

  /** 直接替换配置并标记为脏。 */
  function setConfig(next: ConfigFile): void {
    config.value = next
    loaded.value = true
    dirty.value = true
  }

  /** 以浅合并方式更新配置并标记为脏。 */
  function update(patch: Partial<ConfigFile>): void {
    if (!config.value) {
      return
    }
    config.value = { ...config.value, ...patch }
    dirty.value = true
    // 用户已开始新的编辑，重连保留提示不再适用。
    initNotice.value = null
  }

  /**
   * 按点路径更新嵌套字段并标记为脏。
   *
   * 仅浅拷贝沿途节点，未触碰的分支保持原引用，兼顾不可变更新与开销。
   * 路径不存在分级对象时静默忽略（返回不变），避免误写破坏结构。
   * 注意：数字字段的清空/非法输入由调用方写为 null，保存前须经校验拦截。
   */
  function updatePath(path: string, value: unknown): void {
    const current = config.value
    if (!current) {
      return
    }
    const keys = path.split('.').filter((key) => key.length > 0)
    if (keys.length === 0) {
      return
    }

    const root = { ...current } as Record<string, unknown>
    let source: Record<string, unknown> = current as unknown as Record<string, unknown>
    let target = root
    for (let index = 0; index < keys.length - 1; index += 1) {
      const key = keys[index]
      const child = source[key]
      if (typeof child !== 'object' || child === null || Array.isArray(child)) {
        return
      }
      const copy = { ...(child as Record<string, unknown>) }
      target[key] = copy
      source = child as Record<string, unknown>
      target = copy
    }

    target[keys[keys.length - 1]] = value
    config.value = root as unknown as ConfigFile
    dirty.value = true
    // 继续编辑后旧的重连提示会误导，立即清除。
    initNotice.value = null
  }

  /** 手动关闭重连保留提示（不影响配置与脏标记）。 */
  function dismissNotice(): void {
    initNotice.value = null
  }

  /** 手动清除最近一次操作错误提示。 */
  function clearError(): void {
    lastError.value = null
  }

  /** 应用保存结果。 */
  function applySaved(payload: ConfigSavedPayload): void {
    if (payload.success) {
      dirty.value = false
      lastError.value = null
      lastMessage.value = payload.message ?? null
      initNotice.value = null
      return
    }
    lastError.value = redactProxyUserinfo(payload.message ?? '保存失败')
  }

  /** 应用重置结果。 */
  function applyReset(result: ResetConfigResult): void {
    lastReset.value = result
    if (result.success) {
      config.value = null
      loaded.value = false
      dirty.value = false
      lastError.value = null
      lastMessage.value = result.reminder || null
      initNotice.value = null
      return
    }
    // 回执可能回显代理 userinfo，进入 toast 前统一脱敏。
    lastError.value = redactProxyUserinfo(result.reminder || '重置失败')
  }

  /** 请求当前配置；返回是否成功。 */
  async function load(): Promise<boolean> {
    if (!client) {
      lastError.value = 'WebSocket 客户端未注入'
      return false
    }
    loading.value = true
    lastError.value = null
    try {
      const payload = await client.request<ConfigDataPayload>('config/get')
      if (!payload || !payload.config) {
        throw new Error('配置响应缺少 config')
      }
      applyConfig(payload.config, payload.debugLogPath)
      return true
    } catch (error) {
      lastError.value = errorText(error)
      return false
    } finally {
      loading.value = false
    }
  }

  /** 保存当前配置；返回是否成功。 */
  async function save(): Promise<boolean> {
    if (!client) {
      lastError.value = 'WebSocket 客户端未注入'
      return false
    }
    if (!config.value) {
      lastError.value = '配置尚未加载'
      return false
    }
    loading.value = true
    lastError.value = null
    try {
      // 在持久化边界归一化链路复验空域名，避免后端按“空=配置错误”拒绝启动。
      // 仅用于上行 payload；保存成功后再同步内存，失败时保留用户原编辑。
      const nsb = config.value.nsb
        ? normalizeRelinkConfig(config.value.nsb)
        : config.value.nsb
      const payloadConfig =
        nsb !== config.value.nsb ? { ...config.value, nsb } : config.value
      const payload = await client.request<ConfigSavedPayload>('config/save', {
        config: payloadConfig,
      })
      if (payload.success && payloadConfig !== config.value) {
        config.value = payloadConfig
      }
      applySaved(payload)
      return payload.success
    } catch (error) {
      lastError.value = errorText(error)
      return false
    } finally {
      loading.value = false
    }
  }

  /** 重置配置；成功返回结果，失败返回 null。 */
  async function reset(): Promise<ResetConfigResult | null> {
    if (!client) {
      lastError.value = 'WebSocket 客户端未注入'
      return null
    }
    loading.value = true
    lastError.value = null
    try {
      const result = await client.request<ResetConfigResult>('config/reset')
      applyReset(result)
      return result
    } catch (error) {
      lastError.value = errorText(error)
      return null
    } finally {
      loading.value = false
    }
  }

  /** 清理本地缓存；成功返回结果，失败返回 null。不改变当前配置。 */
  async function clearCache(): Promise<CacheClearResult | null> {
    if (!client) {
      lastError.value = 'WebSocket 客户端未注入'
      return null
    }
    loading.value = true
    lastError.value = null
    try {
      const result = await client.request<CacheClearResult>('cache/clear')
      lastCacheClear.value = result
      if (result.success) {
        lastMessage.value = result.reminder || '本地缓存已清理'
      } else {
        // 失败原因可能包含文件名/系统错误文本；进入 toast 前统一脱敏代理 userinfo。
        lastError.value = redactProxyUserinfo(result.failed.join('；') || '清理本地缓存失败')
      }
      return result
    } catch (error) {
      lastError.value = errorText(error)
      return null
    } finally {
      loading.value = false
    }
  }

  return {
    config,
    debugLogPath,
    loaded,
    dirty,
    loading,
    lastError,
    lastMessage,
    lastReset,
    lastCacheClear,
    initNotice,
    setClient,
    applyConfig,
    applyInit,
    setConfig,
    update,
    updatePath,
    dismissNotice,
    clearError,
    applySaved,
    applyReset,
    load,
    save,
    reset,
    clearCache,
  }
})
