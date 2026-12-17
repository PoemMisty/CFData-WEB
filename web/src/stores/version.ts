import { defineStore } from 'pinia'
import { ref } from 'vue'
import type { VersionInfoPayload } from '../lib/ws/protocol'
import { useConnectionStore } from './connection'

/**
 * 全局版本与更新状态。
 *
 * 连接建立后后台自动向 `system/version_check` 探测一次最新版本，供 Header 展示
 * “有更新”提醒；失败保持静默，不打扰用户（详细结果仍可在设置页手动检查）。
 * 仅接受 http(s) 的 release 链接，避免异常返回值触发脚本协议。
 */
export const useVersionStore = defineStore('version', () => {
  const connection = useConnectionStore()

  /** 最新版本号；未成功检查时为空。 */
  const latest = ref('')
  /** 是否存在可用更新。 */
  const hasUpdate = ref(false)
  /** 安全校验后的 release 链接；无有效链接时为空。 */
  const url = ref('')
  /** 是否已完成过一次成功检查（失败不置 true，允许后续重试）。 */
  const checked = ref(false)
  /** 检查请求进行中，避免连接抖动时重复请求。 */
  const checking = ref(false)

  /**
   * 后台检查更新。
   *
   * 未连接、已在检查或已成功检查过时直接返回；成功写入 latest/hasUpdate/url，
   * 本次会话后续重连不再重复请求。任何失败均静默，保留上一次成功结果，避免
   * Header 提醒闪烁，并允许之后重试。
   */
  async function check(): Promise<void> {
    if (checking.value || checked.value || !connection.connected) {
      return
    }
    checking.value = true
    try {
      const client = connection.ensureClient()
      const payload = await client.request<VersionInfoPayload>('system/version_check')
      if (
        !payload ||
        typeof payload.latest !== 'string' ||
        typeof payload.hasUpdate !== 'boolean'
      ) {
        throw new Error('版本响应无效')
      }
      latest.value = payload.latest
      hasUpdate.value = payload.hasUpdate
      const candidate = payload.url ?? ''
      url.value = /^https?:\/\//i.test(candidate) ? candidate : ''
      checked.value = true
    } catch {
      // 后台检查失败保持静默，不弹提示、不覆盖已有结果。
    } finally {
      checking.value = false
    }
  }

  return { latest, hasUpdate, url, checked, checking, check }
})
