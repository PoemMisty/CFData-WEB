/*
 * 「下载服务端日志」组合式：WS 预检可用性后，经受认证 HTTP 端点原生下载。
 *
 * 设计要点：WS 只做 `system/log_download` 预检（不传文件内容），实际字节由
 * `GET /logs/debug` 流式返回；前端用 `<a download>` 触发浏览器原生下载，因此
 * Android 等无 root 环境也能取到服务端 `cfdata-debug.log`。失败只 toast，不抛出。
 */

import { ref, type Ref } from 'vue'
import { triggerUrlDownload } from '../lib/download'
import { withDownloadTimestamp } from '../lib/export'
import { WsRequestError } from '../lib/ws/client'
import type { LogDownloadResultPayload } from '../lib/ws/protocol'
import { useConnectionStore } from '../stores/connection'
import { useToast } from './useToast'

/** useServerLogDownload 暴露的状态与操作。 */
export interface UseServerLogDownloadApi {
  /** 预检请求进行中；用于按钮 loading 与防重复点击。 */
  loading: Ref<boolean>
  /** 预检并触发服务端日志下载。 */
  downloadServerLog: () => Promise<void>
}

/** 服务端日志下载端点（受认证保护，与后端 `/logs/debug` 路由一致）。 */
const SERVER_LOG_URL = '/logs/debug'

/** 后端返回的原始日志文件名；下载时由前端加本地时间戳。 */
const SERVER_LOG_FILENAME = 'cfdata-debug.log'

/**
 * 创建「下载服务端日志」操作。
 *
 * 必须在组件 setup 或已激活 Pinia 的上下文中调用。未连接时提示且不发请求；
 * 预检失败/不可用/请求异常均 toast，不抛出异常。
 */
export function useServerLogDownload(): UseServerLogDownloadApi {
  const connection = useConnectionStore()
  const toast = useToast()
  const loading = ref(false)

  /**
   * 预检并下载服务端调试日志。
   *
   * 未连接时提示“未连接”并直接返回；预检成功且 `available=true` 时触发
   * `GET /logs/debug` 原生下载，文件名使用本地时间戳。后端 `server` 错误（如
   * 调试日志未开启）原样展示 message；传输类错误统一提示稍后重试，避免暴露
   * “请求超时/未连接”等内部细节。
   */
  async function downloadServerLog(): Promise<void> {
    const client = connection.client
    if (!connection.connected || !client) {
      toast.info('未连接，无法下载服务端日志')
      return
    }
    loading.value = true
    try {
      const result = await client.request<LogDownloadResultPayload>('system/log_download')
      if (!result || result.available !== true) {
        toast.error('服务端日志不可用')
        return
      }
      triggerUrlDownload(SERVER_LOG_URL, withDownloadTimestamp(SERVER_LOG_FILENAME))
      toast.success('已开始下载服务端日志')
    } catch (err) {
      if (err instanceof WsRequestError && err.kind === 'server') {
        // 后端 system/error 的 message 已是对用户友好的固定文案，优先原样展示。
        toast.error(err.message || '下载服务端日志失败')
      } else if (err instanceof WsRequestError && err.kind === 'transport') {
        toast.error('下载服务端日志失败，请稍后重试')
      } else {
        toast.error(err instanceof Error && err.message ? err.message : '下载服务端日志失败')
      }
    } finally {
      loading.value = false
    }
  }

  return { loading, downloadServerLog }
}
