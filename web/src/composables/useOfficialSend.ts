import { useConnectionStore } from '../stores/connection'
import { useToast } from './useToast'

/** 发送上行帧函数；未连接或发送失败返回 false 并 toast。 */
export type OfficialSend = (type: string, data?: unknown) => boolean

/**
 * 官方/非标页共用上行发送器。
 *
 * 任务类消息为 fire-and-forget：只调用 WsClient.send，不等待逐请求应答；
 * 失败时以 toast 提示，状态仍由下行事件驱动。
 */
export function useOfficialSend(): OfficialSend {
  const connection = useConnectionStore()
  const toast = useToast()
  return (type, data) => {
    const ok = connection.client?.send(type, data) ?? false
    if (!ok) {
      toast.error('发送失败：连接未就绪')
    }
    return ok
  }
}
