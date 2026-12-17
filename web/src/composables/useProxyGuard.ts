import { onBeforeUnmount } from 'vue'
import { useConnectionStore } from '../stores/connection'
import { useProxyCountryStore } from '../stores/proxyCountry'
import { useToast } from './useToast'

/** 动作前地区/代理守卫。 */
export interface ProxyGuardApi {
  /**
   * 检测通过后执行 proceed；告警时暂时挂起，待用户在弹窗中确认或取消。
   *
   * `cancel` 可选：用户点击停止/关闭弹窗或连接断开时调用，用于复位调用方在等待
   * 期间先行置位的 pending/loading 状态。未连接或无客户端时直接放行。
   */
  guard: (proceed: () => void, cancel?: () => void) => void
}

/**
 * 组合连接状态与代理检测 store，返回页面动作守卫。
 *
 * 断线/重连时关闭告警弹窗并丢弃待放行动作由 `App.vue` 单点监听连接状态完成，
 * 避免各页面重复取消；本组合式仅在页面卸载时取消仍等待确认的动作。连接恢复后
 * 服务端会主动下发新的检测结果。
 */
export function useProxyGuard(): ProxyGuardApi {
  const connection = useConnectionStore()
  const proxyCountry = useProxyCountryStore()
  const toast = useToast()

  // 离开页面时取消仍在等待确认的动作，避免全局弹窗的“强制继续”误触发已离开页面的动作。
  onBeforeUnmount(() => proxyCountry.cancel())

  return {
    guard: (proceed: () => void, cancel?: () => void) => {
      // 检测请求需要一次往返；在真正发起前给用户即时反馈（短时 info toast），
      // 避免点击后无响应感。连接未就绪时 store 会直接放行，不提示。
      if (connection.client?.status === 'open' && !proxyCountry.modalOpen) {
        toast.info('正在检测网络环境…', 2000)
      }
      proxyCountry.guard(connection.client, proceed, cancel)
    },
  }
}
