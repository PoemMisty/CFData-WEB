import { onBeforeUnmount, onMounted, watch } from 'vue'
import type { TaskEndedPayload } from '../lib/ws/protocol'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useTaskStore } from '../stores/task'
import { useToast } from './useToast'

/** 官方页结束提示出口类型（`useToast()` 返回值）。 */
type ToastApi = ReturnType<typeof useToast>

/**
 * 分发官方页/地址库精简任务的结束提示。
 *
 * 仅处理 `official` 与 `compact`；`speed` 的结束副作用（清空结果/提示条/toast）
 * 由全局常驻的测速调度器集中处理，链路复验由 `bindRealtime` 处理，避免重复提示。
 *
 * @param payload 最近一次被 task store 接收的结束负载。
 * @param toast 提示出口。
 */
function notifyOfficialEnded(payload: TaskEndedPayload | null, toast: ToastApi): void {
  if (!payload) {
    return
  }
  const mode = payload.snapshot?.mode
  if (mode === 'compact') {
    notifyCompactEnded(payload, toast)
    return
  }
  if (mode !== 'official') {
    return
  }
  if (payload.outcome === 'complete') {
    toast.success('官方任务完成')
  } else if (payload.outcome === 'stopped') {
    toast.info('任务已停止')
  } else {
    toast.error(payload.error ? `任务异常：${payload.error}` : '任务异常结束')
  }
}

/**
 * 地址库精简按 `phase` 文案提示完成/停止/异常。
 *
 * 后端失败同样以 `complete` 结束（`phase=精简失败`），必须先判失败，避免源加载
 * 失败误报零命中、写盘失败误报成功；失败只给固定中性文案，不回显原始错误。
 */
function notifyCompactEnded(payload: TaskEndedPayload, toast: ToastApi): void {
  const snapshot = payload.snapshot
  if (payload.outcome === 'complete') {
    if (snapshot.phase === '精简失败') {
      toast.error('地址库精简失败，请查看服务端日志')
    } else if (snapshot.resultCount === 0) {
      // 真零命中：后端保留原库，按 info 提示而非误报成功。
      toast.info('未发现可保留的 IPv4 子网，已保留原始地址库')
    } else {
      toast.success('地址库精简完成')
    }
    return
  }
  if (payload.outcome === 'stopped') {
    toast.info('地址库精简已停止')
  } else {
    toast.error(payload.error ? `任务异常：${payload.error}` : '任务异常结束')
  }
}

/**
 * 官方页生命周期：配置按需加载、连接 open 恢复任务快照、非测速结束事件提示。
 *
 * 连接 open（含重连）只发 `task/query`，不重复 `config/get`——配置 store 已在
 * 连接建立时接收 `config/init`。卸载时解除 open 订阅，避免页面切换后继续发帧。
 * 测速结束不在此订阅，由全局常驻调度器处理，防止离页丢失清空与提示。
 */
export function useOfficialLifecycle(): void {
  const connection = useConnectionStore()
  const config = useConfigStore()
  const task = useTaskStore()
  const toast = useToast()
  let unsubscribeOpen: (() => void) | null = null

  /** 已连接且尚未加载时拉取一次配置。 */
  function maybeLoadConfig(): void {
    if (connection.connected && !config.loaded && !config.loading) {
      void config.load()
    }
  }

  /** 订阅 open（含重连）；不重复 config/get。 */
  function attachOpen(): void {
    unsubscribeOpen?.()
    unsubscribeOpen = null
    const client = connection.client
    if (!client) {
      return
    }
    unsubscribeOpen = client.onOpen(() => {
      client.send('task/query', null)
    })
  }

  watch(
    () => connection.connected,
    (connected) => {
      if (connected) {
        maybeLoadConfig()
      }
    },
  )
  watch(
    () => connection.client,
    () => attachOpen(),
  )
  watch(
    () => task.lastEnded,
    (payload) => notifyOfficialEnded(payload, toast),
  )

  onMounted(() => {
    attachOpen()
    // 进入页面先清理上一个页面遗留的配置错误（save/reset 共用 lastError）。
    config.clearError()
    if (connection.connected) {
      connection.client?.send('task/query', null)
      maybeLoadConfig()
    }
  })

  onBeforeUnmount(() => {
    unsubscribeOpen?.()
    unsubscribeOpen = null
  })
}
