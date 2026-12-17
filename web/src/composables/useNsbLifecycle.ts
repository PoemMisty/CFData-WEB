import { onBeforeUnmount, onMounted, watch } from 'vue'
import type { TaskEndedPayload } from '../lib/ws/protocol'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useTaskStore } from '../stores/task'
import { useToast } from './useToast'

/** 非标页结束提示出口类型（`useToast()` 返回值）。 */
type ToastApi = ReturnType<typeof useToast>

/**
 * 分发非标任务的结束提示。
 *
 * 仅处理 `mode='nsb'`；`speed` 由全局常驻测速调度器处理（避免切换路由丢失），
 * `reallink` 由 `bindRealtime` 的复验处理器集中提示，均不在此重复弹出。
 *
 * @param payload 最近一次被 task store 接收的结束负载。
 * @param toast 提示出口。
 */
function notifyNsbEnded(payload: TaskEndedPayload | null, toast: ToastApi): void {
  if (!payload || payload.snapshot?.mode !== 'nsb') {
    return
  }
  if (payload.outcome === 'complete') {
    toast.success('非标任务完成')
  } else if (payload.outcome === 'stopped') {
    toast.info('任务已停止')
  } else {
    toast.error(payload.error ? `任务异常：${payload.error}` : '任务异常结束')
  }
}

/**
 * 非标页生命周期：配置按需加载、连接 open 恢复任务快照、非标结束事件提示。
 *
 * 连接 open（含重连）只发 `task/query`，不重复 `config/get`。结束提示按任务模式
 * 过滤：仅 `nsb` 在此提示；`speed` 由全局调度器处理，`reallink` 由
 * `bindRealtime` 的复验处理器集中发出，避免双 toast 与离页丢失。
 */
export function useNsbLifecycle(): void {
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
    (payload) => notifyNsbEnded(payload, toast),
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
