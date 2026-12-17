import { ref } from 'vue'
import type { NSBIPTypeFilter, NSBQualifiedFilter } from '../lib/nsb'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useTaskStore } from '../stores/task'
import { useNsbActions } from './useNsbActions'
import { useNsbAvailability } from './useNsbAvailability'
import { useNsbForm } from './useNsbForm'
import { useNsbLifecycle } from './useNsbLifecycle'
import { useNsbRows } from './useNsbRows'
import { useNsbSpeed } from './useNsbSpeed'
import { useOfficialClipboard } from './useOfficialClipboard'
import { useOfficialPending } from './useOfficialPending'
import { useProxyGuard } from './useProxyGuard'
import { useOfficialSend } from './useOfficialSend'

/**
 * 非标优选页总装。
 *
 * 将表单、派生行、可用性、pending、上行发送与生命周期组合为页面 API；所有上行
 * 任务为 fire-and-forget，结果与状态依赖协议既有下行事件。开始扫描 pending 由
 * `nsb/progress`/快照或 `nsb/start_failed` 结算，不依赖 10s 通用超时。测速归属通过
 * results store 的 `nsb` 桶隔离，避免与官方页互相清空。
 */
export function useNsbPage() {
  const connection = useConnectionStore()
  const config = useConfigStore()
  const task = useTaskStore()
  const ipTypeFilter = ref<NSBIPTypeFilter>('all')
  const qualifiedFilter = ref<NSBQualifiedFilter>('all')

  const formApi = useNsbForm()
  const rows = useNsbRows(formApi.form, ipTypeFilter, qualifiedFilter)
  const pendingApi = useOfficialPending({ mode: 'nsb' })
  const availability = useNsbAvailability(pendingApi.pending, rows.mergedRows)
  const send = useOfficialSend()
  const proxyGuard = useProxyGuard()
  const actions = useNsbActions({
    pending: pendingApi.pending,
    canStart: availability.canStart,
    canReallink: availability.canReallink,
    canStop: availability.canStop,
    form: formApi.form,
    validate: formApi.validate,
    begin: pendingApi.begin,
    settle: pendingApi.settle,
    dismissProgress: rows.dismissProgress,
    send,
    guard: proxyGuard.guard,
  })
  const speed = useNsbSpeed({
    form: formApi.form,
    mergedRows: rows.mergedRows,
    pending: pendingApi.pending,
    canSpeed: availability.canSpeed,
    begin: pendingApi.begin,
    settle: pendingApi.settle,
    send,
    guard: proxyGuard.guard,
  })
  const { copyText } = useOfficialClipboard()
  useNsbLifecycle()

  return {
    connection,
    config,
    task,
    ...rows,
    ...availability,
    ...actions,
    ...speed,
    form: formApi.form,
    formErrors: formApi.errors,
    pending: pendingApi.pending,
    ipTypeFilter,
    qualifiedFilter,
    updateForm: formApi.update,
    loadCurrentSettings: formApi.loadCurrent,
    resetDefaults: formApi.reset,
    copyText,
  }
}
