import { ref } from 'vue'
import { type TestFilter } from '../lib/official'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useTaskStore } from '../stores/task'
import { useOfficialActions } from './useOfficialActions'
import { useOfficialAvailability } from './useOfficialAvailability'
import { useOfficialClipboard } from './useOfficialClipboard'
import { useOfficialDataCenters } from './useOfficialDataCenters'
import { useOfficialForm } from './useOfficialForm'
import { useOfficialLifecycle } from './useOfficialLifecycle'
import { useOfficialPending } from './useOfficialPending'
import { useProxyGuard } from './useProxyGuard'
import { useOfficialRows } from './useOfficialRows'
import { useOfficialSend } from './useOfficialSend'
import { useOfficialSpeed } from './useOfficialSpeed'
import { useOfficialTestDc } from './useOfficialTestDc'

/**
 * 官方优选页总装。
 *
 * 将表单、派生行、可用性、pending、上行发送与生命周期组合为页面 API；
 * 所有上行任务为 fire-and-forget，结果与状态依赖协议既有下行事件。
 */
export function useOfficialPage() {
  const connection = useConnectionStore()
  const config = useConfigStore()
  const task = useTaskStore()
  const selectedIps = ref<string[]>([])
  const testFilter = ref<TestFilter>('all')

  const formApi = useOfficialForm()
  const rows = useOfficialRows(formApi.form, testFilter)
  const { dcSummary, speedableDcs } = useOfficialDataCenters(
    rows.scanResults,
    rows.mergedTestRows,
  )
  const testDcApi = useOfficialTestDc(rows.mergedTestRows, rows.testRows)
  const pendingApi = useOfficialPending()
  const availability = useOfficialAvailability(
    pendingApi.pending,
    rows.scanResults,
    rows.mergedTestRows,
  )
  const send = useOfficialSend()
  const proxyGuard = useProxyGuard()
  const actions = useOfficialActions({
    form: formApi.form,
    scanResults: rows.scanResults,
    selectedIps,
    pending: pendingApi.pending,
    canStart: availability.canStart,
    canTest: availability.canTest,
    canCompact: availability.canCompact,
    canStop: availability.canStop,
    validate: formApi.validate,
    begin: pendingApi.begin,
    settle: pendingApi.settle,
    dismissProgress: rows.dismissProgress,
    send,
    guard: proxyGuard.guard,
  })
  const speed = useOfficialSpeed({
    form: formApi.form,
    mergedTestRows: rows.mergedTestRows,
    batchRows: testDcApi.scopedTestRows,
    pending: pendingApi.pending,
    canSpeed: availability.canSpeed,
    begin: pendingApi.begin,
    settle: pendingApi.settle,
    send,
    guard: proxyGuard.guard,
  })
  const { copyText } = useOfficialClipboard()
  useOfficialLifecycle()

  return {
    connection,
    config,
    task,
    ...rows,
    ...availability,
    ...actions,
    ...speed,
    ...testDcApi,
    dcSummary,
    speedableDcs,
    form: formApi.form,
    formErrors: formApi.errors,
    pending: pendingApi.pending,
    selectedIps,
    testFilter,
    updateForm: formApi.update,
    loadCurrentSettings: formApi.loadCurrent,
    resetDefaults: formApi.reset,
    copyText,
  }
}
