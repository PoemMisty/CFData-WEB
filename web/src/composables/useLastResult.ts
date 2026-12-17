/*
 * 「上次结果」入口组合式：查询后端该模式的上次结果、恢复结果表并下载 CSV。
 *
 * 数据源为后端 `resultStore`（实例内存优先），内存无结果时后端按配置从落盘 CSV
 * 磁盘回退；因此后端重启后仍可找回上一次结果。全部失败只 toast，不向控制台抛出。
 * 结果通过 `result/last_query` 请求、`result/last` 响应消费。
 */

import { ref, type Ref } from 'vue'
import { triggerBlobDownload } from '../lib/download'
import {
  buildCsvText,
  buildDownloadBlob,
  buildDownloadFilename,
  withDownloadTimestamp,
} from '../lib/export'
import type { CSVCompletePayload, LastResultPayload } from '../lib/ws/protocol'
import { useConnectionStore } from '../stores/connection'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useToast } from './useToast'

/** 上次结果查询模式。 */
export type LastResultMode = 'official' | 'nsb'

/** useLastResult 暴露的状态与操作。 */
export interface UseLastResultApi {
  /** 是否正在请求上次结果。 */
  loading: Ref<boolean>
  /** 最近一次成功获取的上次结果；null 表示无结果或已重置。 */
  payload: Ref<LastResultPayload | null>
  /** 最近一次请求的错误提示；成功或重置后清空。 */
  error: Ref<string | null>
  /** 按模式查询上次结果；成功返回负载，无连接/无结果/失败返回 null。 */
  load: (mode: LastResultMode) => Promise<LastResultPayload | null>
  /** 把上次结果恢复到结果表；返回是否实际恢复。 */
  restore: (payload: LastResultPayload) => boolean
  /** 由 headers/rows 重建带 BOM 的 CSV 并触发下载；返回是否触发。 */
  download: (csv: CSVCompletePayload) => boolean
  /** 清空负载与错误状态（关闭弹窗/重新打开前调用）。 */
  reset: () => void
}

/** 上次结果查询/恢复/下载共享上下文。 */
interface LastResultContext {
  connection: ReturnType<typeof useConnectionStore>
  results: ReturnType<typeof useResultsStore>
  progress: ReturnType<typeof useProgressStore>
  toast: ReturnType<typeof useToast>
  loading: Ref<boolean>
  payload: Ref<LastResultPayload | null>
  error: Ref<string | null>
}

/**
 * 查询指定模式的上次结果。
 *
 * 后端内存优先、内存为空时回退落盘 CSV。未连接时提示“未连接”并返回 null；
 * 查询成功但 `available=false` 时提示“暂无上次结果”并返回 null；请求失败只提示
 * 错误、不抛出。
 */
async function loadLastResult(
  ctx: LastResultContext,
  mode: LastResultMode,
): Promise<LastResultPayload | null> {
  const { connection, toast, loading, payload, error } = ctx
  const client = connection.client
  if (!connection.connected || !client) {
    toast.info('未连接，无法获取上次结果')
    return null
  }
  loading.value = true
  error.value = null
  try {
    const result = await client.request<LastResultPayload>('result/last_query', { mode })
    if (!result || result.available !== true) {
      payload.value = null
      toast.info('暂无上次结果')
      return null
    }
    payload.value = result
    return result
  } catch {
    // 失败静默：仅 toast，不把异常抛到控制台。
    error.value = '获取上次结果失败'
    payload.value = null
    toast.error('获取上次结果失败')
    return null
  } finally {
    loading.value = false
  }
}

/**
 * 把上次结果整体恢复到结果表。
 *
 * 官方恢复扫描/测试并清空官方测速、记录模式；非标恢复结果并清空测速/复验残留。
 * 同时只重置目标页的进度保留状态：清除旧测试/测速叠加与复验卡片，按恢复行重建
 * 非零扫描/测试基线并清除失败提示条；另一页进度不受影响。
 * 官方优先把 testCsv（无则 scanCsv）写入 `lastCsvHeader`/`lastCsv`，供「结果操作」
 * 弹窗展示；两套 CSV 仍完整保留在 payload 中供弹窗分别下载。非标沿用单套 csv。
 * `available=false` 时不做任何修改并返回 false。
 */
function restoreLastResult(ctx: LastResultContext, target: LastResultPayload): boolean {
  const { results, progress } = ctx
  if (!target.available) {
    return false
  }
  const scans = target.scans ?? []
  const tests = target.tests ?? []
  const nsb = target.nsb ?? []
  if (target.mode === 'official') {
    results.restoreOfficial({
      scans,
      tests,
      scanMode: target.scanMode,
      testMode: target.testMode,
    })
    progress.restoreOfficialProgress(scans, tests)
  } else {
    results.restoreNSB({ results: nsb })
    progress.restoreNsbProgress(nsb)
  }
  // 恢复成功后清除对应页面的测速失败清空提示（结果区提示条随之消失）。
  progress.clearSpeedFailure(target.mode)
  const csv = target.mode === 'official' ? (target.testCsv ?? target.scanCsv) : target.csv
  if (csv) {
    results.setCsvHeader({
      headers: csv.headers,
      rows: [],
      file: csv.file,
    })
    results.setCsv(csv)
  }
  return true
}

/**
 * 下载上次结果 CSV：按 headers/rows 标准转义重建并加 UTF-8 BOM。
 *
 * `csv.file` 为空表示本次未落盘，提示后返回 false；行结构异常同样只提示，不抛出。
 */
function downloadLastResultCsv(
  toast: ReturnType<typeof useToast>,
  csv: CSVCompletePayload,
): boolean {
  if (!csv.file || csv.file.trim() === '') {
    toast.info('本次结果未落盘，暂无可下载的 CSV')
    return false
  }
  let content: string
  try {
    content = buildCsvText(csv.headers, csv.rows)
  } catch {
    toast.error('CSV 数据不完整，无法下载')
    return false
  }
  const filename = withDownloadTimestamp(buildDownloadFilename(csv.file, 'csv'))
  if (triggerBlobDownload(buildDownloadBlob(content, 'csv'), filename, toast)) {
    toast.success(`已下载 ${filename}`)
    return true
  }
  return false
}

/**
 * 创建「上次结果」查询/恢复/下载状态。
 *
 * 必须在组件 setup 或已激活 Pinia 的上下文中调用。无连接、无结果与请求失败均通过
 * toast 提示并返回 null，不抛出异常。
 */
export function useLastResult(): UseLastResultApi {
  const connection = useConnectionStore()
  const results = useResultsStore()
  const progress = useProgressStore()
  const toast = useToast()
  const loading = ref(false)
  const payload = ref<LastResultPayload | null>(null)
  const error = ref<string | null>(null)
  const ctx: LastResultContext = {
    connection,
    results,
    progress,
    toast,
    loading,
    payload,
    error,
  }

  /** 清空负载与错误状态。 */
  function reset(): void {
    payload.value = null
    error.value = null
  }

  return {
    loading,
    payload,
    error,
    load: (mode) => loadLastResult(ctx, mode),
    restore: (target) => restoreLastResult(ctx, target),
    download: (csv) => downloadLastResultCsv(toast, csv),
    reset,
  }
}
