/*
 * 结果导出的本地下载/复制与后端最近结果 CSV（官方/非标通用）下载。
 *
 * 本地下载与复制使用经过筛选/渲染的当前内容；后端 CSV 以 headers/rows 重建并加
 * UTF-8 BOM。所有失败只 toast，不向控制台抛出。
 */

import { computed, type ComputedRef } from 'vue'
import { triggerBlobDownload } from '../lib/download'
import {
  buildCsvText,
  buildDownloadBlob,
  buildDownloadFilename,
  buildExportConfig,
  withDownloadTimestamp,
} from '../lib/export'
import type { CSVCompletePayload, CSVHeaderPayload } from '../lib/ws/protocol'
import { useResultsStore } from '../stores/results'
import { useToast } from './useToast'
import type { ResultExportFormApi } from './useResultExportForm'

/** 本地下载/复制与后端 CSV API。 */
export interface ResultExportDownloadApi {
  csvHeader: ComputedRef<CSVHeaderPayload | null>
  csv: ComputedRef<CSVCompletePayload | null>
  download: () => void
  copyContent: () => Promise<void>
  downloadBackendCsv: () => void
}

/**
 * 创建下载/复制状态。
 *
 * `formApi` 提供当前表单、渲染内容与校验；本函数不修改导出表单。
 */
export function useResultExportDownload(formApi: ResultExportFormApi): ResultExportDownloadApi {
  const results = useResultsStore()
  const toast = useToast()
  const csvHeader = computed(() => results.lastCsvHeader)
  const csv = computed(() => results.lastCsv)

  /** 下载本地渲染结果（UTF-8 BOM）。 */
  function download(): void {
    if (!formApi.validate()) {
      return
    }
    // 用归一化后的格式生成扩展名与 MIME，避免空格式得到 `cfdata-results.`。
    const format = buildExportConfig(formApi.form).format
    const filename = withDownloadTimestamp(buildDownloadFilename(formApi.form.file, format))
    if (triggerBlobDownload(buildDownloadBlob(formApi.content.value, format), filename, toast)) {
      toast.success(`已生成 ${filename}`)
    }
  }

  /** 复制本地渲染结果到剪贴板。 */
  async function copyContent(): Promise<void> {
    if (!formApi.validate()) {
      return
    }
    try {
      if (!navigator.clipboard) {
        throw new Error('剪贴板不可用')
      }
      await navigator.clipboard.writeText(formApi.content.value)
      toast.success('已复制导出内容')
    } catch {
      toast.error('复制失败')
    }
  }

  /** 下载后端最近结果 CSV（官方/非标通用；按 headers/rows 标准转义重建并加 BOM）。 */
  function downloadBackendCsv(): void {
    const payload = results.lastCsv
    if (!payload) {
      toast.info('后端尚未生成 CSV')
      return
    }
    let content: string
    try {
      content = buildCsvText(payload.headers, payload.rows)
    } catch {
      // 极端情况下后端行结构异常（如非数组），提示而非把异常抛到控制台。
      toast.error('后端 CSV 数据不完整，无法下载')
      return
    }
    const filename = withDownloadTimestamp(buildDownloadFilename(payload.file, 'csv'))
    if (triggerBlobDownload(buildDownloadBlob(content, 'csv'), filename, toast)) {
      toast.success(`已下载 ${filename}`)
    }
  }

  return { csvHeader, csv, download, copyContent, downloadBackendCsv }
}
