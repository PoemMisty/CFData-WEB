/*
 * 结果导出/上传弹窗组合式状态（薄工厂）。
 *
 * 由 `useResultExportForm`（来源/表单/预览/校验）、`useResultExportDownload`
 * （本地下载/复制/后端 CSV）与 `useResultUpload`（GitHub/EdgeTunnel 上传）装配，
 * 对外保持稳定的 `ResultExportApi`，组件无需感知内部拆分。
 */

import type { ComputedRef, Ref } from 'vue'
import type { ExportErrorKey, ExportForm } from '../lib/export'
import type { ExportSource, ExportSourceOption } from '../lib/resultsExport'
import type { CSVCompletePayload, CSVHeaderPayload, EdgeTunnelConfig, GitHubConfig, RemoteResultPayload } from '../lib/ws/protocol'
import { useOfficialClipboard } from './useOfficialClipboard'
import {
  useResultExportForm,
  type ResultExportFormApi,
} from './useResultExportForm'
import {
  useResultExportDownload,
  type ResultExportDownloadApi,
} from './useResultExportDownload'
import { useResultUpload, type ResultUploadApi, type UploadTarget } from './useResultUpload'

export type { UploadTarget } from './useResultUpload'

/** 结果导出/上传 API。 */
export interface ResultExportApi {
  source: Ref<ExportSource>
  sourceOptions: ComputedRef<ExportSourceOption[]>
  form: ExportForm
  errors: Ref<Partial<Record<ExportErrorKey, string>>>
  rowCount: ComputedRef<number>
  preview: ComputedRef<string>
  content: ComputedRef<string>
  selectedFields: ComputedRef<string[]>
  github: GitHubConfig
  edgeTunnel: EdgeTunnelConfig
  pending: Ref<UploadTarget | null>
  uploadError: Ref<string | null>
  githubResult: ComputedRef<RemoteResultPayload | null>
  edgeResult: ComputedRef<RemoteResultPayload | null>
  quickUpload: ComputedRef<string>
  connected: ComputedRef<boolean>
  csvHeader: ComputedRef<CSVHeaderPayload | null>
  csv: ComputedRef<CSVCompletePayload | null>
  reset: (preferred: ExportSource) => void
  setSource: (source: string) => void
  patchForm: (patch: Partial<ExportForm>) => void
  toggleField: (key: string) => void
  setFieldPreset: (preset: string) => void
  download: () => void
  copyContent: () => Promise<void>
  uploadGithub: () => void
  uploadEdge: () => void
  patchGithub: (field: keyof GitHubConfig, value: string | boolean) => void
  patchEdge: (field: keyof EdgeTunnelConfig, value: string | boolean) => void
  copyUrl: (url: string) => Promise<void>
  downloadBackendCsv: () => void
}

/** 合并表单/下载/上传三个子组合式并暴露统一 API。 */
export function useResultExport(): ResultExportApi {
  const form: ResultExportFormApi = useResultExportForm()
  const download: ResultExportDownloadApi = useResultExportDownload(form)
  const upload: ResultUploadApi = useResultUpload(form)
  const { copyText } = useOfficialClipboard()

  /** 打开弹窗：重置表单与上传配置（不写回 store）。 */
  function reset(preferred: ExportSource): void {
    form.reset(preferred)
    upload.reset()
  }

  return {
    source: form.source,
    sourceOptions: form.sourceOptions,
    form: form.form,
    errors: form.errors,
    rowCount: form.rowCount,
    preview: form.preview,
    content: form.content,
    selectedFields: form.selectedFields,
    github: upload.github,
    edgeTunnel: upload.edgeTunnel,
    pending: upload.pending,
    uploadError: upload.uploadError,
    githubResult: upload.githubResult,
    edgeResult: upload.edgeResult,
    quickUpload: upload.quickUpload,
    connected: upload.connected,
    csvHeader: download.csvHeader,
    csv: download.csv,
    reset,
    setSource: form.setSource,
    patchForm: form.patchForm,
    toggleField: form.toggleField,
    setFieldPreset: form.setFieldPreset,
    download: download.download,
    copyContent: download.copyContent,
    uploadGithub: upload.uploadGithub,
    uploadEdge: upload.uploadEdge,
    patchGithub: upload.patchGithub,
    patchEdge: upload.patchEdge,
    copyUrl: copyText,
    downloadBackendCsv: download.downloadBackendCsv,
  }
}
