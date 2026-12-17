/*
 * 结果导出弹窗的“来源 + 导出表单 + 预览/校验”组合式状态。
 *
 * 只负责从已保存配置与 results store 派生导出源、行、字段与预览；本地下载、上传
 * 与后端 CSV 拆到独立组合式函数，由 `useResultExport` 薄工厂装配。
 */

import { computed, nextTick, reactive, ref, type ComputedRef, type Ref } from 'vue'
import {
  DEFAULT_EXPORT_FORM,
  filterRows,
  formatRows,
  previewLines,
  resolveFieldKeys,
  toExportOptions,
  toggleFieldSelection,
  validateExportForm,
  type ExportErrorKey,
  type ExportForm,
  type ExportOptions,
  type ExportRow,
} from '../lib/export'
import {
  exportFormFromConfig,
  exportRowsForSource,
  exportSourceOptions,
  exportSpeedMin,
  selectDefaultSource,
  type ExportSource,
  type ExportSourceOption,
  type ResultExportInput,
} from '../lib/resultsExport'
import { useConfigStore } from '../stores/config'
import { useResultsStore } from '../stores/results'
import { useToast } from './useToast'
import type { ConfigFile } from '../lib/ws/protocol'

/** 来源与导出表单 API。 */
export interface ResultExportFormApi {
  source: Ref<ExportSource>
  sourceOptions: ComputedRef<ExportSourceOption[]>
  form: ExportForm
  errors: Ref<Partial<Record<ExportErrorKey, string>>>
  rowCount: ComputedRef<number>
  preview: ComputedRef<string>
  content: ComputedRef<string>
  selectedFields: ComputedRef<string[]>
  reset: (preferred: ExportSource) => void
  setSource: (source: string) => void
  patchForm: (patch: Partial<ExportForm>) => void
  toggleField: (key: string) => void
  setFieldPreset: (preset: string) => void
  validate: () => boolean
}

/** 选择打开时的实际来源：首选可用则用首选，否则按页面优先级回退。 */
function pickSource(preferred: ExportSource, options: readonly ExportSourceOption[]): ExportSource {
  const available = options.some((option) => option.value === preferred && option.available)
  if (available) {
    return preferred
  }
  return selectDefaultSource(preferred === 'nsb' ? 'nsb' : 'official', options)
}

/** 聚焦导出表单的首个错误控件。 */
function focusExportError(key: ExportErrorKey): void {
  const selector = `[data-result-key="${key}"] input, [data-result-key="${key}"] select`
  document.querySelector<HTMLElement>(selector)?.focus()
}

/** 从 store 快照构建导出输入；官方模式缺失时由导出层回退全局配置。 */
function buildInput(
  results: ReturnType<typeof useResultsStore>,
  config: ConfigFile | null,
): ResultExportInput {
  return {
    officialScan: results.officialScan,
    officialTest: results.officialTest,
    nsb: results.nsb,
    officialSpeed: results.officialSpeed,
    nsbSpeed: results.nsbSpeed,
    officialScanMode: results.officialScanMode,
    officialTestMode: results.officialTestMode,
    nsbScanMode: config?.scan?.mode ?? 'tcping',
    officialSortPriorities: results.officialSortPriorities,
    nsbSortPriorities: results.nsbSortPriorities,
  }
}

/** 校验表单并聚焦/提示首个错误；返回是否通过。 */
function checkForm(
  form: ExportForm,
  errors: Ref<Partial<Record<ExportErrorKey, string>>>,
  toast: ReturnType<typeof useToast>,
): boolean {
  const result = validateExportForm(form)
  errors.value = result.errors
  if (!result.firstErrorKey) {
    return true
  }
  toast.error('请修正导出设置后再继续')
  const key = result.firstErrorKey
  void nextTick(() => focusExportError(key))
  return false
}

/** 计算导出选项；官方扫描结果忽略丢包率与网速阈值。 */
function exportOptionsFor(
  source: ExportSource,
  form: ExportForm,
  speedMin: number,
): ExportOptions {
  const base = toExportOptions(form, speedMin)
  // 官方扫描结果不含丢包率/网速字段。即使表单保留了上一来源的旧值，也忽略这两项，
  // 避免切到官方扫描后因“缺失字段被丢弃”而把整表过滤为空。
  if (source === 'officialScan') {
    return { ...base, lossMax: null, speedMin: null }
  }
  return base
}

/** 重置表单所需的响应式引用与 store 快照来源。 */
interface ExportFormResetState {
  source: Ref<ExportSource>
  form: ExportForm
  errors: Ref<Partial<Record<ExportErrorKey, string>>>
  sourceOptions: ComputedRef<ExportSourceOption[]>
  configStore: ReturnType<typeof useConfigStore>
}

/** 以当前已保存配置重置表单与来源（弹窗打开时调用）。 */
function resetExportFormState(state: ExportFormResetState, preferred: ExportSource): void {
  state.source.value = pickSource(preferred, state.sourceOptions.value)
  Object.assign(state.form, exportFormFromConfig(state.configStore.config))
  state.errors.value = {}
}

/** 切换某字段的选中状态（基于筛选后的行）。 */
function toggleExportField(
  form: ExportForm,
  errors: Ref<Partial<Record<ExportErrorKey, string>>>,
  filteredRows: readonly ExportRow[],
  key: string,
): void {
  form.fields = toggleFieldSelection(
    form.fields,
    form.format,
    filteredRows,
    form.custom,
    key,
  )
  errors.value = {}
}

/**
 * 创建来源与导出表单状态。
 *
 * 每次打开弹窗调用 `reset`，从当前已保存配置载入表单；关闭后本地编辑自然丢弃，
 * 不写回配置。官方扫描/测试的扫描方式取自 results store 的本次实际记录。
 */
export function useResultExportForm(): ResultExportFormApi {
  const results = useResultsStore()
  const configStore = useConfigStore()
  const toast = useToast()

  const source = ref<ExportSource>('nsb')
  const form = reactive<ExportForm>({ ...DEFAULT_EXPORT_FORM })
  const errors = ref<Partial<Record<ExportErrorKey, string>>>({})

  const input = computed(() => buildInput(results, configStore.config))
  const sourceOptions = computed(() => exportSourceOptions(input.value))
  const rows = computed(() => exportRowsForSource(source.value, input.value))
  const speedMin = computed(() => exportSpeedMin(source.value, configStore.config))
  const options = computed<ExportOptions>(() => exportOptionsFor(source.value, form, speedMin.value))
  const filteredRows = computed(() => filterRows(rows.value, options.value))
  const rowCount = computed(() => filteredRows.value.length)
  const content = computed(() => formatRows(filteredRows.value, options.value))
  const preview = computed(() => previewLines(content.value))
  // 字段解析基于筛选后的行（与 Go Format(Filter(...)) 一致），避免选中被筛掉的列。
  const selectedFields = computed(() =>
    resolveFieldKeys(form.fields, form.format, filteredRows.value, form.custom),
  )
  const resetState: ExportFormResetState = { source, form, errors, sourceOptions, configStore }

  /** 以当前已保存配置重置表单与来源（弹窗打开时调用）。 */
  function reset(preferred: ExportSource): void {
    resetExportFormState(resetState, preferred)
  }

  /** 切换来源。 */
  function setSource(next: string): void {
    if (next === 'officialScan' || next === 'officialTest' || next === 'nsb') {
      source.value = next
    }
  }

  /** 更新导出表单并清除旧的字段错误。 */
  function patchForm(patch: Partial<ExportForm>): void {
    Object.assign(form, patch)
    errors.value = {}
  }

  /** 切换某字段的选中状态（基于筛选后的行）。 */
  function toggleField(key: string): void {
    toggleExportField(form, errors, filteredRows.value, key)
  }

  /** 应用字段快捷预设（compact/all/ipport）。 */
  function setFieldPreset(preset: string): void {
    form.fields = preset
    errors.value = {}
  }

  return {
    source,
    sourceOptions,
    form,
    errors,
    rowCount,
    preview,
    content,
    selectedFields,
    reset,
    setSource,
    patchForm,
    toggleField,
    setFieldPreset,
    validate: () => checkForm(form, errors, toast),
  }
}
