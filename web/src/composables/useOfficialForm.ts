import { nextTick, ref, watch, type Ref } from 'vue'
import {
  DEFAULT_OFFICIAL_FORM,
  formFromConfig,
  validateOfficialForm,
  type OfficialForm,
  type OfficialFormErrors,
  type OfficialFormValid,
} from '../lib/official'
import { focusOfficialField } from '../lib/officialFocus'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useToast } from './useToast'

/** 官方参数表单的本地状态、配置同步与提交前校验。 */
export interface OfficialFormApi {
  form: Ref<OfficialForm>
  errors: Ref<OfficialFormErrors>
  update: (next: OfficialForm) => void
  validate: () => OfficialFormValid | null
  loadCurrent: () => Promise<void>
  reset: () => void
}

/**
 * 官方参数表单组合式函数。
 *
 * 默认值对齐 internal/config/defaults.go；用户未编辑时随 config 到达同步，
 * “载入当前设置”强制覆盖，“恢复默认”标记为已编辑。提交前校验失败时不发送，
 * 由调用方决定后续提示。
 */
export function useOfficialForm(): OfficialFormApi {
  const connection = useConnectionStore()
  const config = useConfigStore()
  const toast = useToast()
  const form = ref<OfficialForm>({ ...DEFAULT_OFFICIAL_FORM })
  const errors = ref<OfficialFormErrors>({})
  let touched = false

  /** 把已加载配置同步到表单；配置变化时错误提示随之失效。 */
  function applyConfig(): void {
    if (!config.config) {
      return
    }
    form.value = formFromConfig(config.config)
    errors.value = {}
  }

  /** 配置到达且用户未编辑时自动同步；已编辑则保留本地草稿。 */
  function syncIfUntouched(): void {
    if (!touched) {
      applyConfig()
    }
  }

  /** 用户编辑表单：记录已编辑并清除旧的字段错误。 */
  function update(next: OfficialForm): void {
    form.value = next
    touched = true
    errors.value = {}
  }

  /** 校验并收窄表单；失败时写错误、toast 并聚焦首个错误字段。 */
  function validate(): OfficialFormValid | null {
    const result = validateOfficialForm(form.value)
    errors.value = result.errors
    if (!result.value) {
      toast.error('请修正官方参数后再继续')
      const firstError = result.firstErrorKey
      // 等错误文本渲染后再聚焦，避免焦点在重渲染中丢失。
      void nextTick(() => focusOfficialField(firstError))
      return null
    }
    return result.value
  }

  /** 载入当前设置：必要时主动 config/get，再强制覆盖表单。 */
  async function loadCurrent(): Promise<void> {
    if (!config.loaded && connection.connected) {
      const ok = await config.load()
      if (!ok) {
        toast.error(config.lastError ?? '配置加载失败')
        return
      }
    }
    if (!config.config) {
      toast.info('尚无可用配置')
      return
    }
    applyConfig()
    touched = false
    toast.success('已载入当前设置')
  }

  /** 恢复默认参数；标记为已编辑，避免被后续 config 覆盖。 */
  function reset(): void {
    form.value = { ...DEFAULT_OFFICIAL_FORM }
    errors.value = {}
    touched = true
    toast.info('已恢复默认参数')
  }

  watch(() => config.config, syncIfUntouched)
  // 组件创建时配置可能已就绪（如测试注入），先尝试同步一次。
  syncIfUntouched()

  return { form, errors, update, validate, loadCurrent, reset }
}
