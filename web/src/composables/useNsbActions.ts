import { type Ref } from 'vue'
import { buildNSBOverride, buildReallinkOverride, type NSBForm, type NSBFormValid } from '../lib/nsb'
import { useConfigStore } from '../stores/config'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import type { OfficialAction } from './useOfficialPending'
import type { OfficialSend } from './useOfficialSend'
import { useToast } from './useToast'

/** 非标页扫描/停止/清空动作依赖。 */
export interface NSBActionsOptions {
  pending: Ref<OfficialAction | null>
  canStart: Ref<boolean>
  canReallink: Ref<boolean>
  canStop: Ref<boolean>
  /**
   * 当前非标表单；链路复验仅从表单读取 tls（relinkHost 取自已保存 current 配置
   * 并经 normalizeRelinkConfig 归一，threads 为配置基底保留、后端固定 10 忽略）。
   */
  form: Ref<NSBForm>
  validate: () => NSBFormValid | null
  begin: (action: OfficialAction) => void
  settle: () => void
  dismissProgress: () => void
  send: OfficialSend
  /** 动作前地区/代理守卫；省略时直接放行。 */
  guard?: (proceed: () => void, cancel?: () => void) => void
}

/** 非标页扫描/停止/链路复验/清空动作。 */
export interface NSBActionsApi {
  startScan: () => void
  reallinkStart: () => void
  stopTask: () => void
  clearAll: () => void
}

/** 非标页动作共享上下文。 */
interface NSBActionsContext {
  options: NSBActionsOptions
  config: ReturnType<typeof useConfigStore>
  results: ReturnType<typeof useResultsStore>
  progress: ReturnType<typeof useProgressStore>
  toast: ReturnType<typeof useToast>
  guard: (proceed: () => void, cancel?: () => void) => void
}

/** 清除非标扫描、测速桶与复验残留；notify=false 用于开始扫描前的静默清理。 */
function clearNsbResults(ctx: NSBActionsContext, notify = true): void {
  const { results, progress, options, toast } = ctx
  results.clear('nsb')
  results.clearSpeed('nsb')
  // 停止/清空后可能残留上一轮复验结果，一并丢弃，避免下次替换带入脏数据。
  results.clear('reallink')
  // 清空本页进度卡片、复验卡片与测速结束清空提示，不影响官方页。
  progress.resetNsb()
  options.dismissProgress()
  if (notify) {
    toast.info('已清空非标结果')
  }
}

/** 开始非标扫描：校验→发送→成功后清理旧结果。 */
function startNsbScan(ctx: NSBActionsContext): void {
  const { options, config, results, guard } = ctx
  if (!options.canStart.value) {
    return
  }
  const value = options.validate()
  if (!value) {
    return
  }
  guard(() => {
    options.begin('start')
    const override = buildNSBOverride(value, config.config?.nsb)
    if (!options.send('nsb/start', { config: override })) {
      options.settle()
      return
    }
    results.setSpeedOwner('nsb')
    clearNsbResults(ctx, false)
    // 启动加载可能最长 30s：不在此提前弹成功提示，由任务进度/结束或失败事件反馈。
  })
}

/**
 * 开始链路复验：以当前非标结果为服务端目标（负载不含 targets）。
 *
 * 成功发送后清空 `reallink` 残留（不清 `nsb`，保留项要等 `reallink/complete`
 * 的 outcome=complete 才替换）；发送失败复位 pending 以便重试。
 */
function startNsbReallink(ctx: NSBActionsContext): void {
  const { options, config, results, progress, toast, guard } = ctx
  if (!options.canReallink.value) {
    return
  }
  guard(() => {
    options.begin('reallink')
    const override = buildReallinkOverride(options.form.value, config.config?.nsb)
    if (!options.send('reallink/start', { config: override })) {
      options.settle()
      return
    }
    results.clear('reallink')
    // 开始新一轮复验先清掉上一轮复验记录/已应用标记，避免旧终态结果串入。
    progress.resetNsbReallink()
    toast.success('已开始链路复验')
  })
}

/** 停止当前任务；依赖 task/ended 或超时复位 pending。 */
function stopNsbTask(ctx: NSBActionsContext): void {
  const { options, toast } = ctx
  if (!options.canStop.value || options.pending.value) {
    return
  }
  options.begin('stop')
  if (!options.send('task/stop', {})) {
    options.settle()
    return
  }
  toast.info('已发送停止请求')
}

/**
 * 非标页任务动作。
 *
 * `nsb/start` 前校验参数并同步置位 pending；发送成功后清空非标结果与测速桶并
 * 本地隐藏旧进度。`reallink/start` 只清 `reallink` 残留，保留 `nsb` 直至复验完成。
 * 清空只处理非标数据，不触碰官方结果或全局任务历史。
 */
export function useNsbActions(options: NSBActionsOptions): NSBActionsApi {
  const config = useConfigStore()
  const results = useResultsStore()
  const progress = useProgressStore()
  const toast = useToast()
  const guard = options.guard ?? ((proceed: () => void) => proceed())
  const ctx: NSBActionsContext = { options, config, results, progress, toast, guard }

  return {
    startScan: () => startNsbScan(ctx),
    reallinkStart: () => startNsbReallink(ctx),
    stopTask: () => stopNsbTask(ctx),
    clearAll: () => clearNsbResults(ctx, true),
  }
}
