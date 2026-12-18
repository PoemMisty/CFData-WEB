import { type Ref } from 'vue'
import type { TestResult, SpeedBatchPayload, SpeedStartPayload } from '../lib/ws/protocol'
import { dcLabel, testRowsByDC, type OfficialForm } from '../lib/official'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useToast } from './useToast'
import type { OfficialAction } from './useOfficialPending'
import type { OfficialSend } from './useOfficialSend'

/** 官方页测速动作依赖。 */
export interface OfficialSpeedOptions {
  form: Ref<OfficialForm>
  /** 全局合并测试行；单 DC 测速（DC 卡片）始终基于它，不受下拉筛选影响。 */
  mergedTestRows: Ref<TestResult[]>
  /**
   * 批量测速目标行（可选）。
   *
   * 有值时“一键测速/继续测速”改用该集合（如按数据中心下拉筛选后的行）；
   * 省略时回退 `mergedTestRows`，保持既有行为。
   */
  batchRows?: Ref<TestResult[]>
  pending: Ref<OfficialAction | null>
  canSpeed: Ref<boolean>
  begin: (action: OfficialAction) => void
  settle: () => void
  send: OfficialSend
  /** 动作前地区/代理守卫；省略时直接放行。 */
  guard?: (proceed: () => void, cancel?: () => void) => void
}

/** 官方页测速动作。 */
export interface OfficialSpeedApi {
  speedOne: (row: { ip: string; port: number }) => void
  speedAll: () => void
  speedContinue: () => void
  speedDC: (dc: string) => void
}

/** 官方页测速共享上下文。 */
interface OfficialSpeedContext {
  options: OfficialSpeedOptions
  toast: ReturnType<typeof useToast>
  results: ReturnType<typeof useResultsStore>
  progress: ReturnType<typeof useProgressStore>
  guard: (proceed: () => void, cancel?: () => void) => void
}

/** 取内联测速网址；空串返回 undefined 以省略字段。 */
function currentSpeedUrl(options: OfficialSpeedOptions): string | undefined {
  const url = options.form.value.speedUrl.trim()
  return url === '' ? undefined : url
}

/** 按需把内联测速网址写入负载；留空时不设置 `url` 字段。 */
function attachSpeedUrl<T extends { url?: string }>(
  payload: T,
  options: OfficialSpeedOptions,
): T {
  const url = currentSpeedUrl(options)
  if (url) {
    payload.url = url
  }
  return payload
}

/** 经代理守卫发送测速负载；成功后切换测速归属、清除官方失败提示并提示。 */
function dispatchSpeed(
  ctx: OfficialSpeedContext,
  type: 'speed/start' | 'speed/batch',
  payload: SpeedStartPayload | SpeedBatchPayload,
  notify: () => void,
): void {
  const { options, results, progress, guard } = ctx
  guard(() => {
    options.begin('speed')
    if (!options.send(type, payload)) {
      options.settle()
      return
    }
    results.setSpeedOwner('official')
    progress.clearSpeedFailure('official')
    notify()
  })
}

/** 单行测速。 */
function runSpeedOne(ctx: OfficialSpeedContext, row: { ip: string; port: number }): void {
  const { options, toast } = ctx
  if (!options.canSpeed.value || options.pending.value) {
    return
  }
  const payload = attachSpeedUrl<SpeedStartPayload>(
    { ip: row.ip, port: row.port, mode: 'official' },
    options,
  )
  dispatchSpeed(ctx, 'speed/start', payload, () => toast.info(`已开始测速 ${row.ip}`))
}

/** 批量测速：all=全部测试行（kind all），continue=尚无测速文本的行（kind continue）。 */
function batchSpeed(ctx: OfficialSpeedContext, mode: 'all' | 'continue'): void {
  const { options, toast } = ctx
  if (!options.canSpeed.value || options.pending.value) {
    return
  }
  const source = options.batchRows?.value ?? options.mergedTestRows.value
  const targets = source
    .filter((row) => mode === 'all' || String(row.speed ?? '').trim() === '')
    .map((row) => ({ ip: row.ip, port: row.port }))
  if (targets.length === 0) {
    toast.info(mode === 'continue' ? '没有未测速的结果' : '暂无可测速的测试结果')
    return
  }
  const payload = attachSpeedUrl<SpeedBatchPayload>(
    { targets, mode: 'official', kind: mode === 'all' ? 'all' : 'continue' },
    options,
  )
  dispatchSpeed(ctx, 'speed/batch', payload, () =>
    toast.success(`已开始测速 ${targets.length} 个 IP`),
  )
}

/** 单数据中心测速：发送该 DC 已合并测试行的全部目标。 */
function runSpeedDC(ctx: OfficialSpeedContext, dc: string): void {
  const { options, toast } = ctx
  if (!options.canSpeed.value || options.pending.value) {
    return
  }
  const targets = testRowsByDC(options.mergedTestRows.value, dc).map((row) => ({
    ip: row.ip,
    port: row.port,
  }))
  if (targets.length === 0) {
    toast.info('该数据中心暂无测试结果，请先测试该数据中心')
    return
  }
  const payload = attachSpeedUrl<SpeedBatchPayload>(
    { targets, mode: 'official', kind: 'dc' },
    options,
  )
  dispatchSpeed(ctx, 'speed/batch', payload, () =>
    toast.success(`已开始测速数据中心 ${dcLabel(dc)} 的 ${targets.length} 个 IP`),
  )
}

/**
 * 官方页单行/批量测速。
 *
 * 测速网址留空时省略 `url` 字段，让后端回退已保存配置；“继续测速”只选当前
 * 无测速文本的行。批量目标优先使用注入的 `batchRows`（跟随数据中心下拉筛选），
 * 未注入时回退未过滤的合并测试行；合格过滤不影响派发。单 DC 测速始终基于全局
 * 合并测试行，不受筛选影响。
 */
export function useOfficialSpeed(options: OfficialSpeedOptions): OfficialSpeedApi {
  const toast = useToast()
  const results = useResultsStore()
  const progress = useProgressStore()
  const guard = options.guard ?? ((proceed: () => void) => proceed())
  const ctx: OfficialSpeedContext = { options, toast, results, progress, guard }

  return {
    speedOne: (row) => runSpeedOne(ctx, row),
    speedAll: () => batchSpeed(ctx, 'all'),
    speedContinue: () => batchSpeed(ctx, 'continue'),
    speedDC: (dc) => runSpeedDC(ctx, dc),
  }
}
