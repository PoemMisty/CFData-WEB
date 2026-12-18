import { type Ref } from 'vue'
import type { NSBForm } from '../lib/nsb'
import { parseNSBPort, targetsFromRows } from '../lib/nsb'
import type { NSBResult, SpeedBatchPayload, SpeedStartPayload } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import type { OfficialAction } from './useOfficialPending'
import type { OfficialSend } from './useOfficialSend'
import { useToast } from './useToast'

/** 非标页测速动作依赖。 */
export interface NSBSpeedOptions {
  form: Ref<NSBForm>
  mergedRows: Ref<NSBResult[]>
  pending: Ref<OfficialAction | null>
  canSpeed: Ref<boolean>
  begin: (action: OfficialAction) => void
  settle: () => void
  send: OfficialSend
  /** 动作前地区/代理守卫；省略时直接放行。 */
  guard?: (proceed: () => void, cancel?: () => void) => void
}

/** 非标页测速动作。 */
export interface NSBSpeedApi {
  speedOne: (row: NSBResult) => void
  speedAll: () => void
  speedContinue: () => void
}

/**
 * 非标页单行/批量测速。
 *
 * 测速网址留空时省略 `url` 字段，让后端回退已保存配置；“一键测速”发送全部有效行
 * 并清空 NSB 测速桶，“继续测速”只发送未测速行且保留旧结果。目标始终基于未过滤的
 * 合并行，展示过滤不影响派发。
 */
export function useNsbSpeed(options: NSBSpeedOptions): NSBSpeedApi {
  const results = useResultsStore()
  const progress = useProgressStore()
  const toast = useToast()
  const guard = options.guard ?? ((proceed: () => void) => proceed())

  /** 取内联测速网址；空串返回 undefined 以省略字段。 */
  function speedUrl(): string | undefined {
    const url = options.form.value.speedUrl.trim()
    return url === '' ? undefined : url
  }

  /** 单行测速：端口非法时静默忽略。 */
  function speedOne(row: NSBResult): void {
    if (!options.canSpeed.value || options.pending.value) {
      return
    }
    const port = parseNSBPort(row.port)
    if (!port) {
      toast.info('该行端口无效，无法测速')
      return
    }
    const payload: SpeedStartPayload = {
      ip: row.ip,
      port,
      mode: 'nsb',
      tls: options.form.value.tls,
    }
    const url = speedUrl()
    if (url) {
      payload.url = url
    }
    guard(() => {
      options.begin('speed')
      if (!options.send('speed/start', payload)) {
        options.settle()
        return
      }
      results.setSpeedOwner('nsb')
      progress.clearSpeedFailure('nsb')
      toast.info(`已开始测速 ${row.ip}`)
    })
  }

  /** 批量测速：all=全部有效行并清桶，continue=仅未测速行且保留旧结果。 */
  function batchSpeed(mode: 'all' | 'continue'): void {
    if (!options.canSpeed.value || options.pending.value) {
      return
    }
    const targets = targetsFromRows(options.mergedRows.value, mode)
    if (targets.length === 0) {
      toast.info(mode === 'continue' ? '没有未测速的结果' : '暂无可测速的结果')
      return
    }
    const payload: SpeedBatchPayload = {
      targets,
      mode: 'nsb',
      kind: mode === 'all' ? 'all' : 'continue',
      tls: options.form.value.tls,
    }
    const url = speedUrl()
    if (url) {
      payload.url = url
    }
    guard(() => {
      options.begin('speed')
      if (!options.send('speed/batch', payload)) {
        options.settle()
        return
      }
      results.setSpeedOwner('nsb')
      progress.clearSpeedFailure('nsb')
      if (mode === 'all') {
        results.clearSpeed('nsb')
      }
      toast.success(`已开始测速 ${targets.length} 个结果`)
    })
  }

  return {
    speedOne,
    speedAll: () => batchSpeed('all'),
    speedContinue: () => batchSpeed('continue'),
  }
}
