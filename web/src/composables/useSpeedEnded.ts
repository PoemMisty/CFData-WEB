import { watch } from 'vue'
import type { TaskEndedPayload } from '../lib/ws/protocol'
import {
  SPEED_CLEARED_TOAST_TEXT,
  SPEED_RATE_LIMITED_TEXT,
  speedAbnormalClearedToast,
  speedEndedWithoutUsableResults,
} from '../lib/progress'
import { useProgressStore } from '../stores/progress'
import { useResultsStore, type SpeedOwner } from '../stores/results'
import { useTaskStore } from '../stores/task'
import { useToast } from './useToast'

/**
 * 全局测速结束调度所需的可观察任务源。
 *
 * 仅要求暴露 `lastEnded`（Pinia task store 的响应式 getter 满足该形状）。
 */
export interface SpeedEndedSource {
  /** 最近一次被 task store 接收的结束负载；重复事件已被 task store 去重。 */
  readonly lastEnded: TaskEndedPayload | null
}

/**
 * 处理测速任务结束（统一入口）。
 *
 * 归属由调用方按页面既有规则判定并传入 `owner`，避免官方/非标双向重复处理。
 * 语义：
 * - `stopped`：仅提示“任务已停止”，不清空结果、不展示失败提示；
 * - 失败/异常/无合格结果：清空该页对应前端结果行（保留后端 CSV 元数据），
 *   标记结果区持久提示，并只发一条失败/异常 toast（不叠加通用完成提示）；
 *   异常结束 toast 保留脱敏错误原因并附带“前端已清空/可用上次结果恢复”指引；
 * - 限流提前停止（`payload.rateLimited === true`，V1 同款文案）：有可用结果时保留
 *   结果并仅展示限流提示；无合格结果时仍清空并标记失败提示，将限流与清空提示合并为
 *   单条错误 toast，避免重复叠加；
 * - 正常有合格结果的 `complete`：保留既有“官方测速完成/非标测速完成”提示。
 *
 * @param owner 测速归属页面。
 * @param payload 测速结束负载。
 */
export function handleSpeedLifecycleEnd(
  owner: SpeedOwner,
  payload: TaskEndedPayload,
): void {
  const results = useResultsStore()
  const progress = useProgressStore()
  const toast = useToast()
  const rateLimited = payload.rateLimited === true

  if (payload.outcome === 'stopped') {
    toast.info('任务已停止')
    return
  }
  if (speedEndedWithoutUsableResults(payload)) {
    results.clearResultRows(owner)
    progress.markSpeedFailure(owner)
    if (payload.outcome === 'complete') {
      toast.error(
        rateLimited
          ? `${SPEED_RATE_LIMITED_TEXT}；${SPEED_CLEARED_TOAST_TEXT}`
          : SPEED_CLEARED_TOAST_TEXT,
      )
    } else {
      // 异常原因先脱敏（可能含代理 userinfo），并保留清空/恢复指引。
      toast.error(speedAbnormalClearedToast(payload.error))
    }
    return
  }
  if (rateLimited) {
    toast.info(SPEED_RATE_LIMITED_TEXT)
    return
  }
  toast.success(owner === 'official' ? '官方测速完成' : '非标测速完成')
}

/**
 * 安装全局常驻的测速结束调度器。
 *
 * 必须在应用启动（`main.ts`）时安装一次，独立于页面路由生命周期：即使测速期间
 * 用户切到 `/settings`、`/logs` 等未挂载官方/非标页面的路由，结束副作用（清空
 * 对应前端结果、标记结果区提示、单条 toast）仍会执行，返回页面时状态一致。
 *
 * 去重依赖 task store：`applyEnded` 以 `startedAt|outcome` 去重且仅在首次接收
 * 事件时更新 `lastEnded`，因此 `speed/complete` 与 `task/ended` 重复下发只会触发
 * 一次回调。使用 `flush: 'sync'` 保证结束事件到达后立即完成清理，不依赖后续
 * 渲染时机。仅处理 `mode='speed'`，官方/非标/精简与链路复验仍由各自处理器负责。
 *
 * @param task 任务结束源；省略时使用当前激活 Pinia 的 task store。
 * @returns 停止监听函数（测试卸载/热更新清理用）。
 */
export function installSpeedEndedDispatcher(
  task: SpeedEndedSource = useTaskStore(),
): () => void {
  return watch(
    () => task.lastEnded,
    (payload) => {
      if (!payload || payload.snapshot.mode !== 'speed') {
        return
      }
      // 归属非标显式标记为 nsb，其余（含 null/默认）归官方，与既有页面规则一致。
      const owner: SpeedOwner = useResultsStore().speedOwner === 'nsb' ? 'nsb' : 'official'
      handleSpeedLifecycleEnd(owner, payload)
    },
    { flush: 'sync' },
  )
}
