import { watch } from 'vue'
import type { TaskEndedPayload } from '../lib/ws/protocol'
import {
  SPEED_CLEARED_TOAST_TEXT,
  SPEED_RATE_LIMITED_TEXT,
  resolveSpeedOwner,
  speedAbnormalToast,
  speedAllFailedShouldClear,
  speedEndedAllTestedFailed,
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
 * - 非 `complete`（异常/panic）：不清空结果，展示脱敏后的普通异常 toast；
 * - `rateLimited`：不清空结果，仅展示 V1 限流提示；
 * - `phase='测速失败'`（任务级失败）：不清空结果，展示快照 message 或固定兜底；
 * - 一键测速（`params.kind='all'`）全部目标实测失败（`outcome='complete'`、
 *   `speedTotal>0`、`speedSuccess=0`、`speedFailed>=speedTotal`）：清空该页前端
 *   结果行、标记持久提示条，并展示全失败 toast；
 * - 完成但 `speedSuccess=0 && speedFailed>0`（非一键全失败路径）：不清空，展示
 *   快照 message 或“测速失败”错误 toast；
 * - 其余正常完成：保留既有“官方测速完成/非标测速完成”提示。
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

  if (payload.outcome === 'stopped') {
    toast.info('任务已停止')
    return
  }
  if (payload.outcome !== 'complete') {
    // 异常原因先脱敏（可能含代理 userinfo），且不再宣称结果已清空。
    toast.error(speedAbnormalToast(payload.error))
    return
  }
  if (payload.rateLimited === true) {
    toast.info(SPEED_RATE_LIMITED_TEXT)
    return
  }
  if (payload.snapshot.phase === '测速失败') {
    toast.error(payload.snapshot.message || '测速失败')
    return
  }
  if (speedAllFailedShouldClear(payload)) {
    results.clearResultRows(owner)
    progress.markSpeedFailure(owner)
    toast.error(SPEED_CLEARED_TOAST_TEXT)
    return
  }
  if (speedEndedAllTestedFailed(payload)) {
    toast.error(payload.snapshot.message || '测速失败')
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
 * 归属优先取快照 `params.section`（合法值 `official`/`nsb`），缺失或非法时回退
 * `results.speedOwner`，仍无则按官方处理。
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
      handleSpeedLifecycleEnd(resolveEndedOwner(payload), payload)
    },
    { flush: 'sync' },
  )
}

/**
 * 解析测速结束事件所属页面。
 *
 * 与进行中进度共用 `resolveSpeedOwner`：优先使用后端写入的
 * `snapshot.params.section`（speed/start|batch 恒写入），避免跨页面/外部事件被当前
 * 页面最近一次 `speedOwner` 误导；缺失或非法值（如旧事件、手造负载）再回退
 * `results.speedOwner`，仍未设置过则默认归官方。
 *
 * @param payload 已去重的测速结束负载。
 * @returns 归属页面 `official` 或 `nsb`。
 */
function resolveEndedOwner(payload: TaskEndedPayload): SpeedOwner {
  return resolveSpeedOwner(payload.snapshot, useResultsStore().speedOwner)
}
