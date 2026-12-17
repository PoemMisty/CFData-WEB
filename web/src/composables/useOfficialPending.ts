import { onBeforeUnmount, ref, watch, type Ref } from 'vue'
import { redactProxyUserinfo } from '../lib/proxy'
import type { NSBStartFailedPayload } from '../lib/ws/protocol'
import type { WsClient } from '../lib/ws/client'
import { useConnectionStore } from '../stores/connection'
import { useTaskStore } from '../stores/task'
import { useToast } from './useToast'

/** 官方/非标页会触发单次请求的动作。 */
export type OfficialAction = 'start' | 'test' | 'speed' | 'compact' | 'reallink' | 'stop'

/** 请求等待上限；超时后复位本地 pending 并提示用户重试。 */
export const OFFICIAL_PENDING_TIMEOUT_MS = 10_000

/**
 * 非标 `nsb/start` 等待上限。
 *
 * 后端加载/解析整体超时为 30s 并在失败时广播 `nsb/start_failed`；前端留 5s
 * 回执余量，避免原 10s 计时器在后端仍加载时误报“请求超时”且随后任务继续。
 */
export const NSB_START_PENDING_TIMEOUT_MS = 35_000

/** 非标启动失败事件缺失可读文案时的固定回退提示。 */
export const NSB_START_FAILED_FALLBACK = '非标输入加载失败，请查看服务端日志'

/** 本地 in-flight 状态；用于同步防抖并驱动按钮禁用/loading。 */
export interface OfficialPendingApi {
  pending: Ref<OfficialAction | null>
  begin: (action: OfficialAction) => void
  settle: () => void
}

/** pending 行为选项。 */
export interface OfficialPendingOptions {
  /** 页面模式；`nsb` 时 start 使用 35s 等待并订阅 `nsb/start_failed`。 */
  mode?: 'official' | 'nsb'
}

/**
 * 把启动失败事件负载收敛为可展示的安全中文提示。
 *
 * 后端契约仅广播固定安全文案；此处仍校验类型、trim 并以
 * `redactProxyUserinfo` 兜底去除 URL 凭据，空/非法负载回退固定文案。
 */
export function sanitizeNSBStartFailure(payload: unknown): string {
  if (typeof payload !== 'object' || payload === null) {
    return NSB_START_FAILED_FALLBACK
  }
  const raw = (payload as Partial<NSBStartFailedPayload>).message
  if (typeof raw !== 'string') {
    return NSB_START_FAILED_FALLBACK
  }
  const message = redactProxyUserinfo(raw).trim()
  return message || NSB_START_FAILED_FALLBACK
}

/**
 * 为非标页桥接 `nsb/start_failed`：仅结算当前 start pending 并提示安全文案。
 *
 * 事件由页面本地消费，不写入 task/progress/results store；客户端替换或卸载时
 * 自动解绑，非 nsb 模式不订阅。抽为内部 composable 以缩小主工厂函数体。
 */
function useNSBStartFailureBridge(
  mode: OfficialPendingOptions['mode'],
  pending: Ref<OfficialAction | null>,
  settle: () => void,
): void {
  const connection = useConnectionStore()
  const toast = useToast()
  let unsubscribe: (() => void) | null = null

  /**
   * 处理后端 `nsb/start_failed`：仅结算当前 NSB start pending 并错误提示。
   *
   * 其它动作/无 pending 时忽略，避免其它页面或重复广播弹无关提示；不写入
   * 任务历史、进度或结果 store。
   */
  function handleStartFailed(payload: NSBStartFailedPayload): void {
    if (pending.value !== 'start') {
      return
    }
    settle()
    toast.error(sanitizeNSBStartFailure(payload))
  }

  /** 绑定当前客户端的启动失败事件；client 改变或非 NSB 模式时解绑。 */
  function attachStartFailed(client: WsClient | null): void {
    unsubscribe?.()
    unsubscribe = null
    if (mode !== 'nsb' || !client) {
      return
    }
    unsubscribe = client.on<NSBStartFailedPayload>('nsb/start_failed', handleStartFailed)
  }

  watch(() => connection.client, attachStartFailed, { immediate: true })
  onBeforeUnmount(() => {
    unsubscribe?.()
    unsubscribe = null
  })
}

/**
 * 官方/非标页共用本地 in-flight 守卫。
 *
 * 按钮点击时同步置位，防止双击/连点在首个下行事件到达前重复发送；收到任意
 * 任务进度、结束事件或超时后复位。非标模式额外订阅 `nsb/start_failed`：仅在
 * 当前 pending 为 `start` 时复位并提示固定失败文案，失败不会触发任务/进度。
 * 官方与其它动作维持既有 10s 超时行为。
 */
export function useOfficialPending(options: OfficialPendingOptions = {}): OfficialPendingApi {
  const task = useTaskStore()
  const toast = useToast()
  const pending = ref<OfficialAction | null>(null)
  let timer: ReturnType<typeof setTimeout> | null = null

  /** 判断动作是否属于需等待后端加载的非标开始。 */
  function isNsbStart(action: OfficialAction): boolean {
    return options.mode === 'nsb' && action === 'start'
  }

  /** 清理超时计时器（幂等）。 */
  function clearTimer(): void {
    if (timer) {
      clearTimeout(timer)
      timer = null
    }
  }

  /** 复位 pending 并清理超时计时器。 */
  function settle(): void {
    pending.value = null
    clearTimer()
  }

  /** 同步置位；已有 pending 时直接忽略，保证只发一帧。 */
  function begin(action: OfficialAction): void {
    if (pending.value) {
      return
    }
    pending.value = action
    clearTimer()
    const nsbStart = isNsbStart(action)
    const timeoutMs = nsbStart ? NSB_START_PENDING_TIMEOUT_MS : OFFICIAL_PENDING_TIMEOUT_MS
    timer = setTimeout(() => {
      if (pending.value !== action) {
        return
      }
      pending.value = null
      timer = null
      toast.info(nsbStart ? '非标输入加载超时，请重试' : '请求超时，请重试')
    }, timeoutMs)
  }

  useNSBStartFailureBridge(options.mode, pending, settle)

  // 任一任务快照变化（progress/snapshot）或结束都视为请求已被后端接收。
  watch(
    () => task.current,
    (next, previous) => {
      if (next !== previous) {
        settle()
      }
    },
  )
  watch(
    () => task.lastEnded,
    () => settle(),
  )
  onBeforeUnmount(clearTimer)

  return { pending, begin, settle }
}
