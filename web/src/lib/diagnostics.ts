import type { LogEntry } from './ws/protocol'
import { redactProxyUserinfo } from './proxy'

/** 诊断日志接收方（与 `logs` store 的 `push` 形状一致）。 */
export interface DiagnosticsSink {
  push(entry: LogEntry): void
}

/** 装载标记，避免同一页面重复注册监听。 */
const INSTALL_FLAG = '__cfdataDiagnosticsInstalled__'

/**
 * 连续重复错误的抑制窗口（毫秒）。
 *
 * 页面脚本错误可能在一帧内重复抛出（如渲染循环），短窗口内相同
 * `level+scope+message` 只记录一次，避免刷屏挤占日志缓冲。
 */
const DEDUP_WINDOW_MS = 1000

/** 带安装标记的 window 视图。 */
type DiagnosticsWindow = Window & { [INSTALL_FLAG]?: boolean }

/** 从 `error` 事件提取消息；不读取文件名/行列/堆栈，避免泄露 URL。 */
function messageFromError(event: ErrorEvent): string {
  return event.message || '未知脚本错误'
}

/**
 * 从 `unhandledrejection` 提取消息。
 *
 * 仅接受 Error 或字符串；其他对象不序列化，避免把含令牌/URL 的结构写入日志。
 */
function messageFromRejection(event: PromiseRejectionEvent): string {
  const reason: unknown = event.reason
  if (reason instanceof Error) {
    return reason.message || '未处理的 Promise 拒绝'
  }
  if (typeof reason === 'string' && reason) {
    return reason
  }
  return '未处理的 Promise 拒绝'
}

/**
 * 安装页面级诊断：监听 `window` 的 `error` 与 `unhandledrejection`。
 *
 * 每条错误以 `{ level: 'error', scope: 'web', message }` 追加到 sink（时间用 ISO）。
 * 只记录消息，不记录文件名、URL、堆栈或对象内容；消息中的代理 userinfo 会被脱敏。
 * `DEDUP_WINDOW_MS` 内连续相同的 `level+scope+message` 只记录一次（不更新窗口起点，
 * 因此持续刷屏时约每窗口记录一条），避免挤占日志缓冲。
 * 返回卸载函数；重复安装时不再注册监听并返回空操作，避免重复上报。
 */
export function installDiagnostics(sink: DiagnosticsSink): () => void {
  if (typeof window === 'undefined') {
    return () => {}
  }
  const target = window as DiagnosticsWindow
  if (target[INSTALL_FLAG]) {
    return () => {}
  }
  target[INSTALL_FLAG] = true

  /** 最近一条已记录错误的去重键与时间。 */
  let lastKey: string | null = null
  let lastAt = 0

  /** 统一写入一条诊断日志；连续重复错误在抑制窗口内跳过。 */
  const report = (message: string): void => {
    const safeMessage = redactProxyUserinfo(message)
    const now = Date.now()
    const key = `error\u0000web\u0000${safeMessage}`
    // 仅与“上一条”比较：中间插入其他错误即视为新的连续段，不受影响。
    if (key === lastKey && now - lastAt < DEDUP_WINDOW_MS) {
      return
    }
    lastKey = key
    lastAt = now
    sink.push({
      time: new Date(now).toISOString(),
      level: 'error',
      scope: 'web',
      message: safeMessage,
    })
  }

  const handleError = (event: ErrorEvent): void => {
    report(messageFromError(event))
  }
  const handleRejection = (event: PromiseRejectionEvent): void => {
    report(messageFromRejection(event))
  }

  window.addEventListener('error', handleError)
  window.addEventListener('unhandledrejection', handleRejection)

  return () => {
    window.removeEventListener('error', handleError)
    window.removeEventListener('unhandledrejection', handleRejection)
    target[INSTALL_FLAG] = false
  }
}
