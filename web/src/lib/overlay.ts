/*
 * 覆盖层键盘协调。
 *
 * 抽屉与模态都可能打开，若各自向 window 注册 keydown，同一次 Esc 会关闭所有层，
 * 且无法通过 stopPropagation 阻止同 target 的其他监听。这里维护文档级后进先出
 * 栈，只把 Esc/Tab 分发给栈顶；抽屉先打开、模态后打开时，Esc 只关闭模态，
 * 模态注销后抽屉重新成为栈顶并可再次响应 Esc。
 *
 * 模块级栈与 window 监听属于文档级 UI 单例（与 scrollLock.ts 同类的有意例外），
 * 不承载业务状态；栈空时立即移除监听。注册返回的注销函数幂等。
 */

/** 覆盖层需要处理的键盘回调；未提供的键不再向下层传递。 */
export interface OverlayHandlers {
  /** Esc 按下；模块已 preventDefault。 */
  onEscape?: (event: KeyboardEvent) => void
  /** Tab 按下；是否需要 preventDefault 由栈顶覆盖层决定。 */
  onTab?: (event: KeyboardEvent) => void
}

/** 栈内条目。 */
type OverlayEntry = OverlayHandlers

/** 当前打开的覆盖层，按注册顺序从下到上。 */
const stack: OverlayEntry[] = []

/** 是否已挂载唯一的 window keydown 监听。 */
let listening = false

/** 仅把键盘事件分发给栈顶覆盖层。 */
function handleKeydown(event: KeyboardEvent): void {
  const top = stack[stack.length - 1]
  if (!top) {
    return
  }
  if (event.key === 'Escape') {
    if (!top.onEscape) {
      return
    }
    event.preventDefault()
    top.onEscape(event)
    return
  }
  if (event.key === 'Tab') {
    top.onTab?.(event)
  }
}

/** 栈从空变为非空时挂载监听。 */
function attach(): void {
  if (listening || typeof window === 'undefined') {
    return
  }
  window.addEventListener('keydown', handleKeydown)
  listening = true
}

/** 栈变空时移除监听，避免常驻全局副作用。 */
function detach(): void {
  if (!listening || typeof window === 'undefined') {
    return
  }
  window.removeEventListener('keydown', handleKeydown)
  listening = false
}

/**
 * 注册一个覆盖层，返回幂等的注销函数。
 *
 * 后注册者位于栈顶；注销时从栈中移除自身，若移除的是栈顶则由下一层接管。
 * 无 window 环境（SSR/构建）下返回空操作，不创建全局监听。
 */
export function registerOverlay(handlers: OverlayHandlers): () => void {
  if (typeof window === 'undefined') {
    return () => {}
  }
  const entry: OverlayEntry = { ...handlers }
  stack.push(entry)
  attach()

  let removed = false
  return () => {
    if (removed) {
      return
    }
    removed = true
    const index = stack.indexOf(entry)
    if (index >= 0) {
      stack.splice(index, 1)
    }
    if (stack.length === 0) {
      detach()
    }
  }
}
