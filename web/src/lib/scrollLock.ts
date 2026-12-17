/*
 * 页面滚动锁。
 *
 * 抽屉与模态可能同时打开，直接改写 body.overflow 会互相覆盖。这里用引用计数：
 * 首个锁保存原始 overflow 并设为 hidden，最后一个释放时恢复。计数属于文档级
 * UI 单例，故意保留为模块状态；释放函数幂等，避免重复调用破坏计数。
 */

/** 当前持有锁的数量。 */
let lockCount = 0

/** 首个锁生效前的 body overflow。 */
let originalOverflow = ''

/**
 * 获取一次滚动锁，返回幂等的释放函数。
 *
 * 无 document 环境（SSR/测试）下返回空操作；每次调用必须对应一次释放。
 */
export function lockScroll(): () => void {
  if (typeof document === 'undefined') {
    return () => {}
  }
  if (lockCount === 0) {
    originalOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
  }
  lockCount += 1

  let released = false
  return () => {
    if (released) {
      return
    }
    released = true
    lockCount = Math.max(0, lockCount - 1)
    if (lockCount === 0) {
      document.body.style.overflow = originalOverflow
    }
  }
}
