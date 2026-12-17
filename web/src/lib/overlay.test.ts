import { afterEach, describe, expect, it, vi } from 'vitest'
import { registerOverlay } from './overlay'

afterEach(() => {
  vi.restoreAllMocks()
})

/** 派发一次 window keydown。 */
function press(key: string, shiftKey = false): void {
  window.dispatchEvent(new KeyboardEvent('keydown', { key, shiftKey }))
}

describe('registerOverlay', () => {
  it('只把 Esc/Tab 分发给栈顶，注销后下层接管', () => {
    const lowerEscape = vi.fn()
    const lowerTab = vi.fn()
    const upperEscape = vi.fn()
    const upperTab = vi.fn()
    const offLower = registerOverlay({ onEscape: lowerEscape, onTab: lowerTab })
    const offUpper = registerOverlay({ onEscape: upperEscape, onTab: upperTab })

    try {
      press('Escape')
      press('Tab')
      expect(upperEscape).toHaveBeenCalledTimes(1)
      expect(upperTab).toHaveBeenCalledTimes(1)
      expect(lowerEscape).not.toHaveBeenCalled()
      expect(lowerTab).not.toHaveBeenCalled()

      offUpper()
      press('Escape')
      expect(lowerEscape).toHaveBeenCalledTimes(1)
    } finally {
      offUpper()
      offLower()
    }
  })

  it('栈顶注销后立即切换，顶层无 Esc 回调时不向下层透传', () => {
    const lowerEscape = vi.fn()
    const offLower = registerOverlay({ onEscape: lowerEscape })
    const offUpper = registerOverlay({})
    try {
      press('Escape')
      expect(lowerEscape).not.toHaveBeenCalled()
    } finally {
      offUpper()
      offLower()
    }
  })

  it('空栈移除 window 监听，重复注销幂等', () => {
    const add = vi.spyOn(window, 'addEventListener')
    const remove = vi.spyOn(window, 'removeEventListener')
    const handler = vi.fn()
    const off = registerOverlay({ onEscape: handler })

    expect(add).toHaveBeenCalledWith('keydown', expect.any(Function))
    press('Escape')
    expect(handler).toHaveBeenCalledTimes(1)

    off()
    off()
    expect(remove).toHaveBeenCalledTimes(1)
    expect(remove).toHaveBeenCalledWith('keydown', expect.any(Function))

    press('Escape')
    expect(handler).toHaveBeenCalledTimes(1)
  })

  it('处理过程中注销自身时，下一次 Esc 由新的栈顶接管', () => {
    let offUpper = (): void => {}
    const upper = vi.fn(() => offUpper())
    const lower = vi.fn()
    const offLower = registerOverlay({ onEscape: lower })
    offUpper = registerOverlay({ onEscape: upper })

    try {
      press('Escape')
      expect(upper).toHaveBeenCalledTimes(1)
      expect(lower).not.toHaveBeenCalled()

      press('Escape')
      expect(upper).toHaveBeenCalledTimes(1)
      expect(lower).toHaveBeenCalledTimes(1)
    } finally {
      offUpper()
      offLower()
    }
  })
})
