import { afterEach, describe, expect, it } from 'vitest'
import { lockScroll } from './scrollLock'

afterEach(() => {
  document.body.style.overflow = ''
})

describe('lockScroll', () => {
  it('计数持有：最后一个释放后才恢复原始 overflow', () => {
    const releaseFirst = lockScroll()
    const releaseSecond = lockScroll()
    expect(document.body.style.overflow).toBe('hidden')

    releaseFirst()
    expect(document.body.style.overflow).toBe('hidden')
    releaseSecond()
    expect(document.body.style.overflow).toBe('')
  })

  it('重复释放同一锁只生效一次', () => {
    const release = lockScroll()
    const other = lockScroll()
    release()
    release()
    expect(document.body.style.overflow).toBe('hidden')
    other()
    expect(document.body.style.overflow).toBe('')
  })
})
