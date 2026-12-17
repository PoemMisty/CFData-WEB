import { describe, expect, it } from 'vitest'
import {
  NSB_START_FAILED_FALLBACK,
  sanitizeNSBStartFailure,
} from './useOfficialPending'

describe('sanitizeNSBStartFailure', () => {
  it('非法、缺失或空白负载回退固定中文失败文案', () => {
    expect(sanitizeNSBStartFailure(null)).toBe(NSB_START_FAILED_FALLBACK)
    expect(sanitizeNSBStartFailure(undefined)).toBe(NSB_START_FAILED_FALLBACK)
    expect(sanitizeNSBStartFailure('失败')).toBe(NSB_START_FAILED_FALLBACK)
    expect(sanitizeNSBStartFailure([])).toBe(NSB_START_FAILED_FALLBACK)
    expect(sanitizeNSBStartFailure({})).toBe(NSB_START_FAILED_FALLBACK)
    expect(sanitizeNSBStartFailure({ message: 42 })).toBe(NSB_START_FAILED_FALLBACK)
    expect(sanitizeNSBStartFailure({ message: '   ' })).toBe(NSB_START_FAILED_FALLBACK)
  })

  it('trim 并脱敏代理 URL userinfo，避免凭据进入 toast', () => {
    const message = sanitizeNSBStartFailure({
      message: '  加载失败 https://user:secret@example.com/list.txt  ',
    })
    expect(message).toBe('加载失败 https://****@example.com/list.txt')
    expect(message).not.toContain('user')
    expect(message).not.toContain('secret')
  })
})
