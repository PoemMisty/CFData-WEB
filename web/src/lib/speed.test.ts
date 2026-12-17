import { describe, expect, it } from 'vitest'
import {
  SPEED_URL_AUTO,
  SPEED_URL_BUILTIN,
  SPEED_URL_CF,
  speedAvailability,
  speedPresetLabel,
  speedUrlForPreset,
  speedUrlPreset,
} from './speed'
import type { SpeedURLStatusPayload } from './ws/protocol'

/** 构造可用性快照。 */
function status(
  entries: Array<{ url: string; available: boolean; tested?: boolean }>,
): SpeedURLStatusPayload {
  return {
    ready: true,
    urls: entries.map((item) => ({
      url: item.url,
      label: '自定义',
      available: item.available,
      tested: item.tested ?? true,
    })),
  }
}

describe('speed 预设与可用性', () => {
  it('推断预设：空/auto/自动选择 均视为自动，固定地址映射到对应预设，其余为手动', () => {
    expect(speedUrlPreset('')).toBe('auto')
    expect(speedUrlPreset('  ')).toBe('auto')
    expect(speedUrlPreset('auto')).toBe('auto')
    expect(speedUrlPreset('AUTO')).toBe('auto')
    expect(speedUrlPreset('自动选择')).toBe('auto')
    expect(speedUrlPreset(SPEED_URL_CF)).toBe('cf')
    expect(speedUrlPreset(` ${SPEED_URL_BUILTIN} `)).toBe('builtin')
    expect(speedUrlPreset('custom.example/x')).toBe('custom')
  })

  it('预设映射回存储值', () => {
    expect(speedUrlForPreset('auto')).toBe(SPEED_URL_AUTO)
    expect(speedUrlForPreset('cf')).toBe(SPEED_URL_CF)
    expect(speedUrlForPreset('builtin')).toBe(SPEED_URL_BUILTIN)
    expect(speedUrlForPreset('custom')).toBe('')
  })

  it('可用性查询：未找到视为未测；已测返回可用性', () => {
    const payload = status([{ url: SPEED_URL_CF, available: false }])
    expect(speedAvailability(null, SPEED_URL_CF)).toEqual({ tested: false, available: false })
    expect(speedAvailability(payload, 'unknown')).toEqual({ tested: false, available: false })
    expect(speedAvailability(payload, SPEED_URL_CF)).toEqual({ tested: true, available: false })
  })

  it('预设文案：仅“已测且不可用”追加（不可用）后缀', () => {
    const payload = status([
      { url: SPEED_URL_CF, available: false },
      { url: SPEED_URL_BUILTIN, available: true },
      { url: 'custom.example/x', available: false },
    ])
    // 未提供快照：全部保持基础文案。
    expect(speedPresetLabel('auto', null)).toBe('自动选择')
    expect(speedPresetLabel('cf', null)).toBe('CF')
    expect(speedPresetLabel('builtin', null)).toBe('内置')
    expect(speedPresetLabel('custom', null, 'custom.example/x')).toBe('手动输入')

    expect(speedPresetLabel('cf', payload)).toBe('CF（不可用）')
    expect(speedPresetLabel('builtin', payload)).toBe('内置')
    // 自动选择不对应单一地址，不加后缀。
    expect(speedPresetLabel('auto', payload)).toBe('自动选择')
    expect(speedPresetLabel('custom', payload, 'custom.example/x')).toBe('手动输入（不可用）')
    // 手动项空地址不查询快照。
    expect(speedPresetLabel('custom', payload, '')).toBe('手动输入')
  })

  it('未测项即使 available=false 也不追加后缀', () => {
    const payload = status([{ url: SPEED_URL_CF, available: false, tested: false }])
    expect(speedPresetLabel('cf', payload)).toBe('CF')
  })
})
