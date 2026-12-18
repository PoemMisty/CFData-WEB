/*
 * 测速地址预设与可用性展示纯逻辑。
 *
 * 内置源固定为 CF 官方与 `speed.okl.abrdns.com`（标签 CF/内置）；`auto`/空表示
 * 自动选择。可用性来自后端 `speed/url_status` 快照，仅在“已测且不可用”时追加
 * `（不可用）` 后缀。无副作用，便于单元测试。
 */

import type { SpeedURLStatusPayload } from './ws/protocol'

/** 自动选择占位值（与后端 config.AutoSpeedURL 一致）。 */
export const SPEED_URL_AUTO = 'auto'
/** CF 官方测速地址。 */
export const SPEED_URL_CF = 'speed.cloudflare.com/__down?bytes=99999999'
/** 内置默认/优先自动测速源（speed.okl.abrdns.com；不可用时回退 CF）。 */
export const SPEED_URL_BUILTIN = 'speed.okl.abrdns.com'

/** 测速地址预设。 */
export type SpeedUrlPreset = 'auto' | 'cf' | 'builtin' | 'custom'

/** 下拉选项的展示文案（不含可用性后缀）。 */
export const SPEED_PRESET_LABELS: Record<SpeedUrlPreset, string> = {
  auto: '自动选择',
  cf: 'CF',
  builtin: '内置',
  custom: '手动输入',
}

/** 下拉预设顺序，固定为自动/CF/内置/手动输入。 */
export const SPEED_PRESET_ORDER: SpeedUrlPreset[] = ['auto', 'cf', 'builtin', 'custom']

/**
 * 由当前地址推断预设。
 *
 * 空串、`auto`（大小写不敏感）、中文“自动选择”均视为自动；命中内置地址返回
 * 对应预设；其余为手动输入。
 */
export function speedUrlPreset(value: string): SpeedUrlPreset {
  const text = String(value ?? '').trim()
  if (text === '' || text.toLowerCase() === SPEED_URL_AUTO || text === '自动选择') {
    return 'auto'
  }
  if (text === SPEED_URL_CF) {
    return 'cf'
  }
  if (text === SPEED_URL_BUILTIN) {
    return 'builtin'
  }
  return 'custom'
}

/** 预设对应的存储值；`custom` 由调用方保留手动输入值，这里返回空串。 */
export function speedUrlForPreset(preset: SpeedUrlPreset): string {
  switch (preset) {
    case 'cf':
      return SPEED_URL_CF
    case 'builtin':
      return SPEED_URL_BUILTIN
    case 'custom':
      return ''
    default:
      return SPEED_URL_AUTO
  }
}

/** 查询某地址的可用性状态；未找到时返回“未测”。 */
export function speedAvailability(
  status: SpeedURLStatusPayload | null | undefined,
  url: string,
): { tested: boolean; available: boolean } {
  const entry = status?.urls?.find((item) => item.url === url)
  if (!entry) {
    return { tested: false, available: false }
  }
  return { tested: entry.tested, available: entry.available }
}

/**
 * 生成带可用性后缀的选项文案。
 *
 * 仅当已测且不可用时追加 `（不可用）`，避免未测项被误标。
 */
export function speedPresetLabel(
  preset: SpeedUrlPreset,
  status?: SpeedURLStatusPayload | null,
  customUrl = '',
): string {
  const base = SPEED_PRESET_LABELS[preset]
  // 手动输入项的地址由调用方传入；其余预设映射到固定地址。
  const url = preset === 'custom' ? customUrl.trim() : speedUrlForPreset(preset)
  if (url === '') {
    return base
  }
  const avail = speedAvailability(status, url)
  return avail.tested && !avail.available ? `${base}（不可用）` : base
}
