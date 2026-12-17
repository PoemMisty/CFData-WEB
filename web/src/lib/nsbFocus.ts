import type { NSBFieldPath } from './nsb'

/**
 * 聚焦非标参数中首个错误字段。
 *
 * 控件以 `data-path` 标记点路径；只在字段已渲染时聚焦其原生输入/下拉/文本域/
 * 按钮，避免校验失败后焦点仍停留在提交按钮。混合输入使用 textarea，因此选择器
 * 必须包含 `textarea`，否则 `nsb.mixed` 首错无法聚焦。空路径或节点缺失时静默。
 */
export function focusNsbField(path: NSBFieldPath | null): void {
  if (!path) {
    return
  }
  const root = document.querySelector<HTMLElement>(`[data-path="${path}"]`)
  const target = root?.querySelector<HTMLElement>('input, select, textarea, button')
  target?.focus()
}
