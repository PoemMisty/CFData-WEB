import type { OfficialFieldPath } from './official'

/**
 * 聚焦官方参数中首个错误字段。
 *
 * 官方控件以 `data-path` 标记点路径（与后端校验键一致）；此处只在字段已渲染时
 * 聚焦其原生输入/下拉，避免校验失败后焦点仍停留在提交按钮。空路径或节点缺失时静默。
 */
export function focusOfficialField(path: OfficialFieldPath | null): void {
  if (!path) {
    return
  }
  const root = document.querySelector<HTMLElement>(`[data-path="${path}"]`)
  const target = root?.querySelector<HTMLElement>('input, select')
  target?.focus()
}
