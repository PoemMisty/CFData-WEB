/*
 * 可聚焦元素工具。
 *
 * 供抽屉与模态共享：选择器排除禁用控件与 tabindex=-1，
 * 保证 Tab 圈闭遍历的是真正可交互的元素。
 */

/** 可参与 Tab 顺序的元素选择器。 */
export const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ')

/**
 * 返回 root 内按 DOM 顺序排列的可聚焦元素。
 *
 * 参数 root 为容器元素；返回空数组表示没有可聚焦项，调用方应回退聚焦容器本身。
 */
export function getFocusableElements(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR))
}
