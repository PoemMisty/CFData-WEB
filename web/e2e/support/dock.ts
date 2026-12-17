import { expect, type Page } from '@playwright/test'

/** 右下角结果操作 FAB 的弹层容器选择器。 */
const DOCK_MENU = '.result-dock__menu'

/**
 * 打开右下角结果操作 FAB 弹层（若已展开则保持原状）。
 *
 * FAB 在同一按钮上切换开合，直接点击可能把已展开的菜单收起；因此先读取弹层
 * 可见性再决定是否点击，保证调用方得到幂等的“菜单已展开”状态。
 */
export async function openResultDock(page: Page): Promise<void> {
  const fab = page.locator('.result-dock__fab')
  await expect(fab).toBeVisible()
  // 以 FAB 的 aria-expanded 作为开合真值：弹层离场过渡期间元素仍在 DOM 中，
  // 仅凭可见性会误判为“已展开”而不点击，随后元素卸载导致点击目标丢失。
  if ((await fab.getAttribute('aria-expanded')) !== 'true') {
    await fab.click()
  }
  await expect(fab).toHaveAttribute('aria-expanded', 'true')
  await expect(page.locator(DOCK_MENU)).toBeVisible()
}

/**
 * 收起结果操作弹层（已收起时为空操作）。
 *
 * 使用 Esc 收起并等待弹层卸载；Esc 会把焦点归还 FAB，可用于键盘可达性断言。
 */
export async function closeResultDock(page: Page): Promise<void> {
  const fab = page.locator('.result-dock__fab')
  if ((await fab.getAttribute('aria-expanded')) !== 'true') {
    return
  }
  await page.keyboard.press('Escape')
  await expect(fab).toHaveAttribute('aria-expanded', 'false')
  await expect(page.locator(DOCK_MENU)).toBeHidden()
}

/**
 * 展开官方扫描结果卡片（已展开时为空操作）。
 *
 * 扫描结果默认收起，仅渲染“已收起 N 条”占位；断言表格、勾选或触控目标前
 * 必须先调用本函数。通过 `aria-expanded` 判断当前状态，避免重复点击收起。
 */
export async function expandScanResults(page: Page): Promise<void> {
  const scan = page.locator('.scan-results')
  if (await scan.isVisible()) {
    return
  }
  const toggle = page.locator('.official__scan-toggle')
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  await expect(scan).toBeVisible()
}
