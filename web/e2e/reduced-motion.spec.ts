import { expect, test, type Locator } from '@playwright/test'
import { installOfficialBackend } from './support/fakeWs'
import { installNsbBackend } from './support/fakeNsbWs'

/**
 * 断言加载圆环在 reduce-motion 下仍保持无限旋转且处于运行态。
 *
 * 回归背景：全局 `@media (prefers-reduced-motion: reduce)` 把所有元素动画压到
 * 0.001ms/1 次，导致 UiSpinner 只转一次即停（桌面 Edge 开启“减少动态效果”时
 * “开始扫描”按钮内的图标静止）。加载反馈属必要动画，UiSpinner 以更高特异性
 * 覆盖回无限旋转。此处对官方/非标两处加载指示器统一断言。
 */
async function expectSpinnerRunning(circle: Locator): Promise<void> {
  await expect(circle).toBeVisible()
  const style = await circle.evaluate((el) => {
    const computed = getComputedStyle(el)
    return {
      duration: computed.animationDuration,
      iteration: computed.animationIterationCount,
    }
  })
  expect(style.duration).toBe('0.72s')
  expect(style.iteration).toBe('infinite')
  // 动画应实际处于运行态（而非只保留样式）。
  await expect
    .poll(async () => circle.evaluate((el) => el.getAnimations().map((anim) => anim.playState)))
    .toContain('running')
}

test('reduce-motion 下官方开始按钮加载图标仍持续旋转 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installOfficialBackend(context)
  const page = await context.newPage()
  // 在导航前开启 reduce-motion，确保媒体查询按“减少动态效果”生效。
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()

  // 点击开始扫描进入 loading（假后端不回 task/ended，pending 持续为 start）。
  await page.locator('.official__start').click()
  await expectSpinnerRunning(page.locator('.official__start .ui-spinner__circle'))

  await context.close()
})

test('reduce-motion 下非标开始按钮加载图标仍持续旋转 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installNsbBackend(context)
  const page = await context.newPage()
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.goto('/nsb')
  await expect(page.locator('.nsb-controls')).toBeVisible()

  // 默认假配置带 sourceURL，点击即可进入 loading；假后端不回 task/ended。
  await page.locator('.nsb__start').click()
  await expectSpinnerRunning(page.locator('.nsb__start .ui-spinner__circle'))

  await context.close()
})
