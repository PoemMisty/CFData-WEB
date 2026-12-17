import { expect, test, type BrowserContext, type Page } from '@playwright/test'
import { installOfficialBackend, readOfficialFlags } from './support/fakeWs'

/** 代理告警后端返回：非白名单标签并置告警，动作应被前端拦截。 */
const PROXY_WARNING = { cfCountry: 'HK', proxyWarning: true, geoCheckOK: true }

/** 新建上下文、注入会告警的假后端并打开官方页。 */
async function openWithWarning(context: BrowserContext): Promise<Page> {
  await installOfficialBackend(context, { proxyCountry: PROXY_WARNING })
  const page = await context.newPage()
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()
  return page
}

/** 从假后端读取是否已发送某一类上行帧。 */
async function sentStart(page: Page): Promise<boolean> {
  const flags = await readOfficialFlags(page)
  return flags.sent.some((frame) => frame.type === 'official/start')
}

test('代理告警弹窗展示倒计时，强制继续后仅放行本次动作 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const page = await openWithWarning(context)

  await page.locator('.official__start').click()

  const modal = page.locator('[data-testid="proxy-warning-modal"]')
  await expect(modal).toBeVisible()
  await expect(modal).toContainText('读取到的网络标签')
  await expect(modal).toContainText('HK')

  const force = page.getByRole('button', { name: /强制继续/ })
  await expect(force).toBeDisabled()
  expect(await sentStart(page)).toBe(false)

  // 5 秒倒计时结束后按钮启用（v1 语义）。
  await expect(force).toBeEnabled({ timeout: 8000 })
  await force.click()

  await expect(modal).toBeHidden()
  await expect.poll(() => sentStart(page)).toBe(true)
})

test('代理告警弹窗点击停止后不发送动作 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const page = await openWithWarning(context)

  await page.locator('.official__start').click()
  const modal = page.locator('[data-testid="proxy-warning-modal"]')
  await expect(modal).toBeVisible()

  await page.getByRole('button', { name: '停止' }).click()

  await expect(modal).toBeHidden()
  // 留出一个事件循环，确认没有异步补发。
  await page.waitForTimeout(200)
  expect(await sentStart(page)).toBe(false)
})
