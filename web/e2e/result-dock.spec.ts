import { expect, test, type Page } from '@playwright/test'
import { emitNsb, installNsbBackend } from './support/fakeNsbWs'
import { emitOfficial, installOfficialBackend } from './support/fakeWs'
import { openResultDock } from './support/dock'

/** 收集非 /ws 握手失败的 console/page 错误（与其它 spec 一致）。 */
function trackConsoleErrors(page: Page): string[] {
  const errors: string[] = []
  const isWsHandshakeFailure = (text: string): boolean =>
    text.includes('WebSocket connection to') && text.includes('/ws')
  page.on('console', (message) => {
    if (message.type() === 'error' && !isWsHandshakeFailure(message.text())) {
      errors.push(message.text())
    }
  })
  page.on('pageerror', (error) => {
    if (!isWsHandshakeFailure(error.message)) {
      errors.push(error.message)
    }
  })
  return errors
}

/** 官方扫描结果负载。 */
function officialScanResult(ip: string): Record<string, unknown> {
  return {
    result: { ip, port: 443, dc: 'HKG', dcCountry: 'HK', region: 'HK', city: 'HK', latencyStr: '20ms' },
  }
}

/** 非标结果负载。 */
function nsbResult(ip: string): Record<string, unknown> {
  return { result: { ip, port: '443', tls: 'true', latency: '10ms', speed: '' } }
}

test('官方 FAB：展开菜单、点击外部/ Esc 收起，点击清空回空态 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()

  await emitOfficial(page, 'official/result', officialScanResult('104.16.0.1'))

  const fab = page.locator('.result-dock__fab')
  const menu = page.locator('.result-dock__menu')
  await expect(fab).toBeVisible()
  await expect(menu).toBeHidden()

  // 点击 FAB 展开菜单，能看到清空与结果操作入口。
  await fab.click()
  await expect(menu).toBeVisible()
  await expect(page.locator('.official__clear')).toBeVisible()
  await expect(page.locator('.official__result-actions')).toBeVisible()

  // 点击弹层外部收起。
  await page.locator('.official-controls').click({ position: { x: 5, y: 5 } })
  await expect(menu).toBeHidden()

  // Esc 收起并把焦点归还 FAB。
  await openResultDock(page)
  await page.keyboard.press('Escape')
  await expect(menu).toBeHidden()
  await expect(fab).toBeFocused()

  // 真实点击“清空结果”：结果清空、FAB 随结果消失、回到空态。
  await openResultDock(page)
  await page.locator('.official__clear').click()
  await expect(page.locator('.ui-empty__title')).toHaveText('尚无官方结果')
  await expect(fab).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('非标 FAB：展开菜单并真实点击结果操作打开弹窗 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installNsbBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/nsb')
  await expect(page.locator('.nsb-controls')).toBeVisible()

  await emitNsb(page, 'nsb/result', nsbResult('104.16.0.9'))

  const fab = page.locator('.result-dock__fab')
  const menu = page.locator('.result-dock__menu')
  await expect(fab).toBeVisible()
  await openResultDock(page)

  // 真实点击“结果操作”，弹窗打开且来源默认为非标；点击菜单项后菜单收起。
  await page.locator('.nsb__result-actions').click()
  const dialog = page.locator('[role="dialog"]', { hasText: '结果操作' })
  await expect(dialog).toBeVisible()
  await expect(page.locator('[data-testid="export-source"] select')).toHaveValue('nsb')
  await expect(menu).toBeHidden()

  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(fab).toBeFocused()

  // 清空非标结果后回到空态。
  await openResultDock(page)
  await page.locator('.nsb__clear').click()
  await expect(page.locator('.ui-empty__title')).toHaveText('尚无非标结果')
  await expect(fab).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})
