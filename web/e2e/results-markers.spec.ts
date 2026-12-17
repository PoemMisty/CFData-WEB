import { expect, test, type BrowserContext, type Locator, type Page } from '@playwright/test'
import { emitNsb, installNsbBackend } from './support/fakeNsbWs'
import { emitOfficial, installOfficialBackend } from './support/fakeWs'
import { expandScanResults } from './support/dock'
import {
  collectContrastSamples,
  findHoverNoneMarkerRules,
  installClipboardRecorder,
  readCopied,
  readCssColor,
  setResultTheme,
} from './support/resultVisuals'

/** 收集非 `/ws` 握手失败的 console/page 错误（与其他 E2E 规格一致）。 */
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

/** 官方详细测试结果负载；speed 为空表示未测速。 */
function testResult(
  ip: string,
  port: number,
  avg: string,
  speed = '',
): Record<string, unknown> {
  return {
    result: {
      ip,
      port,
      dc: 'HKG',
      dcCountry: 'HK',
      region: 'HK',
      city: 'HK',
      minLatency: avg,
      maxLatency: avg,
      avgLatency: avg,
      lossRate: 0,
      speed,
    },
  }
}

/** 官方扫描结果负载。 */
function scanResult(ip: string, port: number, latencyStr: string): Record<string, unknown> {
  return {
    result: { ip, port, dc: 'HKG', dcCountry: 'HK', region: 'HK', city: 'HK', latencyStr },
  }
}

/** 地址库精简命中负载。 */
function compactHit(ip: string, port: number): Record<string, unknown> {
  return {
    result: { ip, port, dc: '', dcCountry: '', region: '', city: '', latencyStr: '' },
  }
}

/** 非标结果负载；extra 可覆盖 speedQualified/originalInput。 */
function nsbResult(
  ip: string,
  port: string,
  speed: string,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    result: {
      ip,
      port,
      tls: 'true',
      latency: '10ms',
      speed,
      ...extra,
    },
  }
}

/** 注入官方结果：官方详细测试表含合格/不合格/未测速，另含扫描与精简命中表。 */
async function openOfficialTables(context: BrowserContext): Promise<{
  page: Page
  errors: string[]
}> {
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()
  // 主题/显隐切换时禁用过渡，避免读取到中间颜色或透明度。
  await page.addStyleTag({
    content: '*,*::before,*::after{transition:none!important;animation:none!important}',
  })
  await emitOfficial(page, 'official/result', scanResult('104.16.1.1', 443, '10ms'))
  await emitOfficial(page, 'official/result', scanResult('2001:db8:abcd::7', 8443, '20ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', 443, '10ms', '5.00MB/s'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.2', 443, '20ms', '0.05MB/s'))
  await emitOfficial(page, 'official/test_result', testResult('2001:db8::1', 8443, '30ms', ''))
  await emitOfficial(
    page,
    'official/test_result',
    testResult('2001:4860:4860::8888', 8443, '40ms', '0.50MB/s'),
  )
  await emitOfficial(page, 'compact/hit', compactHit('104.16.9.1', 80))
  await emitOfficial(page, 'compact/hit', compactHit('2001:db8::9', 8443))
  await expect(page.locator('.test-results .official-ip')).toHaveCount(4)
  await expect(page.locator('.compact-results .compact-results__ip')).toHaveCount(2)
  return { page, errors }
}

/** 打开非标页并注入合格/不合格/未测速行（部分行带来源域名）。 */
async function openNsbTables(context: BrowserContext): Promise<{
  page: Page
  errors: string[]
}> {
  await installNsbBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/nsb')
  await expect(page.locator('.nsb-controls')).toBeVisible()
  // 主题/显隐切换时禁用过渡，避免读取到中间颜色或透明度。
  await page.addStyleTag({
    content: '*,*::before,*::after{transition:none!important;animation:none!important}',
  })
  await emitNsb(
    page,
    'nsb/result',
    nsbResult('104.16.8.1', '443', '5.00MB/s', { originalInput: 'example.com' }),
  )
  await emitNsb(
    page,
    'nsb/result',
    nsbResult('104.16.8.2', '443', '0.05MB/s', { originalInput: 'b.example.com' }),
  )
  await emitNsb(
    page,
    'nsb/result',
    nsbResult('2001:db8::8', '8443', '', { originalInput: '104.16.8.1' }),
  )
  await emitNsb(
    page,
    'nsb/result',
    nsbResult('104.16.8.3', '8443', '0.50MB/s', { originalInput: 'sub.example.com' }),
  )
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(4)
  return { page, errors }
}

/** 拦截 ippure 外链并返回目标页面（验证外跳 URL，不访问真实网络）。 */
async function clickDetailLink(context: BrowserContext, row: Locator): Promise<Page> {
  await context.route('https://ippure.com/**', (route) =>
    route.fulfill({ status: 200, contentType: 'text/html', body: '<html>ippure</html>' }),
  )
  await row.hover()
  const link = row.locator('.ip-detail-link')
  await expect.poll(async () => link.evaluate((el) => getComputedStyle(el).pointerEvents)).toBe('auto')
  const [popup] = await Promise.all([context.waitForEvent('page'), link.click()])
  await popup.waitForLoadState('domcontentloaded')
  return popup
}

/** 读取表格容器自身的横向溢出与页面级横向溢出。 */
async function tableOverflow(page: Page, rootSelector: string): Promise<{
  clientWidth: number
  scrollWidth: number
  pageOverflow: number
}> {
  return page.evaluate((rootSel) => {
    const wrap = document.querySelector<HTMLElement>(`${rootSel} .ui-table__wrap`)
    return {
      clientWidth: wrap?.clientWidth ?? 0,
      scrollWidth: wrap?.scrollWidth ?? 0,
      pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
    }
  }, rootSelector)
}

/** 表格单元格几何快照：`th-*` 与 `r*-c*` 的 x/width（相对表格滚动内容坐标）。 */
interface CellGeometry {
  x: number
  width: number
}

/**
 * 记录表头与全部数据单元格的 x/width，用于验证交互前后列布局不抖动。
 *
 * x 以表格 wrap 内容坐标（扣除 scrollLeft）计算，避免横向滚动本身被误判为布局变化；
 * 返回键为 `th-<列>` 与 `r<行>-c<列>`。
 */
async function tableColumnsGeometry(
  page: Page,
  rootSelector: string,
): Promise<Record<string, CellGeometry>> {
  return page.evaluate((rootSel) => {
    const root = document.querySelector<HTMLElement>(rootSel)
    const result: Record<string, CellGeometry> = {}
    if (!root) {
      return result
    }
    const wrap = root.querySelector<HTMLElement>('.ui-table__wrap')
    const wrapLeft = wrap?.getBoundingClientRect().left ?? 0
    const scrollLeft = wrap?.scrollLeft ?? 0
    const record = (key: string, element: Element): void => {
      const rect = element.getBoundingClientRect()
      result[key] = { x: rect.left - wrapLeft + scrollLeft, width: rect.width }
    }
    root.querySelectorAll('thead th').forEach((element, column) => {
      record(`th-${column}`, element)
    })
    root.querySelectorAll('tbody tr').forEach((row, rowIndex) => {
      row.querySelectorAll('td').forEach((element, column) => {
        record(`r${rowIndex}-c${column}`, element)
      })
    })
    return result
  }, rootSelector)
}

/** 断言两次几何快照中每个表头/单元格的 x 与 width 变化均 ≤1px（允许子像素误差）。 */
function expectColumnsStable(
  baseline: Record<string, CellGeometry>,
  current: Record<string, CellGeometry>,
  label: string,
): void {
  expect(Object.keys(current), `${label} 列数量`).toEqual(Object.keys(baseline))
  for (const [key, base] of Object.entries(baseline)) {
    const next = current[key]
    expect(Math.abs(next.x - base.x), `${label} ${key} x`).toBeLessThanOrEqual(1)
    expect(Math.abs(next.width - base.width), `${label} ${key} width`).toBeLessThanOrEqual(1)
  }
}

test('官方详细测试表蒙版在内容下方、仅合格/不合格行着色且明暗对比度达标 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficialTables(context)

  const maskInfo = await page.evaluate(() => {
    const read = (selector: string) =>
      Array.from(document.querySelectorAll(`${selector} tbody tr`)).map((row) => {
        const td = row.querySelector('td')
        const style = td ? getComputedStyle(td) : null
        const after = td ? getComputedStyle(td, '::after') : null
        return {
          classes: row.className,
          quality: row.getAttribute('data-quality'),
          bg: style?.backgroundColor ?? '',
          afterContent: after?.content ?? '',
          badgeCount: row.querySelectorAll('.ui-badge').length,
        }
      })
    return {
      test: read('.test-results'),
      scan: read('.scan-results'),
      compact: read('.compact-results'),
    }
  })

  // 官方详细测试表：三类质量行 class/data-quality 正确，蒙版绘制在 td 背景层而非 ::after。
  expect(maskInfo.test.map((row) => row.quality)).toEqual([
    'qualified',
    'unqualified',
    'untested',
    'qualified',
  ])
  expect(maskInfo.test[0].classes).toContain('row-qualified')
  expect(maskInfo.test[1].classes).toContain('row-unqualified')
  expect(maskInfo.test[2].classes).not.toContain('row-qualified')
  expect(maskInfo.test[2].classes).not.toContain('row-unqualified')
  expect(maskInfo.test[0].bg).toBe('rgba(16, 185, 129, 0.12)')
  expect(maskInfo.test[1].bg).toBe('rgba(245, 158, 11, 0.1)')
  expect(maskInfo.test[2].bg).toBe('rgba(0, 0, 0, 0)')
  for (const row of maskInfo.test) {
    expect(row.afterContent).toBe('none')
    expect(row.badgeCount).toBe(1)
  }
  // 扫描表与精简表不应用蒙版，也无额外状态徽标。
  for (const row of [...maskInfo.scan, ...maskInfo.compact]) {
    expect(row.classes).not.toMatch(/row-(qualified|unqualified)/)
    expect(row.bg).toBe('rgba(0, 0, 0, 0)')
    expect(row.badgeCount).toBe(0)
  }

  for (const theme of ['light', 'dark'] as const) {
    await setResultTheme(page, theme)
    const samples = await collectContrastSamples(page, '.test-results')
    expect(samples.length, `${theme} 对比度样本`).toBeGreaterThan(0)
    for (const sample of samples) {
      expect(sample.ratio, `${theme} ${sample.label} (${sample.foreground} on ${sample.background})`).toBeGreaterThanOrEqual(4.5)
    }
  }

  expect(errors).toEqual([])
  await context.close()
})

test('官方 ⓘ 默认隐藏仍保留布局位，hover/focus/Tab 显示；点击外跳不复制且 1280 无横向溢出', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installClipboardRecorder(context)
  const { page, errors } = await openOfficialTables(context)
  await page.mouse.move(2, 2)

  const row = page.locator('.test-results tbody tr').filter({ hasText: '104.16.0.1' })
  const link = row.locator('.ip-detail-link')
  const readLink = () =>
    link.evaluate((element) => {
      const style = getComputedStyle(element)
      const rect = element.getBoundingClientRect()
      return {
        opacity: style.opacity,
        pointerEvents: style.pointerEvents,
        width: rect.width,
        height: rect.height,
      }
    })

  // 默认隐藏：完全透明、禁用命中，但始终保留 24×24 布局位，避免 hover 时列宽跳动。
  await expect.poll(async () => (await readLink()).opacity).toBe('0')
  expect(await readLink()).toMatchObject({
    width: 24,
    height: 24,
    pointerEvents: 'none',
  })

  // hover 行：仅切换透明度/命中，24×24 命中区与 IP 按钮不重叠且布局位不变。
  await row.hover()
  await expect.poll(async () => (await readLink()).opacity).toBe('1')
  expect(await readLink()).toMatchObject({ pointerEvents: 'auto' })
  const shown = await readLink()
  expect(shown.width).toBeGreaterThanOrEqual(24)
  expect(shown.height).toBeGreaterThanOrEqual(24)
  const geometry = await row.evaluate((tr) => {
    const btn = tr.querySelector('.official-ip')!.getBoundingClientRect()
    const detail = tr.querySelector('.ip-detail-link')!.getBoundingClientRect()
    const td = tr.querySelector('td')!.getBoundingClientRect()
    return {
      inside: detail.left >= td.left - 0.5 && detail.right <= td.right + 0.5,
      gap: detail.left - btn.right,
    }
  })
  expect(geometry.inside).toBe(true)
  expect(geometry.gap).toBeGreaterThanOrEqual(3)

  // 离开后重新隐藏，但布局位保持不变。
  await page.mouse.move(2, 2)
  await expect.poll(async () => (await readLink()).opacity).toBe('0')
  expect(await readLink()).toMatchObject({ width: 24, pointerEvents: 'none' })

  // 行内 focus-within 与键盘 Tab focus-visible 都能显示且轮廓可见。
  await row.locator('.official-ip').focus()
  await expect.poll(async () => (await readLink()).opacity).toBe('1')
  await page.keyboard.press('Tab')
  const focused = await page.evaluate(() => {
    const element = document.activeElement as HTMLElement | null
    const style = element ? getComputedStyle(element) : null
    return {
      className: element?.className ?? '',
      focusVisible: Boolean(element?.matches(':focus-visible')),
      opacity: style?.opacity ?? '',
      outlineStyle: style?.outlineStyle ?? '',
    }
  })
  expect(focused.className).toContain('ip-detail-link')
  expect(focused.focusVisible).toBe(true)
  expect(focused.opacity).toBe('1')
  expect(focused.outlineStyle).toBe('solid')

  // 点击 ⓘ 打开 ippure 新页，不触发 IP 复制。
  const popup = await clickDetailLink(context, row)
  expect(popup.url()).toBe('https://ippure.com/?ip=104.16.0.1')
  await popup.close()
  expect(await readCopied(page)).toEqual([])

  // 点击 IP 仍复制 ip:port / [ip]:port。
  await row.locator('.official-ip').click()
  await expect.poll(async () => (await readCopied(page)).length).toBe(1)
  expect((await readCopied(page))[0]).toBe('104.16.0.1:443')
  await page
    .locator('.test-results tbody tr')
    .filter({ hasText: '2001:db8::1' })
    .locator('.official-ip')
    .click()
  await expect.poll(async () => (await readCopied(page)).length).toBe(2)
  expect((await readCopied(page))[1]).toBe('[2001:db8::1]:8443')

  expect(await findHoverNoneMarkerRules(page)).toEqual([])

  // 1280 宽度：明暗主题下隐藏态与 hover 显示态均不产生表格横向溢出。
  for (const theme of ['light', 'dark'] as const) {
    await setResultTheme(page, theme)
    await page.mouse.move(2, 2)
    const hiddenOverflow = await tableOverflow(page, '.test-results')
    expect(hiddenOverflow.scrollWidth, `${theme} 隐藏态表格溢出`).toBeLessThanOrEqual(
      hiddenOverflow.clientWidth + 1,
    )
    await row.hover()
    await expect.poll(async () => (await readLink()).opacity).toBe('1')
    const hoverOverflow = await tableOverflow(page, '.test-results')
    expect(hoverOverflow.scrollWidth, `${theme} hover 表格溢出`).toBeLessThanOrEqual(
      hoverOverflow.clientWidth + 1,
    )
    expect(hoverOverflow.pageOverflow, `${theme} 页面溢出`).toBeLessThanOrEqual(1)
  }

  for (const theme of ['light', 'dark'] as const) {
    await setResultTheme(page, theme)
    const primary = await readCssColor(page, '--cf-primary')
    const rows = page.locator('.test-results tbody tr')
    const covered = new Set<string>()
    for (let index = 0; index < await rows.count(); index += 1) {
      const current = rows.nth(index)
      const quality = (await current.getAttribute('data-quality')) ?? 'none'
      const ip = (await current.locator('.official-ip').innerText()).trim()
      await page.mouse.move(2, 2)
      await current.hover()
      const link = current.locator('.ip-detail-link')
      // :hover 主色链接在合格/不合格蒙版上的对比度。
      await link.hover()
      await expect.poll(async () => link.evaluate((el) => el.matches(':hover'))).toBe(true)
      const hoverSamples = (
        await collectContrastSamples(page, '.test-results', ['detail'])
      ).filter((sample) => sample.label.startsWith(`${ip}-`))
      expect(hoverSamples.length, `${theme} ${ip} hover 主色样本`).toBeGreaterThan(0)
      for (const sample of hoverSamples) {
        expect(sample.foreground, `${theme} ${ip} hover 主色`).toBe(primary)
        expect(sample.ratio, `${theme} ${sample.label} hover 主色对比度`).toBeGreaterThanOrEqual(4.5)
      }
      // :focus-visible 主色链接在合格/不合格蒙版上的对比度。
      await page.mouse.move(2, 2)
      await current.locator('.official-ip').focus()
      await page.keyboard.press('Tab')
      await expect
        .poll(async () =>
          page.evaluate(() => Boolean(document.activeElement?.matches('.ip-detail-link:focus-visible'))),
        )
        .toBe(true)
      const focusSamples = (
        await collectContrastSamples(page, '.test-results', ['detail'])
      ).filter((sample) => sample.label.startsWith(`${ip}-`))
      expect(focusSamples.length, `${theme} ${ip} focus 主色样本`).toBeGreaterThan(0)
      for (const sample of focusSamples) {
        expect(sample.foreground, `${theme} ${ip} focus 主色`).toBe(primary)
        expect(sample.ratio, `${theme} ${sample.label} focus 主色对比度`).toBeGreaterThanOrEqual(4.5)
      }
      if (quality === 'qualified' || quality === 'unqualified') {
        covered.add(quality)
      }
    }
    expect(covered, `${theme} 主色覆盖合格/不合格蒙版`).toEqual(
      new Set(['qualified', 'unqualified']),
    )
  }

  expect(errors).toEqual([])
  await context.close()
})

test('非标结果表蒙版与 ⓘ/ⓗ 交互、对比度及窄屏横向滚动 @1280/390px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installClipboardRecorder(context)
  const { page, errors } = await openNsbTables(context)
  await page.mouse.move(2, 2)

  const rows = page.locator('.nsb-results tbody tr')
  await expect(rows).toHaveCount(4)
  const rowOf = (ip: string) => rows.filter({ hasText: ip }).first()
  await expect(rowOf('104.16.8.1')).toHaveClass(/row-qualified/)
  await expect(rowOf('104.16.8.2')).toHaveClass(/row-unqualified/)
  await expect(rowOf('2001:db8::8')).not.toHaveClass(/row-(qualified|unqualified)/)
  await expect(rowOf('104.16.8.3')).toHaveClass(/row-qualified/)
  expect(await page.locator('.nsb-results .ui-badge').count()).toBe(0)
  expect(await page.locator('.nsb-results table').innerText()).not.toContain('合格')

  // ⓘ 与条件 ⓗ 属性完整；默认隐藏但始终保留 24×24 布局位。
  const row1 = rowOf('104.16.8.1')
  const link = row1.locator('.ip-detail-link')
  const marker = row1.locator('.ip-origin-marker')
  await expect(marker).toHaveAttribute('title', '来源域名: example.com')
  await expect(marker).toHaveAttribute('aria-label', '来源域名: example.com')
  await expect(marker).toHaveAttribute('role', 'img')
  await expect(marker).toHaveAttribute('tabindex', '0')
  await expect(rowOf('2001:db8::8').locator('.ip-origin-marker')).toHaveCount(0)
  await expect.poll(async () => link.evaluate((el) => getComputedStyle(el).opacity)).toBe('0')
  const hiddenSize = await row1.evaluate((tr) => {
    const detail = tr.querySelector<HTMLElement>('.ip-detail-link')!
    const origin = tr.querySelector<HTMLElement>('.ip-origin-marker')!
    return {
      detailWidth: detail.getBoundingClientRect().width,
      originWidth: origin.getBoundingClientRect().width,
      detailPointer: getComputedStyle(detail).pointerEvents,
      originPointer: getComputedStyle(origin).pointerEvents,
    }
  })
  expect(hiddenSize).toEqual({
    detailWidth: 24,
    originWidth: 24,
    detailPointer: 'none',
    originPointer: 'none',
  })

  // hover 显示两者（仅切换透明度/命中），均为 24×24 且不重叠、不越出单元格。
  await row1.hover()
  await expect.poll(async () => link.evaluate((el) => getComputedStyle(el).opacity)).toBe('1')
  await expect.poll(async () => marker.evaluate((el) => getComputedStyle(el).opacity)).toBe('1')
  const shownGeometry = await row1.evaluate((tr) => {
    const td = tr.querySelector('td')!.getBoundingClientRect()
    const button = tr.querySelector('.nsb-ip')!.getBoundingClientRect()
    const detail = tr.querySelector('.ip-detail-link')!.getBoundingClientRect()
    const origin = tr.querySelector('.ip-origin-marker')!.getBoundingClientRect()
    const inside = (rect: DOMRect): boolean =>
      rect.left >= td.left - 0.5 && rect.right <= td.right + 0.5
    return {
      detailSize: [detail.width, detail.height],
      originSize: [origin.width, origin.height],
      detailInside: inside(detail),
      originInside: inside(origin),
      buttonGap: detail.left - button.right,
      markerGap: origin.left - detail.right,
    }
  })
  expect(shownGeometry.detailSize[0]).toBeGreaterThanOrEqual(24)
  expect(shownGeometry.detailSize[1]).toBeGreaterThanOrEqual(24)
  expect(shownGeometry.originSize[0]).toBeGreaterThanOrEqual(24)
  expect(shownGeometry.originSize[1]).toBeGreaterThanOrEqual(24)
  expect(shownGeometry.detailInside).toBe(true)
  expect(shownGeometry.originInside).toBe(true)
  expect(shownGeometry.buttonGap).toBeGreaterThanOrEqual(3)
  expect(shownGeometry.markerGap).toBeGreaterThanOrEqual(3)

  // 点击 ⓗ 不复制、不跳转；点击 ⓘ 打开 ippure 且不复制。
  await marker.click()
  expect(await readCopied(page)).toEqual([])
  expect(context.pages()).toHaveLength(1)
  const popup = await clickDetailLink(context, row1)
  expect(popup.url()).toBe('https://ippure.com/?ip=104.16.8.1')
  await popup.close()
  expect(await readCopied(page)).toEqual([])

  // 键盘：焦点从 IP 按钮依次 Tab 到 ⓘ、ⓗ，focus-visible 轮廓可见。
  await row1.locator('.nsb-ip').focus()
  await page.keyboard.press('Tab')
  let active = await page.evaluate(() => {
    const el = document.activeElement as HTMLElement
    const style = getComputedStyle(el)
    return { cls: el.className, fv: el.matches(':focus-visible'), opacity: style.opacity, outline: style.outlineStyle }
  })
  expect(active).toMatchObject({ cls: 'ip-detail-link', fv: true, opacity: '1', outline: 'solid' })
  await page.keyboard.press('Tab')
  active = await page.evaluate(() => {
    const el = document.activeElement as HTMLElement
    const style = getComputedStyle(el)
    return { cls: el.className, fv: el.matches(':focus-visible'), opacity: style.opacity, outline: style.outlineStyle }
  })
  expect(active).toMatchObject({ cls: 'ip-origin-marker', fv: true, opacity: '1', outline: 'solid' })

  expect(await findHoverNoneMarkerRules(page)).toEqual([])

  // 明暗主题下所有可见文字/IP/详情/测速/标记对比度 ≥4.5:1。
  for (const theme of ['light', 'dark'] as const) {
    await setResultTheme(page, theme)
    const samples = await collectContrastSamples(page, '.nsb-results')
    expect(samples.length, `${theme} 对比度样本`).toBeGreaterThan(0)
    for (const sample of samples) {
      expect(
        sample.ratio,
        `${theme} ${sample.label} (${sample.foreground} on ${sample.background})`,
      ).toBeGreaterThanOrEqual(4.5)
    }
  }

  // 明暗主题下 hover/focus-visible 主色链接与弱化标记在合格/不合格蒙版上 ≥4.5:1。
  for (const theme of ['light', 'dark'] as const) {
    await setResultTheme(page, theme)
    const primary = await readCssColor(page, '--cf-primary')
    const muted = await readCssColor(page, '--cf-text-muted')
    const allRows = page.locator('.nsb-results tbody tr')
    const coveredPrimary = new Set<string>()
    const coveredMuted = new Set<string>()
    const maskQuality = (quality: string): boolean =>
      quality === 'qualified' || quality === 'unqualified'
    for (let index = 0; index < await allRows.count(); index += 1) {
      const current = allRows.nth(index)
      const quality = (await current.getAttribute('data-quality')) ?? 'none'
      const ip = (await current.locator('.nsb-ip').innerText()).trim()
      const detail = current.locator('.ip-detail-link')
      const marker = current.locator('.ip-origin-marker')
      const hasMarker = (await marker.count()) > 0
      await page.mouse.move(2, 2)
      await current.hover()
      if (hasMarker) {
        await marker.hover()
        const markerSamples = (
          await collectContrastSamples(page, '.nsb-results', ['marker'])
        ).filter((sample) => sample.label.startsWith(`${ip}-`))
        expect(markerSamples.length, `${theme} ${ip} hover 标记样本`).toBeGreaterThan(0)
        for (const sample of markerSamples) {
          expect(sample.foreground, `${theme} ${ip} hover 标记色`).toBe(muted)
          expect(sample.ratio, `${theme} ${sample.label} hover 标记对比度`).toBeGreaterThanOrEqual(4.5)
        }
        if (maskQuality(quality)) {
          coveredMuted.add(quality)
        }
      }
      await detail.hover()
      await expect.poll(async () => detail.evaluate((el) => el.matches(':hover'))).toBe(true)
      const hoverSamples = (await collectContrastSamples(page, '.nsb-results', ['detail'])).filter(
        (sample) => sample.label.startsWith(`${ip}-`),
      )
      expect(hoverSamples.length, `${theme} ${ip} hover 主色样本`).toBeGreaterThan(0)
      for (const sample of hoverSamples) {
        expect(sample.foreground, `${theme} ${ip} hover 主色`).toBe(primary)
        expect(sample.ratio, `${theme} ${sample.label} hover 主色对比度`).toBeGreaterThanOrEqual(4.5)
      }
      if (maskQuality(quality)) {
        coveredPrimary.add(quality)
      }
      // 键盘 focus-visible：ⓘ 为主色链接，ⓗ 为弱化标记。
      await page.mouse.move(2, 2)
      await current.locator('.nsb-ip').focus()
      await page.keyboard.press('Tab')
      await expect
        .poll(async () =>
          page.evaluate(() => Boolean(document.activeElement?.matches('.ip-detail-link:focus-visible'))),
        )
        .toBe(true)
      const focusSamples = (await collectContrastSamples(page, '.nsb-results', ['detail'])).filter(
        (sample) => sample.label.startsWith(`${ip}-`),
      )
      expect(focusSamples.length, `${theme} ${ip} focus 主色样本`).toBeGreaterThan(0)
      for (const sample of focusSamples) {
        expect(sample.foreground, `${theme} ${ip} focus 主色`).toBe(primary)
        expect(sample.ratio, `${theme} ${sample.label} focus 主色对比度`).toBeGreaterThanOrEqual(4.5)
      }
      if (hasMarker) {
        await page.keyboard.press('Tab')
        await expect
          .poll(async () =>
            page.evaluate(() => Boolean(document.activeElement?.matches('.ip-origin-marker:focus-visible'))),
          )
          .toBe(true)
        const focusMarkerSamples = (
          await collectContrastSamples(page, '.nsb-results', ['marker'])
        ).filter((sample) => sample.label.startsWith(`${ip}-`))
        expect(focusMarkerSamples.length, `${theme} ${ip} focus 标记样本`).toBeGreaterThan(0)
        for (const sample of focusMarkerSamples) {
          expect(sample.foreground, `${theme} ${ip} focus 标记色`).toBe(muted)
          expect(sample.ratio, `${theme} ${sample.label} focus 标记对比度`).toBeGreaterThanOrEqual(4.5)
        }
        if (maskQuality(quality)) {
          coveredMuted.add(quality)
        }
      }
    }
    expect(coveredPrimary, `${theme} 主色覆盖合格/不合格蒙版`).toEqual(
      new Set(['qualified', 'unqualified']),
    )
    expect(coveredMuted, `${theme} 弱化标记覆盖合格/不合格蒙版`).toEqual(
      new Set(['qualified', 'unqualified']),
    )
  }

  // 清除键盘焦点与鼠标 hover；1280 下页面级无横向溢出。
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
  await page.mouse.move(2, 2)
  const wideOverflow = await tableOverflow(page, '.nsb-results')
  expect(wideOverflow.pageOverflow).toBeLessThanOrEqual(1)

  // 窄屏：表格在自身容器内横向滚动，页面级无横向溢出。
  await page.setViewportSize({ width: 390, height: 900 })
  const narrow = await tableOverflow(page, '.nsb-results')
  expect(narrow.pageOverflow).toBeLessThanOrEqual(1)
  expect(narrow.scrollWidth).toBeGreaterThan(narrow.clientWidth)

  expect(errors).toEqual([])
  await context.close()
})

test('官方/非标结果表 hover 与键盘 focus 切换标记不改变表头与单元格列宽 @1280px', async ({
  browser,
}) => {
  const officialContext = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const official = await openOfficialTables(officialContext)
  await official.page.mouse.move(2, 2)
  const officialBase = await tableColumnsGeometry(official.page, '.test-results')
  const officialRows = official.page.locator('.test-results tbody tr')
  for (let index = 0; index < await officialRows.count(); index += 1) {
    await officialRows.nth(index).hover()
    expectColumnsStable(
      officialBase,
      await tableColumnsGeometry(official.page, '.test-results'),
      `官方1280 hover 行${index}`,
    )
  }
  await official.page.mouse.move(2, 2)
  await officialRows.first().locator('.official-ip').focus()
  expectColumnsStable(
    officialBase,
    await tableColumnsGeometry(official.page, '.test-results'),
    '官方1280 focus IP',
  )
  await official.page.keyboard.press('Tab')
  expectColumnsStable(
    officialBase,
    await tableColumnsGeometry(official.page, '.test-results'),
    '官方1280 focus ⓘ',
  )
  expect(official.errors).toEqual([])
  await officialContext.close()

  const nsbContext = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const nsb = await openNsbTables(nsbContext)
  await nsb.page.mouse.move(2, 2)
  const nsbBase = await tableColumnsGeometry(nsb.page, '.nsb-results')
  const nsbRows = nsb.page.locator('.nsb-results tbody tr')
  for (let index = 0; index < await nsbRows.count(); index += 1) {
    await nsbRows.nth(index).hover()
    expectColumnsStable(
      nsbBase,
      await tableColumnsGeometry(nsb.page, '.nsb-results'),
      `非标1280 hover 行${index}`,
    )
  }
  // 在双标记行（ⓘ+ⓗ）与无 ⓗ 行之间来回切换，列宽仍保持不变。
  await nsbRows.first().hover()
  expectColumnsStable(
    nsbBase,
    await tableColumnsGeometry(nsb.page, '.nsb-results'),
    '非标1280 双标记行',
  )
  await nsbRows.nth(2).hover()
  expectColumnsStable(
    nsbBase,
    await tableColumnsGeometry(nsb.page, '.nsb-results'),
    '非标1280 单标记行',
  )
  await nsb.page.mouse.move(2, 2)
  await nsbRows.first().locator('.nsb-ip').focus()
  expectColumnsStable(
    nsbBase,
    await tableColumnsGeometry(nsb.page, '.nsb-results'),
    '非标1280 focus IP',
  )
  await nsb.page.keyboard.press('Tab')
  expectColumnsStable(
    nsbBase,
    await tableColumnsGeometry(nsb.page, '.nsb-results'),
    '非标1280 focus ⓘ',
  )
  await nsb.page.keyboard.press('Tab')
  expectColumnsStable(
    nsbBase,
    await tableColumnsGeometry(nsb.page, '.nsb-results'),
    '非标1280 focus ⓗ',
  )
  expect(nsb.errors).toEqual([])
  await nsbContext.close()
})

test('触屏 390 点击 IP 后官方/非标结果表列宽不抖动', async ({ browser }) => {
  const officialContext = await browser.newContext({
    viewport: { width: 390, height: 900 },
    hasTouch: true,
  })
  await installClipboardRecorder(officialContext)
  const official = await openOfficialTables(officialContext)
  await official.page.mouse.move(1, 1)
  const officialBase = await tableColumnsGeometry(official.page, '.test-results')
  const officialRows = official.page.locator('.test-results tbody tr')
  for (let index = 0; index < await officialRows.count(); index += 1) {
    await officialRows.nth(index).locator('.official-ip').tap()
    expectColumnsStable(
      officialBase,
      await tableColumnsGeometry(official.page, '.test-results'),
      `官方390 touch 行${index}`,
    )
  }
  expect(official.errors).toEqual([])
  await officialContext.close()

  const nsbContext = await browser.newContext({
    viewport: { width: 390, height: 900 },
    hasTouch: true,
  })
  await installClipboardRecorder(nsbContext)
  const nsb = await openNsbTables(nsbContext)
  await nsb.page.mouse.move(1, 1)
  const nsbBase = await tableColumnsGeometry(nsb.page, '.nsb-results')
  const nsbRows = nsb.page.locator('.nsb-results tbody tr')
  for (const index of [0, 2]) {
    await nsbRows.nth(index).locator('.nsb-ip').tap()
    expectColumnsStable(
      nsbBase,
      await tableColumnsGeometry(nsb.page, '.nsb-results'),
      `非标390 touch 行${index}`,
    )
  }
  expect(nsb.errors).toEqual([])
  await nsbContext.close()
})

test('四张结果表点击 IP 复制 ip:port（IPv6 为 [ip]:port）@1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installClipboardRecorder(context)
  const { page, errors } = await openOfficialTables(context)
  await expandScanResults(page)

  const expected: string[] = []
  const clickIp = async (root: string, ip: string, value: string): Promise<void> => {
    await page
      .locator(`${root} tbody tr`)
      .filter({ hasText: ip })
      .locator('.official-ip, .compact-results__ip')
      .first()
      .click()
    expected.push(value)
    await expect.poll(async () => (await readCopied(page)).length).toBe(expected.length)
  }

  await clickIp('.scan-results', '104.16.1.1', '104.16.1.1:443')
  await clickIp('.scan-results', '2001:db8:abcd::7', '[2001:db8:abcd::7]:8443')
  await clickIp('.test-results', '104.16.0.1', '104.16.0.1:443')
  await clickIp('.test-results', '2001:db8::1', '[2001:db8::1]:8443')
  await clickIp('.compact-results', '104.16.9.1', '104.16.9.1:80')
  await clickIp('.compact-results', '2001:db8::9', '[2001:db8::9]:8443')
  expect(await readCopied(page)).toEqual(expected)
  expect(errors).toEqual([])
  await context.close()

  const nsbContext = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installClipboardRecorder(nsbContext)
  const nsb = await openNsbTables(nsbContext)
  await nsb.page
    .locator('.nsb-results tbody tr')
    .filter({ hasText: '104.16.8.1' })
    .locator('.nsb-ip')
    .click()
  await expect.poll(async () => (await readCopied(nsb.page)).length).toBe(1)
  await nsb.page
    .locator('.nsb-results tbody tr')
    .filter({ hasText: '2001:db8::8' })
    .locator('.nsb-ip')
    .click()
  await expect.poll(async () => (await readCopied(nsb.page)).length).toBe(2)
  expect(await readCopied(nsb.page)).toEqual(['104.16.8.1:443', '[2001:db8::8]:8443'])
  expect(nsb.errors).toEqual([])
  await nsbContext.close()
})
