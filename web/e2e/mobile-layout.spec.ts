import { expect, test, type Browser, type Page } from '@playwright/test'
import { installOfficialBackend } from './support/fakeWs'

/** 需要审计的视口宽度（含断点两侧）。 */
const WIDTHS = [320, 360, 390, 414, 415, 430, 480, 500, 768, 1024, 1280] as const

/**
 * 更新提醒存在时的 Header 断点与边界宽度（含 320/360 隐藏标题、361–382 垂直命中区、
 * 383/400 与 401–413 最紧水平区间、501/505/506/507 文案边界及 511/525/526 收窄边界）。
 */
const UPDATE_WIDTHS = [
  320, 360, 361, 370, 375, 382, 383, 390, 400, 401, 405, 410, 413, 414, 415,
  430, 480, 500, 501, 505, 506, 507, 508, 510, 511, 515, 520, 525, 526, 768,
  1024, 1280,
] as const

/** 移动端导航断点（与 App.vue 的 matchMedia 保持一致）。 */
const MOBILE_MAX = 960

/** 415–510px 紧凑区间（Header 防重叠规则作用范围，覆盖 506/507 边界）。 */
const COMPACT_MIN = 415
const COMPACT_MAX = 510

/**
 * 收集非 WebSocket 握手失败相关的 console/page 错误。
 *
 * 只放行浏览器对 /ws 的已知握手失败文案（同时包含 WebSocket connection to 与 /ws），
 * 其余任何 error 都视为失败，避免过宽过滤掩盖真实问题。
 */
function trackConsoleErrors(page: Page): string[] {
  const errors: string[] = []
  const isWsHandshakeFailure = (text: string): boolean =>
    text.includes('WebSocket connection to') && text.includes('/ws')
  page.on('console', (message) => {
    if (message.type() !== 'error') {
      return
    }
    const text = message.text()
    if (!isWsHandshakeFailure(text)) {
      errors.push(text)
    }
  })
  page.on('pageerror', (error) => {
    if (!isWsHandshakeFailure(error.message)) {
      errors.push(error.message)
    }
  })
  return errors
}

/** 打开页面并等待外壳挂载。 */
async function openApp(
  browser: Browser,
  width: number,
): Promise<{ page: Page; errors: string[]; close: () => Promise<void> }> {
  const context = await browser.newContext({ viewport: { width, height: 900 } })
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await page.waitForSelector('.app-header__inner')
  return { page, errors, close: () => context.close() }
}

/** 读取 body 的滚动锁状态。 */
function bodyOverflow(page: Page): Promise<string> {
  return page.evaluate(() => document.body.style.overflow)
}

/** 读取当前焦点元素的 href（无则返回 null）。 */
function focusedHref(page: Page): Promise<string | null> {
  return page.evaluate(() => document.activeElement?.getAttribute('href') ?? null)
}

/** `::after` 四个 inset 计算值（与实现断点规则一一对应，防注释/实现漂移）。 */
interface UpdateAfterInset {
  top: string
  right: string
  bottom: string
  left: string
}

/**
 * 按宽度返回当前实现预期的 `.brand__update::after` computed inset。
 *
 * 361–382px 图标上移并采用 30×24 垂直命中区（左扩 15px、上 6px、下 3px，下缘与标题
 * 行盒顶缘重叠 1px）；383–400px 收窄为 24×41；415–510px 紧凑区为 41×41 不对称外扩
 * （左 1px、右 25px）；511–525px 收窄为 25×41；其余宽度（含 320/360、390、414 与
 * ≥526px）使用基础 41×41（左不外扩、右扩 26px）。负的 `right`/`left` 绝对值即对应
 * 向外扩展量（如 `right:-26px` 向右扩 26px、`left:-15px` 向左扩 15px）。
 */
function expectedUpdateInset(width: number): UpdateAfterInset {
  if (width >= 361 && width <= 382) {
    return { top: '-6px', right: '0px', bottom: '-3px', left: '-15px' }
  }
  if (width >= 383 && width <= 400) {
    return { top: '-13px', right: '-8.5px', bottom: '-13px', left: '-0.5px' }
  }
  if (width >= 415 && width <= 510) {
    return { top: '-13px', right: '-25px', bottom: '-13px', left: '-1px' }
  }
  if (width >= 511 && width <= 525) {
    return { top: '-13px', right: '-10px', bottom: '-13px', left: '0px' }
  }
  return { top: '-13px', right: '-26px', bottom: '-13px', left: '0px' }
}

/**
 * `headerSpacing` 返回的几何测量结果（单位均为 CSS 像素，缺失更新提醒时相应字段为 null）。
 *
 * `textDisplay` 为 `.brand__text` 的 computed display，用于 ≤360px（品牌文字隐藏、
 * `.brand__name` 收缩为 0 宽）时显式断言隐藏而非校验无意义的标题间距。
 * `nameRight`/`themeLeft` 仅在 >360px 标题可见时具有几何意义，用于校验标题与主题
 * 切换间距；`nameScrollWidth`/`nameClientWidth` 判断标题是否被裁剪；`titleRowTop`
 * 为标题行盒顶缘；`updateHit*` 为按 `::after` computed inset 推导出的命中区边界/
 * 尺寸（`updateHitTop` 为命中区顶缘）；`updateRight`/`updateBottom` 为视觉盒边界；
 * `updateCenterX`/`updateCenterY` 为更新图标中心（供扩展命中区探测取点）；
 * `updateAfterInset` 保存原始 inset 字符串供断点断言。
 */
interface HeaderSpacing {
  nameRight: number
  themeLeft: number
  textDisplay: string
  nameScrollWidth: number
  nameClientWidth: number
  hasUpdate: boolean
  titleRowTop: number
  updateHitLeft: number | null
  updateHitTop: number | null
  updateHitRight: number | null
  updateHitWidth: number | null
  updateHitHeight: number | null
  updateHitBottom: number | null
  updateCenterX: number | null
  updateCenterY: number | null
  updateRight: number | null
  updateBottom: number | null
  updateAfterInset: UpdateAfterInset | null
}

/**
 * 读取品牌标题、主题切换与更新提醒的几何关系。
 *
 * 命中区边界按 `.brand__update::after` 的实际 computed inset 推导（负值向外扩展），
 * 同时返回计算后的 inset 字符串供断点断言，并返回 `.brand__text` 的 computed display
 * 供 ≤360px 显式断言品牌文字隐藏；用于验证更新提醒视觉盒与命中区不覆盖标题字形/
 * 主题切换、361–382 仅与标题行盒顶缘重叠 ≤1px 且触控目标 ≥24×24。
 */
async function headerSpacing(page: Page): Promise<HeaderSpacing> {
  return page.evaluate(() => {
    const name = document.querySelector('.brand__name') as HTMLElement
    const theme = document.querySelector('.theme-switch') as HTMLElement
    const text = document.querySelector('.brand__text') as HTMLElement
    const update = document.querySelector('.brand__update') as HTMLElement | null
    const titleRow = document.querySelector('.brand__title-row') as HTMLElement
    const nr = name.getBoundingClientRect()
    const tr = theme.getBoundingClientRect()
    const rowRect = titleRow.getBoundingClientRect()
    const ur = update?.getBoundingClientRect() ?? null
    let afterInset: { top: string; right: string; bottom: string; left: string } | null = null
    let hitLeft: number | null = null
    let hitTop: number | null = null
    let hitRight: number | null = null
    let hitWidth: number | null = null
    let hitHeight: number | null = null
    let hitBottom: number | null = null
    if (update && ur) {
      const after = getComputedStyle(update, '::after')
      afterInset = { top: after.top, right: after.right, bottom: after.bottom, left: after.left }
      const top = Number.parseFloat(after.top)
      const right = Number.parseFloat(after.right)
      const bottom = Number.parseFloat(after.bottom)
      const left = Number.parseFloat(after.left)
      // inset 为负表示向外扩展：left:-1px → 命中区左缘 = 视觉盒左缘 - 1px；
      // right:-25px → 命中区右缘 = 视觉盒右缘 + 25px。
      if ([top, right, bottom, left].every(Number.isFinite)) {
        hitLeft = ur.left + left
        hitTop = ur.top + top
        hitRight = ur.right - right
        hitWidth = hitRight - hitLeft
        hitBottom = ur.bottom - bottom
        hitHeight = hitBottom - hitTop
      }
    }
    return {
      nameRight: nr.right,
      themeLeft: tr.left,
      textDisplay: getComputedStyle(text).display,
      nameScrollWidth: name.scrollWidth,
      nameClientWidth: name.clientWidth,
      hasUpdate: !!ur,
      titleRowTop: rowRect.top,
      updateHitLeft: hitLeft,
      updateHitTop: hitTop,
      updateHitRight: hitRight,
      updateHitWidth: hitWidth,
      updateHitHeight: hitHeight,
      updateHitBottom: hitBottom,
      updateCenterX: ur ? ur.left + ur.width / 2 : null,
      updateCenterY: ur ? ur.top + ur.height / 2 : null,
      updateRight: ur ? ur.right : null,
      updateBottom: ur ? ur.bottom : null,
      updateAfterInset: afterInset,
    }
  })
}

/** 品牌标题文字命中探测点结果（右端/右下/右上/中心）。 */
interface TitleHitPoint {
  label: string
  isHome: boolean
  isUpdate: boolean
  hitClass: string
}

/**
 * 探测品牌标题文字关键点（右端中心、右下、右上、中心）与更新图标中心的命中目标。
 *
 * 仅用于 >360px（标题可见）宽度；标题文字上的点必须落在 `.brand__home`（首页链接）
 * 内且不得命中 `.brand__update`（含 361–382 上移图标产生的 1px 行盒顶缘重叠取舍）；
 * 更新图标中心必须命中 `.brand__update` 自身，保证提醒仍可点击。
 */
async function titleHitChecks(page: Page): Promise<{
  titlePoints: TitleHitPoint[]
  updateCenter: { isUpdate: boolean; isHome: boolean; hitClass: string }
}> {
  return page.evaluate(() => {
    const name = document.querySelector('.brand__name') as HTMLElement
    const update = document.querySelector('.brand__update') as HTMLElement
    const nr = name.getBoundingClientRect()
    const ur = update.getBoundingClientRect()
    const hitInfo = (x: number, y: number) => {
      const hit = document.elementFromPoint(x, y) as HTMLElement | null
      return {
        isHome: !!hit?.closest('.brand__home'),
        isUpdate: !!hit?.closest('.brand__update'),
        hitClass: hit ? String(hit.className) : '',
      }
    }
    const points: Array<[string, number, number]> = [
      ['right-center', nr.right - 2, nr.top + nr.height / 2],
      ['right-bottom', nr.right - 2, nr.bottom - 2],
      ['right-top', nr.right - 2, nr.top + 2],
      ['center', nr.left + nr.width / 2, nr.top + nr.height / 2],
    ]
    return {
      titlePoints: points.map(([label, x, y]) => ({
        label,
        ...hitInfo(x, y),
      })),
      updateCenter: hitInfo(ur.left + ur.width / 2, ur.top + ur.height / 2),
    }
  })
}

/**
 * 校验 ≤414 基线（存在更新提醒时仍保持 15px 标题 / 28px 主题选项）。
 *
 * 仅对窄屏宽度断言；调用方负责传入宽度。
 */
async function assertMobileBaseline(page: Page, width: number): Promise<void> {
  const baseline = await page.evaluate(() => {
    const name = document.querySelector('.brand__name') as HTMLElement
    const option = document.querySelector('.theme-switch__option') as HTMLElement
    return {
      nameFontSize: getComputedStyle(name).fontSize,
      optionHeight: option.getBoundingClientRect().height,
    }
  })
  expect(baseline.nameFontSize, `@${width} 品牌标题字号`).toBe('15px')
  expect(Math.round(baseline.optionHeight), `@${width} 主题选项高度`).toBe(28)
}

for (const width of WIDTHS) {
  test(`布局与可访问性 @${width}px`, async ({ browser }) => {
    const { page, errors, close } = await openApp(browser, width)

    // 无横向溢出。
    const layout = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }))
    expect(layout.scrollWidth).toBeLessThanOrEqual(layout.innerWidth + 1)

    // Header 单行（真实高度远小于折行后的 105px），且保持基线 65px（64px 最小高度 + 1px 底边框）。
    const header = await page.locator('.app-header').boundingBox()
    expect(header).not.toBeNull()
    expect(header!.height).toBeLessThan(90)
    expect(Math.abs(header!.height - 65)).toBeLessThanOrEqual(1)

    // ≤414 基线回归：品牌标题保持 15px、主题选项 28px 高，≤360 隐藏品牌文字。
    if (width <= 414) {
      const baseline = await page.evaluate(() => {
        const name = document.querySelector('.brand__name') as HTMLElement
        const option = document.querySelector('.theme-switch__option') as HTMLElement
        const text = document.querySelector('.brand__text') as HTMLElement
        return {
          nameFontSize: getComputedStyle(name).fontSize,
          optionHeight: option.getBoundingClientRect().height,
          textDisplay: getComputedStyle(text).display,
        }
      })
      expect(baseline.nameFontSize, '品牌标题字号').toBe('15px')
      expect(Math.round(baseline.optionHeight), '主题选项高度').toBe(28)
      if (width <= 360) {
        expect(baseline.textDisplay, '≤360 品牌文字隐藏').toBe('none')
      } else {
        expect(baseline.textDisplay, '>360 品牌文字显示').not.toBe('none')
      }
    }

    // 415–510px 防重叠：品牌标题右缘与主题切换至少保留 8px，不被裁剪；
    // 存在更新提醒时其视觉盒与 ::after 扩展命中区不得覆盖主题切换。
    if (width >= COMPACT_MIN && width <= COMPACT_MAX) {
      const spacing = await headerSpacing(page)
      expect(spacing.nameRight + 8, '品牌标题与主题切换间距').toBeLessThanOrEqual(
        spacing.themeLeft + 0.5,
      )
      expect(spacing.nameScrollWidth, '品牌标题不裁剪').toBeLessThanOrEqual(
        spacing.nameClientWidth + 1,
      )
    }

    // 测量变量与真实 Header 高度一致（headerHeightMismatch=false）。
    await expect
      .poll(() =>
        page.evaluate(() => {
          const headerElement = document.querySelector('.app-header') as HTMLElement
          const appElement = document.querySelector('.app') as HTMLElement
          const measured = Math.round(headerElement.getBoundingClientRect().height)
          const variable = Number.parseFloat(
            getComputedStyle(appElement).getPropertyValue('--cf-header-height-actual'),
          )
          return Math.abs(measured - variable) <= 1
        }),
      )
      .toBe(true)

    // 控制栏关键控件在视口内且文字不被裁剪。
    const controls = await page.evaluate(() =>
      ['.theme-switch', '.connection-badge'].map((selector) => {
        const element = document.querySelector(selector) as HTMLElement
        const rect = element.getBoundingClientRect()
        return {
          selector,
          left: rect.left,
          right: rect.right,
          clipped: element.scrollWidth > element.clientWidth + 1,
        }
      }),
    )
    for (const control of controls) {
      expect(control.left, control.selector).toBeGreaterThanOrEqual(0)
      expect(control.right, control.selector).toBeLessThanOrEqual(width + 1)
      expect(control.clipped, control.selector).toBe(false)
    }

    // 控制栏保持单行（各控件垂直中心对齐，未换行成两行）。
    const actionsWrapped = await page.evaluate(() => {
      const actions = document.querySelector('.app-header__actions') as HTMLElement
      const centers = Array.from(actions.children).map((child) => {
        const rect = child.getBoundingClientRect()
        return rect.top + rect.height / 2
      })
      return centers.length > 1 && Math.max(...centers) - Math.min(...centers) > 2
    })
    expect(actionsWrapped).toBe(false)

    const menu = page.locator('.app-header__menu')
    const nav = page.locator('.app-nav')
    const main = page.locator('.app-main')

    if (width > MOBILE_MAX) {
      await expect(menu).toBeHidden()
    } else {
      await expect(menu).toBeVisible()
      const menuBox = await menu.boundingBox()
      const brandBox = await page.locator('.brand').boundingBox()
      expect(menuBox!.x).toBeLessThan(brandBox!.x)

      // 关闭态：抽屉从可访问树与 Tab 顺序移除，正文可交互。
      await expect(nav).toHaveAttribute('inert', /.*/)
      await expect(nav).toHaveAttribute('aria-hidden', 'true')
      await expect(main).not.toHaveAttribute('inert', /.*/)
      expect(await bodyOverflow(page)).toBe('')

      await menu.click()
      await expect(nav).toHaveClass(/is-open/)
      await expect(nav).not.toHaveAttribute('inert', /.*/)

      // 打开态：正文 inert，body 滚动锁定。
      await expect(main).toHaveAttribute('inert', /.*/)
      await expect.poll(() => bodyOverflow(page)).toBe('hidden')

      // 抽屉与遮罩不得压住 Header 控制栏。
      const headerBottom = header!.y + header!.height
      const drawerBox = await nav.boundingBox()
      const scrimBox = await page.locator('.app-nav__scrim').boundingBox()
      expect(drawerBox!.y).toBeGreaterThanOrEqual(headerBottom - 1)
      expect(scrimBox!.y).toBeGreaterThanOrEqual(headerBottom - 1)

      // 控制栏控件中心命中自身或 Header，而非抽屉/遮罩。
      const hits = await page.evaluate(() => {
        const pick = (selector: string) => {
          const element = document.querySelector(selector) as HTMLElement
          const rect = element.getBoundingClientRect()
          const hit = document.elementFromPoint(
            rect.left + rect.width / 2,
            rect.top + rect.height / 2,
          ) as HTMLElement | null
          return {
            selector,
            inside: !!hit && (hit === element || element.contains(hit) || !!hit.closest('.app-header')),
          }
        }
        return [pick('.theme-switch'), pick('.connection-badge'), pick('.app-header__menu')]
      })
      for (const hit of hits) {
        expect(hit.inside, hit.selector).toBe(true)
      }

      // 打开后焦点进入首个导航链接。
      await expect
        .poll(() => page.evaluate(() => !!document.activeElement?.closest('.app-nav')))
        .toBe(true)

      // 关闭后焦点回到汉堡，抽屉重新 inert，正文与滚动锁恢复。
      await menu.click()
      await expect(nav).not.toHaveClass(/is-open/)
      await expect(nav).toHaveAttribute('inert', /.*/)
      await expect(main).not.toHaveAttribute('inert', /.*/)
      await expect
        .poll(() => page.evaluate(() => document.activeElement?.classList.contains('app-header__menu') ?? false))
        .toBe(true)
      await expect.poll(() => bodyOverflow(page)).toBe('')
    }

    // 暗色主题下再次确认无横向溢出与控件裁剪。
    await page.locator('.theme-switch__option').nth(2).click()
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    const darkLayout = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }))
    expect(darkLayout.scrollWidth).toBeLessThanOrEqual(darkLayout.innerWidth + 1)
    if (width >= COMPACT_MIN && width <= COMPACT_MAX) {
      const darkSpacing = await headerSpacing(page)
      expect(darkSpacing.nameRight + 8, '暗色品牌标题与主题切换间距').toBeLessThanOrEqual(
        darkSpacing.themeLeft + 0.5,
      )
    }

    // 暗色下重开抽屉，确认仍不压 Header 且关闭后恢复 inert。
    if (width <= MOBILE_MAX) {
      await menu.click()
      await expect(nav).toHaveClass(/is-open/)
      const darkHeader = await page.locator('.app-header').boundingBox()
      const darkDrawer = await nav.boundingBox()
      expect(darkDrawer!.y).toBeGreaterThanOrEqual(darkHeader!.y + darkHeader!.height - 1)
      await menu.click()
      await expect(nav).toHaveAttribute('inert', /.*/)
    }

    // 仅忽略 /ws 握手失败，其余 console 错误视为失败。
    expect(errors).toEqual([])
    await close()
  })
}

test('抽屉键盘：Esc 关闭、焦点圈闭与滚动锁 @390px', async ({ browser }) => {
  const { page, errors, close } = await openApp(browser, 390)
  const menu = page.locator('.app-header__menu')
  const nav = page.locator('.app-nav')
  const main = page.locator('.app-main')

  await menu.click()
  await expect(nav).toHaveClass(/is-open/)
  await expect(main).toHaveAttribute('inert', /.*/)
  await expect.poll(() => bodyOverflow(page)).toBe('hidden')

  // 打开后焦点落在首个导航链接。
  await expect.poll(() => focusedHref(page)).toBe('/')

  // 首个元素 Shift+Tab → 最后一个；最后一个 Tab → 首个。
  await page.keyboard.press('Shift+Tab')
  await expect.poll(() => focusedHref(page)).toBe('/logs')
  await page.keyboard.press('Tab')
  await expect.poll(() => focusedHref(page)).toBe('/')

  // Esc 关闭并归还焦点到汉堡，正文与滚动锁恢复。
  await page.keyboard.press('Escape')
  await expect(nav).not.toHaveClass(/is-open/)
  await expect
    .poll(() => page.evaluate(() => document.activeElement?.classList.contains('app-header__menu') ?? false))
    .toBe(true)
  await expect(main).not.toHaveAttribute('inert', /.*/)
  await expect.poll(() => bodyOverflow(page)).toBe('')

  expect(errors).toEqual([])
  await close()
})

test('徽标对比度满足 WCAG AA（light/dark）', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1024, height: 900 } })
  const page = await context.newPage()
  await page.goto('/')
  await page.waitForSelector('.ui-badge')

  for (const theme of ['light', 'dark'] as const) {
    await page.evaluate((next) => {
      document.documentElement.dataset.theme = next
    }, theme)

    const results = await page.evaluate(() => {
      const tones = ['neutral', 'success', 'warning', 'danger', 'info']
      type Rgba = [number, number, number, number]

      const parse = (value: string): Rgba => {
        const match = value.match(/rgba?\(([^)]+)\)/)
        if (!match) {
          throw new Error(`无法解析颜色: ${value}`)
        }
        const parts = match[1].split(',').map((part) => Number.parseFloat(part.trim()))
        return [parts[0], parts[1], parts[2], parts.length > 3 ? parts[3] : 1]
      }
      const luminance = ([r, g, b]: [number, number, number]): number => {
        const channel = (value: number): number => {
          const scaled = value / 255
          return scaled <= 0.03928 ? scaled / 12.92 : Math.pow((scaled + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
      }
      const contrast = (left: [number, number, number], right: [number, number, number]): number => {
        const high = Math.max(luminance(left), luminance(right))
        const low = Math.min(luminance(left), luminance(right))
        return (high + 0.05) / (low + 0.05)
      }

      // 读取当前主题的表面色，用于合成半透明徽标背景。
      const surfaceProbe = document.createElement('div')
      surfaceProbe.style.background = 'var(--cf-surface)'
      document.body.appendChild(surfaceProbe)
      const surface = parse(getComputedStyle(surfaceProbe).backgroundColor)
      surfaceProbe.remove()

      const template = document.querySelector('.ui-badge') as HTMLElement
      const measured = tones.map((tone) => {
        const probe = template.cloneNode(true) as HTMLElement
        probe.className = `ui-badge ui-badge--${tone}`
        probe.textContent = '示例'
        document.body.appendChild(probe)
        const style = getComputedStyle(probe)
        const foregroundText = style.color
        const backgroundText = style.backgroundColor
        const foreground = parse(foregroundText)
        const background = parse(backgroundText)
        const alpha = background[3]
        const composited: [number, number, number] = [
          Math.round(background[0] * alpha + surface[0] * (1 - alpha)),
          Math.round(background[1] * alpha + surface[1] * (1 - alpha)),
          Math.round(background[2] * alpha + surface[2] * (1 - alpha)),
        ]
        const ratio = contrast([foreground[0], foreground[1], foreground[2]], composited)
        probe.remove()
        return {
          tone,
          ratio,
          foreground: foregroundText,
          background: backgroundText,
        }
      })
      // 控件边框令牌：对 surface 的对比度需满足 WCAG 1.4.11（≥3:1）。
      const borderProbe = document.createElement('div')
      borderProbe.style.background = 'var(--cf-surface)'
      borderProbe.style.border = '1px solid var(--cf-border-control)'
      document.body.appendChild(borderProbe)
      const borderStyle = getComputedStyle(borderProbe)
      const borderColorText = borderStyle.borderTopColor
      const borderSurfaceText = borderStyle.backgroundColor
      borderProbe.remove()
      const borderColor = parse(borderColorText)
      const borderSurface = parse(borderSurfaceText)

      return {
        badges: measured,
        border: {
          ratio: contrast(
            [borderColor[0], borderColor[1], borderColor[2]],
            [borderSurface[0], borderSurface[1], borderSurface[2]],
          ),
          color: borderColorText,
          surface: borderSurfaceText,
        },
      }
    })

    for (const result of results.badges) {
      // 输出实测值便于审计留档。
      console.log(
        `[contrast] theme=${theme} tone=${result.tone} ratio=${result.ratio.toFixed(2)} ` +
          `fg=${result.foreground} bg=${result.background}`,
      )
      expect(result.ratio, `${theme}/${result.tone}`).toBeGreaterThanOrEqual(4.5)
    }

    console.log(
      `[contrast] theme=${theme} control-border ratio=${results.border.ratio.toFixed(2)} ` +
        `color=${results.border.color} surface=${results.border.surface}`,
    )
    expect(results.border.ratio, `${theme}/control-border`).toBeGreaterThanOrEqual(3)
  }

  await context.close()
})

test('导航前进/后退保持路由状态 @1280px', async ({ browser }) => {
  const { page, errors, close } = await openApp(browser, 1280)

  await page.locator('.app-nav__link', { hasText: '非标优选' }).click()
  await expect(page).toHaveURL(/\/nsb$/)
  await expect(page.locator('.app-nav__link.router-link-exact-active')).toContainText('非标优选')

  await page.goBack()
  await expect(page).toHaveURL(/\/$/)
  await expect(page.locator('.app-nav__link.router-link-exact-active')).toContainText('官方优选')

  await page.goForward()
  await expect(page).toHaveURL(/\/nsb$/)
  await expect(page.locator('.app-nav__link.router-link-exact-active')).toContainText('非标优选')

  expect(errors).toEqual([])
  await close()
})

test('连接徽标可访问性且点击强制重连 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  // 包装 WebSocket 统计实例数，用于断言点击徽标确实发起了新连接。
  await context.addInitScript(() => {
    const Original = window.WebSocket
    let count = 0
    const factory = function (url: string, protocols?: string | string[]) {
      count += 1
      return new Original(url, protocols)
    } as unknown as typeof WebSocket
    factory.prototype = Original.prototype
    Object.defineProperty(window, 'WebSocket', { value: factory, configurable: true })
    ;(window as unknown as { __wsCreated: () => number }).__wsCreated = () => count
  })

  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  // 用固定时间安装并立即暂停，再导航；避免导航后读取 Date.now 与 pauseAt 之间
  // 时钟继续前进，导致暂停目标落在过去（Cannot fast-forward to the past）。
  // 暂停后 setTimeout 自动重连不会触发，点击行为可确定性断言恰好 +1。
  const frozen = new Date('2026-01-01T00:00:00.000Z')
  await page.clock.install({ time: frozen })
  await page.clock.pauseAt(frozen.getTime())
  await page.goto('/')
  await page.waitForSelector('.app-header__inner')

  const badgeButton = page.locator('.connection-badge')
  const badge = badgeButton.locator('.ui-badge')
  await expect(badgeButton).toBeVisible()
  await expect(badge).toHaveAttribute('role', 'status')
  await expect(badge).toHaveAttribute('aria-live', 'polite')
  await expect(badge).toContainText(/已连接|连接中|重连中|未连接/)

  const countCreated = (): Promise<number> =>
    page.evaluate(() => (window as unknown as { __wsCreated: () => number }).__wsCreated())
  await expect.poll(countCreated).toBeGreaterThanOrEqual(1)

  const before = await countCreated()
  await badgeButton.click()
  const after = await countCreated()
  // 定时器已冻结：点击同步触发 disconnect→connect，恰好新建一个 socket。
  expect(after).toBe(before + 1)
  await expect(badge).toContainText(/连接中|重连中/)

  expect(errors).toEqual([])
  await context.close()
})

test('OPEN 态徽标点击强制重连恰好 +1 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  // 假 WebSocket 自动 open，使徽标进入“已连接”后验证点击仍强制重连。
  await context.addInitScript(() => {
    let count = 0
    class FakeSocket {
      readyState = 0
      private listeners = new Map<string, Set<(event: unknown) => void>>()

      constructor() {
        count += 1
        queueMicrotask(() => {
          this.readyState = 1
          this.emit('open', {})
        })
      }

      addEventListener(type: string, handler: (event: unknown) => void): void {
        let set = this.listeners.get(type)
        if (!set) {
          set = new Set()
          this.listeners.set(type, set)
        }
        set.add(handler)
      }

      removeEventListener(type: string, handler: (event: unknown) => void): void {
        this.listeners.get(type)?.delete(handler)
      }

      send(): void {}

      close(): void {
        this.readyState = 3
        this.emit('close', {})
      }

      private emit(type: string, event: unknown): void {
        for (const handler of Array.from(this.listeners.get(type) ?? [])) {
          handler(event)
        }
      }
    }

    Object.defineProperty(window, 'WebSocket', { value: FakeSocket, configurable: true })
    ;(window as unknown as { __wsCreated: () => number }).__wsCreated = () => count
  })

  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await page.waitForSelector('.app-header__inner')

  const badge = page.locator('.connection-badge')
  await expect(badge.locator('.ui-badge')).toContainText('已连接')

  // 假 socket 始终保持 open、不会触发自动重连定时器；旧 socket 关闭前已摘除监听，
  // 因此无需时钟冻结即可断言点击同步新建恰好 1 个 socket（避免引入 clock 竞态）。
  const before = await page.evaluate(
    () => (window as unknown as { __wsCreated: () => number }).__wsCreated(),
  )
  await badge.click()
  const after = await page.evaluate(
    () => (window as unknown as { __wsCreated: () => number }).__wsCreated(),
  )
  expect(after).toBe(before + 1)
  await expect(badge.locator('.ui-badge')).toContainText('已连接')

  expect(errors).toEqual([])
  await context.close()
})

/**
 * 断言更新提醒几何约束（不含标题点击命中探测）。
 *
 * width 传入实际视口宽度，theme 用于失败消息定位明暗轮次。≤360px 品牌文字隐藏、
 * `.brand__name` 收缩为 0 宽，故标题↔主题间距断言无语义，改为显式断言文字隐藏；
 * >360px 标题可见，361–382px 断言标题右缘严格位于主题切换左侧（正间距），
 * >382px 断言标题与主题切换至少保留 8px 间距。361–382px 下图标上移，命中区允许与
 * 标题行盒顶缘重叠 ≤1px，但视觉盒不得覆盖标题行盒；>382px（标题可见）命中区左缘
 * 位于标题右缘外；≤360px 品牌文字隐藏，断言命中区左缘不出视口。所有宽度均断言
 * 更新提醒存在并校验命中区/视觉盒/触控尺寸几何。
 */
function assertUpdateGeometry(
  spacing: HeaderSpacing,
  width: number,
  theme: 'light' | 'dark',
): void {
  const tag = `@${width}px/${theme}`
  expect(spacing.hasUpdate, `${tag} 更新提醒存在`).toBe(true)
  if (width <= 360) {
    // ≤360px 品牌文字被 CSS 隐藏（nameRight=0 使间距断言平凡成立），显式校验文字隐藏；
    // 更新提醒存在与命中区/视觉盒/触控几何由下方统一断言覆盖。
    expect(spacing.textDisplay, `${tag} 品牌文字隐藏`).toBe('none')
  } else if (width <= 382) {
    // 361–382px 属 ≤414px 既有基线（非本次引入，设计文档仅对 415–510px 声明 ≥8px）；
    // 实测 361px 最小间距约 3.59px。此处仅断言标题右缘严格位于主题切换左侧
    // （正间距），避免依赖易变阈值，同时覆盖标题右缘不侵入主题切换的几何约束。
    expect(spacing.textDisplay, `${tag} 品牌文字显示`).not.toBe('none')
    expect(
      spacing.nameRight,
      `${tag} 品牌标题右缘应位于主题切换左侧`,
    ).toBeLessThan(spacing.themeLeft)
  } else {
    // >382px（含桌面与 383+ 移动端）标题与主题切换至少保留 8px 间距。
    expect(spacing.textDisplay, `${tag} 品牌文字显示`).not.toBe('none')
    expect(spacing.nameRight + 8, `${tag} 品牌标题与主题切换间距`).toBeLessThanOrEqual(
      spacing.themeLeft + 0.5,
    )
  }
  expect(spacing.updateHitRight, `${tag} 更新提醒命中区右缘`).not.toBeNull()
  expect(spacing.updateHitLeft, `${tag} 更新提醒命中区左缘`).not.toBeNull()
  expect(spacing.updateHitTop, `${tag} 更新提醒命中区顶缘`).not.toBeNull()
  expect(spacing.updateHitWidth, `${tag} 更新提醒命中区宽度`).not.toBeNull()
  expect(spacing.updateHitHeight, `${tag} 更新提醒命中区高度`).not.toBeNull()
  expect(spacing.updateHitBottom, `${tag} 更新提醒命中区下缘`).not.toBeNull()
  expect(spacing.updateCenterX, `${tag} 更新提醒图标中心 x`).not.toBeNull()
  expect(spacing.updateCenterY, `${tag} 更新提醒图标中心 y`).not.toBeNull()
  expect(spacing.updateRight, `${tag} 更新提醒视觉盒右缘`).not.toBeNull()
  expect(spacing.updateBottom, `${tag} 更新提醒视觉盒下缘`).not.toBeNull()
  // 视觉盒不覆盖主题切换，且命中区与主题切换严格正间距（≥1px）。
  expect(spacing.updateRight!, `${tag} 更新提醒视觉盒`).toBeLessThanOrEqual(
    spacing.themeLeft - 0.5,
  )
  expect(
    spacing.themeLeft - spacing.updateHitRight!,
    `${tag} 更新提醒命中区与主题切换正间距`,
  ).toBeGreaterThanOrEqual(1)
  // 触控目标 ≥24×24；命中区顶缘不得超出视口上缘（361–382px 顶部贴齐 y=0）。
  expect(spacing.updateHitWidth!, `${tag} 更新提醒触控宽度`).toBeGreaterThanOrEqual(24)
  expect(spacing.updateHitHeight!, `${tag} 更新提醒触控高度`).toBeGreaterThanOrEqual(24)
  expect(spacing.updateHitTop!, `${tag} 更新提醒命中区顶缘不出视口`).toBeGreaterThanOrEqual(
    -0.5,
  )
  if (width >= 361 && width <= 382) {
    // 图标视觉盒位于标题行上方；命中区受视口上缘限制，仅允许与标题行盒顶缘重叠 ≤1px。
    const overlap = spacing.updateHitBottom! - spacing.titleRowTop
    expect(overlap, `${tag} 命中区与标题行盒顶部重叠 ≤1px`).toBeLessThanOrEqual(1)
    expect(spacing.updateBottom!, `${tag} 视觉盒不覆盖标题行盒`).toBeLessThanOrEqual(
      spacing.titleRowTop + 0.5,
    )
  } else if (width > 382) {
    // >382px（标题可见）命中区左缘位于标题右缘外，不覆盖标题文字区域。
    expect(spacing.updateHitLeft!, `${tag} 命中区左缘应位于标题右缘外`).toBeGreaterThan(
      spacing.nameRight,
    )
  } else {
    // ≤360px 品牌文字隐藏（nameRight=0 使标题右缘比较平凡成立），改为断言命中区
    // 左缘不出视口；更新提醒存在、与主题切换正间距、视觉盒与触控尺寸断言仍保留。
    expect(spacing.updateHitLeft!, `${tag} 更新提醒命中区左缘不出视口`).toBeGreaterThanOrEqual(0)
  }
  // ::after computed inset 与实现断点一致，防止注释/实现漂移。
  expect(spacing.updateAfterInset, `${tag} ::after inset`).toEqual(expectedUpdateInset(width))
}

/**
 * 探测更新提醒扩展命中区（视觉盒之外的 `::after` 区域）的真实 hit-test。
 *
 * 在命中区右缘内侧取 `(hitRight - 1, 图标中心 y)`；361–382px 因右缘 `right:0`
 * 与视觉盒右缘重合，额外在命中区水平中心取 `(hitCenterX, hitBottom - 1)` 验证下缘
 * 垂直扩展命中（`::after` 带 50% 圆角且左右不对称，需取命中区中心而非图标中心才能
 * 落在椭圆内），该点位于标题行盒顶缘、避开标题字形；同时取命中区左缘内侧
 * `(hitLeft + 1, 图标中心 y)` 验证左侧 15px 扩展区命中，该点位于视觉盒左侧外部且
 * 处在椭圆水平中轴上，不与标题文字冲突。左右缘与下缘扩展区均应命中 `.brand__update`。
 */
async function assertUpdateExpandedHits(
  page: Page,
  spacing: HeaderSpacing,
  width: number,
  theme: 'light' | 'dark',
): Promise<void> {
  const points: Array<{ label: string; x: number; y: number }> = [
    { label: '右缘扩展', x: spacing.updateHitRight! - 1, y: spacing.updateCenterY! },
  ]
  if (width >= 361 && width <= 382) {
    points.push({
      label: '下缘扩展',
      x: spacing.updateHitLeft! + spacing.updateHitWidth! / 2,
      y: spacing.updateHitBottom! - 1,
    })
    points.push({
      label: '左缘扩展',
      x: spacing.updateHitLeft! + 1,
      y: spacing.updateCenterY!,
    })
  }
  const hits = await page.evaluate((probes) => {
    const hitInfo = (x: number, y: number) => {
      const hit = document.elementFromPoint(x, y) as HTMLElement | null
      return {
        isUpdate: !!hit?.closest('.brand__update'),
        hitClass: hit ? String(hit.className) : '',
      }
    }
    return probes.map((probe) => ({ label: probe.label, ...hitInfo(probe.x, probe.y) }))
  }, points)
  for (const hit of hits) {
    expect(hit.isUpdate, `@${width}px/${theme} 更新提醒${hit.label}命中 (${hit.hitClass})`).toBe(
      true,
    )
  }
}

/**
 * 断言品牌标题四个关键点命中首页链接且不命中更新提醒，刷新图标中心命中自身。
 *
 * 仅用于标题可见（>360px）宽度；失败消息带宽度与明暗主题。
 */
async function assertTitleHits(page: Page, width: number, theme: 'light' | 'dark'): Promise<void> {
  const hits = await titleHitChecks(page)
  for (const point of hits.titlePoints) {
    expect(point.isHome, `@${width}px/${theme} 标题 ${point.label} 应命中首页链接`).toBe(true)
    expect(point.isUpdate, `@${width}px/${theme} 标题 ${point.label} 不应命中更新提醒`).toBe(
      false,
    )
  }
  expect(hits.updateCenter.isUpdate, `@${width}px/${theme} 更新提醒中心应命中自身`).toBe(true)
}

for (const width of UPDATE_WIDTHS) {
  test(`更新提醒 Header 防重叠与命中 @${width}px`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    await installOfficialBackend(context, {
      versionCheck: {
        current: 'v1.0.0',
        latest: 'v1.1.0',
        hasUpdate: true,
        url: 'https://example.invalid/releases',
      },
    })
    const page = await context.newPage()
    const errors = trackConsoleErrors(page)
    await page.goto('/')
    await page.waitForSelector('.app-header__inner')
    await expect(page.locator('.brand__update')).toBeVisible()

    // ≤360 隐藏品牌文字但不隐藏升级提醒；该区间跳过标题文字点击探测。
    if (width <= 360) {
      const textDisplay = await page.evaluate(
        () => getComputedStyle(document.querySelector('.brand__text') as HTMLElement).display,
      )
      expect(textDisplay, `@${width}px 品牌文字隐藏`).toBe('none')
    }

    for (const theme of ['light', 'dark'] as const) {
      await page.locator('.theme-switch__option').nth(theme === 'light' ? 0 : 2).click()
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
      if (width <= 414) {
        await assertMobileBaseline(page, width)
      }
      const spacing = await headerSpacing(page)
      assertUpdateGeometry(spacing, width, theme)
      await assertUpdateExpandedHits(page, spacing, width, theme)
      if (width > 360) {
        await assertTitleHits(page, width, theme)
      }
      const layout = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }))
      expect(layout.scrollWidth, `@${width}px/${theme} 无横向溢出`).toBeLessThanOrEqual(
        layout.innerWidth + 1,
      )
      const header = await page.locator('.app-header').boundingBox()
      expect(header, `@${width}px/${theme} Header 存在`).not.toBeNull()
      expect(Math.abs(header!.height - 65), `@${width}px/${theme} Header 65px`).toBeLessThanOrEqual(
        1,
      )
    }

    expect(errors).toEqual([])
    await context.close()
  })
}
