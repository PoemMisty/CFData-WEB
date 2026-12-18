import { expect, test, type BrowserContext, type Locator, type Page } from '@playwright/test'
import {
  emitNsb,
  installNsbBackend,
  readNsbFlags,
  type NsbBackendOptions,
  type NsbFrame,
} from './support/fakeNsbWs'
import { expandAdvanced } from './support/fakeWs'
import { openResultDock } from './support/dock'
import { expectFieldResetAligned, logFieldAlignment } from './support/alignment'

/** 需要审计的非标页宽度。 */
const WIDTHS = [320, 390, 768, 1280] as const

/** 非标页下行快照夹具。 */
function taskSnapshot(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    label: '非标优选',
    mode: 'nsb',
    phase: '扫描中',
    message: '正在扫描',
    current: 1,
    total: 10,
    percent: 30,
    resultCount: 0,
    speedCount: 0,
    scanTotal: 10,
    scanSuccess: 0,
    scanFailed: 0,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: 0,
    running: true,
    startedAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:01Z',
    ...overrides,
  }
}

/** 非标结果负载。 */
function nsbResult(part: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    result: {
      ip: '1.1.1.1',
      port: '443',
      tls: 'true',
      latency: '10ms',
      speed: '',
      ...part,
    },
  }
}

/** 测速结果负载。 */
function testResult(ip: string, port: number, speed = ''): Record<string, unknown> {
  return {
    result: {
      ip,
      port,
      dc: 'HKG',
      dcCountry: 'HK',
      region: 'HK',
      city: 'HK',
      minLatency: '10ms',
      maxLatency: '10ms',
      avgLatency: '10ms',
      lossRate: 0,
      speed,
    },
  }
}

/** 收集非 WebSocket 握手失败相关的 console/page 错误。 */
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

/** 新建上下文、注入假后端并打开非标页。 */
async function openNsb(
  context: BrowserContext,
  options: NsbBackendOptions = {},
): Promise<{ page: Page; errors: string[] }> {
  await installNsbBackend(context, options)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/nsb')
  // 首屏构建与假后端初始化受并发/E2E 构建负载影响，保守放宽等待但断言不变。
  await expect(page.locator('.nsb-controls')).toBeVisible({ timeout: 15_000 })
  return { page, errors }
}

/** 读取某类最近上行帧。 */
async function lastFrame(page: Page, type: NsbFrame['type']): Promise<NsbFrame | undefined> {
  const flags = await readNsbFlags(page)
  return [...flags.sent].reverse().find((frame) => frame.type === type)
}

/**
 * 浏览器内采样按钮 loading 圆环的实际 DOM 映射与对比度。
 *
 * 以当前正在 loading 的主按钮为源克隆出 danger/secondary/ghost 变体（保留 Vue
 * scoped 属性，真实命中样式规则），并额外采样独立 UiSpinner 与非 loading disabled
 * 按钮，避免只做令牌数学对比而漏掉样式映射缺失。
 */
function measureSpinnerContrasts() {
  type Rgba = [number, number, number, number]
  type Rgb = [number, number, number]
  type Sample = { opacity: number; arcContrast: number; trackContrast: number }
  const parse = (value: string): Rgba => {
    const match = value.match(/rgba?\(([^)]+)\)/)
    if (!match) throw new Error(`无法解析颜色: ${value}`)
    const parts = match[1].split(',').map((part) => Number.parseFloat(part.trim()))
    return [parts[0], parts[1], parts[2], parts.length > 3 ? parts[3] : 1]
  }
  const blend = (fg: Rgba, bg: Rgb): Rgb => [
    Math.round(fg[0] * fg[3] + bg[0] * (1 - fg[3])),
    Math.round(fg[1] * fg[3] + bg[1] * (1 - fg[3])),
    Math.round(fg[2] * fg[3] + bg[2] * (1 - fg[3])),
  ]
  const luminance = ([r, g, b]: Rgb): number => {
    const channel = (value: number): number => {
      const scaled = value / 255
      return scaled <= 0.03928 ? scaled / 12.92 : Math.pow((scaled + 0.055) / 1.055, 2.4)
    }
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
  }
  const contrast = (fg: Rgba, bg: Rgb): number => {
    const front = luminance(blend(fg, bg))
    const back = luminance(bg)
    return (Math.max(front, back) + 0.05) / (Math.min(front, back) + 0.05)
  }
  const source = document.querySelector('.nsb__start') as HTMLButtonElement
  const pageBg = blend(parse(getComputedStyle(document.body).backgroundColor), [0, 0, 0])
  const measureCircle = (circle: HTMLElement, background: Rgb, opacity: number): Sample => {
    const style = getComputedStyle(circle)
    return {
      opacity,
      arcContrast: contrast(parse(style.borderTopColor), background),
      trackContrast: contrast(parse(style.borderRightColor), background),
    }
  }
  const measureButton = (button: HTMLElement): Sample => {
    const style = getComputedStyle(button)
    const circle = button.querySelector('.ui-spinner__circle') as HTMLElement
    return measureCircle(
      circle,
      blend(parse(style.backgroundColor), pageBg),
      Number.parseFloat(style.opacity),
    )
  }
  const samples: Record<string, Sample> = {}
  for (const variant of ['primary', 'danger', 'secondary', 'ghost'] as const) {
    let element = source
    if (variant !== 'primary') {
      element = source.cloneNode(true) as HTMLButtonElement
      element.classList.remove('ui-button--primary', 'nsb__start')
      element.classList.add(`ui-button--${variant}`)
      document.body.appendChild(element)
    }
    samples[variant] = measureButton(element)
    if (element !== source) element.remove()
  }
  const spinner = source.querySelector('.ui-spinner')!.cloneNode(true) as HTMLElement
  spinner.classList.remove('ui-button__spinner')
  document.body.appendChild(spinner)
  samples['default'] = measureCircle(
    spinner.querySelector('.ui-spinner__circle') as HTMLElement,
    pageBg,
    1,
  )
  spinner.remove()
  const disabledClone = source.cloneNode(true) as HTMLButtonElement
  disabledClone.classList.remove('ui-button--loading', 'nsb__start')
  disabledClone.querySelector('.ui-spinner')?.remove()
  document.body.appendChild(disabledClone)
  const disabled = {
    opacity: Number.parseFloat(getComputedStyle(disabledClone).opacity),
    spinnerCount: disabledClone.querySelectorAll('.ui-spinner').length,
  }
  disabledClone.remove()
  return { samples, disabled }
}

/**
 * 等待主题切换触发的有限时长 CSS 过渡/动画全部结束。
 *
 * 仅设置 `data-theme` 后立刻采样会读到旧主题的 background 过渡中间值（例如
 * light 的按钮背景搭配 dark 的圆环前景），导致轮询首采样误判通过。这里先强制
 * 样式/布局刷新并等待一帧，让有限过渡完成注册，再等待所有 `endTime` 有限的
 * `getAnimations()` 结束；无限旋转的 loading 圆环（`endTime=Infinity`）显式排除，
 * 避免永远等待。最后再等一帧，确保最终颜色已提交到合成样式。
 *
 * @param page 正在采样主题颜色的页面。
 */
async function waitForThemeTransitions(page: Page): Promise<void> {
  await page.evaluate(async () => {
    const nextFrame = (): Promise<void> =>
      new Promise((resolve) => requestAnimationFrame(() => resolve()))
    void document.documentElement.offsetWidth
    await nextFrame()
    for (let round = 0; round < 4; round += 1) {
      const finiteAnimations = document.getAnimations().filter((animation) => {
        const endTime = animation.effect?.getComputedTiming().endTime
        return typeof endTime === 'number' && Number.isFinite(endTime)
      })
      if (finiteAnimations.length === 0) {
        break
      }
      await Promise.all(
        finiteAnimations.map((animation) =>
          animation.finished.then(
            () => undefined,
            () => undefined,
          ),
        ),
      )
    }
    await nextFrame()
  })
}

test('config/init 回显非标默认值 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  // 必要项常驻可见（输入方式、网络 URL、TLS），高级设置默认收起。
  await expect(page.getByLabel('输入方式')).toBeVisible()
  await expect(page.getByLabel('网络 URL')).toBeVisible()
  await expect(page.getByRole('switch', { name: '启用 TLS' })).toBeVisible()
  await expect(page.locator('[data-testid="advanced-settings"]')).not.toHaveAttribute('open')

  await expandAdvanced(page)
  await expect(page.getByLabel('缺省端口')).toHaveValue('0')
  await expect(page.getByLabel('扫描并发')).toHaveValue('100')
  await expect(page.getByLabel('延迟阈值 (ms)')).toHaveValue('0')
  await expect(page.getByLabel('结果上限', { exact: true })).toHaveValue('1000')
  await expect(page.getByLabel('测速阈值 (MB/s)')).toHaveValue('0.1')
  await expect(page.getByLabel('测速结果上限')).toHaveValue('5')
  await expect(page.getByLabel('测速并发')).toHaveValue('0')
  await expect(page.getByLabel('网络 URL')).toHaveValue('https://example.com/list.txt')
  await expect(page.getByRole('switch', { name: '启用 TLS' })).toHaveAttribute('aria-checked', 'true')
  await expect(page.getByRole('switch', { name: '精简表格' })).toHaveAttribute('aria-checked', 'true')

  const flags = await readNsbFlags(page)
  expect(flags.queryCount).toBeGreaterThanOrEqual(1)
  expect(errors).toEqual([])
  await context.close()
})

test('非标 TLS 双段滑动胶囊几何、滑块位移与文字对比度 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)
  // 关闭过渡，避免切换主题/状态后读取到中间位移或颜色。
  await page.addStyleTag({
    content: '*,*::before,*::after{transition:none!important;animation:none!important}',
  })

  const switchControl = page.getByRole('switch', { name: '启用 TLS' })
  const field = page.locator('.ui-switch-field').filter({ has: switchControl })

  /** 读取胶囊/滑块几何、位移、当前选中文案与文字对比度。 */
  const readMetrics = async (element: Locator) =>
    element.evaluate((root) => {
      const fieldEl = root as HTMLElement
      const theSwitch = fieldEl.querySelector<HTMLElement>('.ui-switch-field__switch')
      const thumb = fieldEl.querySelector<HTMLElement>('.ui-switch-field__thumb')
      const off = fieldEl.querySelector<HTMLElement>('.ui-switch-field__segment--off')
      const on = fieldEl.querySelector<HTMLElement>('.ui-switch-field__segment--on')
      if (!theSwitch || !thumb || !off || !on) {
        throw new Error('双段胶囊结构缺失')
      }
      const parseColor = (color: string): [number, number, number] => {
        const match = color.match(/rgba?\(([^)]+)\)/)
        if (!match) {
          throw new Error(`无法解析颜色: ${color}`)
        }
        const parts = match[1].split(',').map((part) => Number.parseFloat(part.trim()))
        return [parts[0], parts[1], parts[2]]
      }
      const luminance = (rgb: [number, number, number]): number => {
        const channel = (value: number): number => {
          const normalized = value / 255
          return normalized <= 0.03928
            ? normalized / 12.92
            : ((normalized + 0.055) / 1.055) ** 2.4
        }
        return 0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2])
      }
      const contrast = (foreground: string, background: string): number => {
        const left = luminance(parseColor(foreground))
        const right = luminance(parseColor(background))
        return (Math.max(left, right) + 0.05) / (Math.min(left, right) + 0.05)
      }
      const translateX = (transform: string): number => {
        if (!transform || transform === 'none') {
          return 0
        }
        const match = transform.match(/matrix\(([^)]+)\)/)
        return match ? Number.parseFloat(match[1].split(',')[4]) : 0
      }
      const switchRect = theSwitch.getBoundingClientRect()
      const thumbRect = thumb.getBoundingClientRect()
      const fieldRect = fieldEl.getBoundingClientRect()
      const switchStyle = getComputedStyle(theSwitch)
      const thumbStyle = getComputedStyle(thumb)
      const active = fieldEl.querySelector<HTMLElement>('.ui-switch-field__segment.is-active')
      const inactive = active === off ? on : off
      return {
        switchHeight: switchRect.height,
        switchWidth: switchRect.width,
        fieldWidth: fieldRect.width,
        segmentWidth: off.getBoundingClientRect().width,
        thumbWidth: thumbRect.width,
        thumbLeft: thumbRect.left - switchRect.left,
        thumbTranslate: translateX(thumbStyle.transform),
        ariaChecked: theSwitch.getAttribute('aria-checked'),
        activeText: active?.textContent?.trim() ?? '',
        inactiveText: inactive.textContent?.trim() ?? '',
        // 选中文字压在滑块上，未选中文字落在胶囊底上，分别校验可读性。
        activeContrast: contrast(getComputedStyle(active ?? off).color, thumbStyle.backgroundColor),
        inactiveContrast: contrast(getComputedStyle(inactive).color, switchStyle.backgroundColor),
      }
    })

  for (const theme of ['light', 'dark'] as const) {
    await page.evaluate((next) => {
      document.documentElement.dataset.theme = next
    }, theme)

    // 初始 ON：胶囊约 32px 高、约 126px 宽且不撑满整行；滑块右移约半宽。
    await expect(switchControl).toHaveAttribute('aria-checked', 'true')
    const onMetrics = await readMetrics(field)
    expect(onMetrics.switchHeight, `${theme} 胶囊高度`).toBeGreaterThanOrEqual(30)
    expect(onMetrics.switchHeight, `${theme} 胶囊高度`).toBeLessThanOrEqual(34)
    expect(onMetrics.switchWidth, `${theme} 胶囊宽度`).toBeGreaterThanOrEqual(118)
    expect(onMetrics.switchWidth, `${theme} 胶囊宽度`).toBeLessThanOrEqual(152)
    expect(onMetrics.switchWidth, `${theme} 不撑满整行`).toBeLessThan(onMetrics.fieldWidth - 20)
    expect(onMetrics.segmentWidth, `${theme} 分段宽度`).toBeGreaterThanOrEqual(56)
    expect(onMetrics.segmentWidth, `${theme} 分段宽度`).toBeLessThanOrEqual(64)
    expect(onMetrics.activeText).toBe('开启')
    expect(onMetrics.thumbTranslate, `${theme} ON 位移`).toBeGreaterThanOrEqual(
      onMetrics.switchWidth / 2 - 4,
    )
    expect(
      Math.abs(onMetrics.thumbLeft - onMetrics.switchWidth / 2),
      `${theme} ON 滑块居右`,
    ).toBeLessThanOrEqual(3)
    expect(onMetrics.activeContrast, `${theme} 选中文字对比度`).toBeGreaterThanOrEqual(4.5)
    expect(onMetrics.inactiveContrast, `${theme} 未选中文字对比度`).toBeGreaterThanOrEqual(4.5)

    // ON → OFF：aria 与高亮文案同步，滑块回到起点。
    await switchControl.click()
    await expect(switchControl).toHaveAttribute('aria-checked', 'false')
    const offMetrics = await readMetrics(field)
    expect(offMetrics.ariaChecked).toBe('false')
    expect(offMetrics.activeText).toBe('关闭')
    expect(offMetrics.thumbTranslate, `${theme} OFF 位移`).toBe(0)
    expect(offMetrics.thumbLeft, `${theme} OFF 滑块居左`).toBeLessThanOrEqual(3)
    expect(offMetrics.activeContrast, `${theme} 选中文字对比度`).toBeGreaterThanOrEqual(4.5)
    expect(offMetrics.inactiveContrast, `${theme} 未选中文字对比度`).toBeGreaterThanOrEqual(4.5)

    // OFF → ON：恢复初始状态，供下一轮主题复用。
    await switchControl.click()
    await expect(switchControl).toHaveAttribute('aria-checked', 'true')
  }

  expect(errors).toEqual([])
  await context.close()
})

test('任务运行中开关禁用：点击“启用 TLS”字段名不改变 aria-checked @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  const switchControl = page.getByRole('switch', { name: '启用 TLS' })
  const field = page.locator('.ui-switch-field').filter({ has: switchControl })
  await expect(switchControl).toHaveAttribute('aria-checked', 'true')

  // 先制造高级字段校验错误：结果上限为 0 时点击开始扫描，错误落位并展示。
  await expandAdvanced(page)
  const resultLimit = page.getByLabel('结果上限', { exact: true })
  await resultLimit.fill('0')
  await page.locator('.nsb__start').click()
  const resultLimitError = page.locator(
    '[data-path="nsb.resultLimit"] .ui-input__message--error',
  )
  await expect(resultLimitError).toHaveText('结果上限必须为正整数')

  // 注入运行中的 task/snapshot，使非标控件整体禁用。
  await emitNsb(page, 'task/snapshot', {
    snapshot: taskSnapshot({ mode: 'nsb', running: true }),
  })
  await expect(switchControl).toBeDisabled()

  // 点击字段名必须被 disabled 拦截，不得绕过胶囊按钮改变状态，也不清空校验错误。
  await field.locator('.ui-switch-field__label').click()
  await expect(switchControl).toHaveAttribute('aria-checked', 'true')
  await expect(resultLimitError).toHaveText('结果上限必须为正整数')

  expect(errors).toEqual([])
  await context.close()
})

test('非法输入阻止 nsb/start 并聚焦错误字段，修正后可发送 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  const startCount = async (): Promise<number> => {
    const flags = await readNsbFlags(page)
    return flags.sent.filter((frame) => frame.type === 'nsb/start').length
  }
  const focusedPath = (): Promise<string | null> =>
    page.evaluate(
      () => document.activeElement?.closest('[data-path]')?.getAttribute('data-path') ?? null,
    )

  const url = page.getByLabel('网络 URL')
  await url.fill('')
  await page.locator('.nsb__start').click()
  expect(await startCount()).toBe(0)
  await expect(url).toHaveAttribute('aria-invalid', 'true')
  await expect(page.locator('.nsb-controls')).toContainText('请填写网络 URL')
  await expect.poll(focusedPath).toBe('nsb.sourceURL')

  await url.fill('https://example.com/list.txt')
  await expandAdvanced(page)
  await page.getByLabel('扫描并发').fill('')
  await page.locator('.nsb__start').click()
  expect(await startCount()).toBe(0)
  await expect.poll(focusedPath).toBe('nsb.threads')
  await page.getByLabel('扫描并发').fill('100')

  await page.getByLabel('结果上限', { exact: true }).fill('0')
  await page.locator('.nsb__start').click()
  expect(await startCount()).toBe(0)
  await expect.poll(focusedPath).toBe('nsb.resultLimit')
  await page.getByLabel('结果上限', { exact: true }).fill('1000')

  await page.locator('.nsb__start').click()
  expect(await startCount()).toBe(1)

  expect(errors).toEqual([])
  await context.close()
})

test('开始扫描上报完整 nsb 覆盖，进度/结果/结束与过滤 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  // 混合内容含全角冒号/逗号与注释行，断言 nsb.mixed 原文透传（清洗在后端）。
  const mixedInput = '1.1.1.1：443\n2.2.2.2，2053\n# 注释行\nhttps://example.com/list.txt'
  await page.getByLabel('输入方式').selectOption('mixed')
  await page.getByLabel('混合输入').fill(mixedInput)
  await page.locator('.nsb__start').click()

  await expect.poll(async () => Boolean((await lastFrame(page, 'nsb/start'))?.data)).toBe(true)
  const start = (await lastFrame(page, 'nsb/start'))!.data as {
    config: { nsb: Record<string, unknown> }
  }
  expect(Object.keys(start.config)).toEqual(['nsb'])
  expect(start.config.nsb).toEqual({
    file: '',
    sourceURL: '',
    mixed: mixedInput,
    fallbackPort: 0,
    threads: 100,
    delay: 0,
    dc: '',
    tls: true,
    compact: false,
    resultLimit: 1000,
    speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
  })

  await emitNsb(page, 'nsb/progress', { snapshot: taskSnapshot({ percent: 60 }) })
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.2', port: '443', latency: '30ms', ipType: 'IPv6', speed: '0.10MB/s', speedQualified: false }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', port: '443', latency: '10ms', ipType: 'IPv4', speed: '5.00MB/s', speedQualified: true }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.3', port: '8443', latency: '20ms', ipType: '未知' }))
  await emitNsb(page, 'nsb/progress', { snapshot: taskSnapshot({ percent: 100 }) })
  await emitNsb(page, 'nsb/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({ percent: 100, running: false, phase: '完成', message: '扫描完成' }),
  })

  const bar = page.locator('[role="progressbar"]')
  await expect(bar).toHaveAttribute('aria-valuenow', '100')
  const ips = page.locator('.nsb-results .nsb-ip')
  await expect(ips).toHaveCount(3)
  await expect(ips.nth(0)).toHaveText('104.16.0.1')
  await expect(ips.nth(1)).toHaveText('104.16.0.3')
  await expect(ips.nth(2)).toHaveText('104.16.0.2')
  await expect(page.getByText('非标任务完成')).toBeVisible()

  await page.getByLabel('IP 类型过滤').selectOption('ipv6')
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(1)
  await page.getByLabel('IP 类型过滤').selectOption('all')
  await page.getByLabel('合格过滤').selectOption('qualified')
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(1)
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveText('104.16.0.1')
  await page.getByLabel('合格过滤').selectOption('unqualified')
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(1)
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveText('104.16.0.2')

  expect(errors).toEqual([])
  await context.close()
})

test('后端加载超过 10s 不误报超时，进度/完成到达后继续扫描 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context, {
    nsbStart: { delayMs: 12_000, outcome: 'success', percent: 55 },
  })
  const start = page.locator('.nsb__start')
  await start.click()
  await expect(start).toBeDisabled()
  await expect(start).toHaveAttribute('aria-busy', 'true')

  // 超过旧 10s pending 超时窗口，后端仍在加载：不得提示请求超时或提前复位。
  await page.waitForTimeout(10_400)
  await expect(page.locator('.ui-toast-host')).not.toContainText('请求超时')
  await expect(page.locator('.ui-toast-host')).not.toContainText('非标输入加载超时')
  await expect(page.locator('.ui-toast-host')).not.toContainText('已开始非标扫描')
  await expect(start).toBeDisabled()
  await expect(start).toHaveAttribute('aria-busy', 'true')

  // 延迟到达的进度与完成事件继续既有流程，期间不再弹超时提示。
  await expect(page.locator('.ui-toast', { hasText: '非标任务完成' })).toBeVisible({
    timeout: 5_000,
  })
  await expect(page.locator('[role="progressbar"]')).toHaveAttribute('aria-valuenow', '100')
  await expect(start).toBeEnabled()
  await expect(start).toHaveAttribute('aria-busy', 'false')
  await expect(page.locator('.ui-toast-host')).not.toContainText('超时')
  expect((await readNsbFlags(page)).sent.filter((frame) => frame.type === 'nsb/start')).toHaveLength(1)
  expect(errors).toEqual([])
  await context.close()
})

test('后端加载超过 10s 后失败：提示固定安全文案、复位可重试且不继续启动 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const message = '非标输入加载失败，请查看服务端日志'
  const { page, errors } = await openNsb(context, {
    nsbStart: { delayMs: 12_000, outcome: 'failure', message },
  })
  const start = page.locator('.nsb__start')
  await start.click()
  await expect(start).toBeDisabled()
  await expect(start).toHaveAttribute('aria-busy', 'true')

  await page.waitForTimeout(10_400)
  await expect(page.locator('.ui-toast-host')).not.toContainText('请求超时')
  await expect(page.locator('.ui-toast-host')).not.toContainText('已开始非标扫描')
  await expect(start).toBeDisabled()
  await expect(start).toHaveAttribute('aria-busy', 'true')

  const failureToast = page.locator('.ui-toast', { hasText: message })
  await expect(failureToast).toBeVisible({ timeout: 5_000 })
  await expect(failureToast).toHaveAttribute('role', 'alert')
  await expect(start).toBeEnabled()
  await expect(start).toHaveAttribute('aria-busy', 'false')
  // 失败不残留进度/结果，也不出现超时后又继续的旧提示。
  await expect(page.locator('[role="progressbar"]')).toHaveCount(0)
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(0)
  await expect(page.locator('.ui-toast-host')).not.toContainText('请求超时')
  expect((await readNsbFlags(page)).sent.filter((frame) => frame.type === 'nsb/start')).toHaveLength(1)

  // 失败后按钮可直接重试并重新上送 nsb/start。
  await start.click()
  await expect(start).toBeDisabled()
  await expect
    .poll(async () => {
      const flags = await readNsbFlags(page)
      return flags.sent.filter((frame) => frame.type === 'nsb/start').length
    })
    .toBe(2)
  expect(errors).toEqual([])
  await context.close()
})

test('非标开始 loading 圆环在明暗主题下对按钮背景对比度 ≥3:1 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  // 假后端不自动回包，start 后保持 35s 长加载 pending 以便采样。
  const { page, errors } = await openNsb(context)
  await page.locator('.nsb__start').click()
  const start = page.locator('.nsb__start')
  await expect(start).toBeDisabled()
  await expect(start.locator('.ui-spinner')).toBeVisible()

  const variants = ['primary', 'danger', 'secondary', 'ghost', 'default'] as const
  type Measurement = Awaited<ReturnType<typeof measureSpinnerContrasts>>
  /**
   * 单次采样是否已达到稳定阈值（与下方逐项断言条件一致）。
   *
   * 在等待主题过渡结束后，轮询仍要求连续两次采样（间隔 150ms）均满足本函数，
   * 最终低对比度回归（如暗色 arc 2.98/track 1.83）会持续不达标直至轮询超时失败。
   */
  const contrastReady = (measurement: Measurement): boolean => {
    const allSamplesReady = variants.every((variant) => {
      const item = measurement.samples[variant]
      if (!item || item.arcContrast < 3 || item.trackContrast < 3) {
        return false
      }
      if (variant !== 'default' && item.opacity !== 1) {
        return false
      }
      return true
    })
    return (
      allSamplesReady &&
      Math.abs(measurement.disabled.opacity - 0.6) < 0.005 &&
      measurement.disabled.spinnerCount === 0
    )
  }

  for (const theme of ['light', 'dark'] as const) {
    await page.evaluate((next) => {
      document.documentElement.dataset.theme = next
    }, theme)
    // 先结构性等待主题切换触发的有限过渡全部结束，避免采到旧背景 + 新前景的中间态。
    await waitForThemeTransitions(page)
    // 过渡结束后仍要求连续两次采样（间隔 150ms）均满足完整阈值，用最后一次稳定采样做断言。
    let measurement: Measurement | undefined
    await expect
      .poll(
        async () => {
          const first = await page.evaluate(measureSpinnerContrasts)
          if (!contrastReady(first)) {
            return false
          }
          await page.waitForTimeout(150)
          const second = await page.evaluate(measureSpinnerContrasts)
          if (!contrastReady(second)) {
            return false
          }
          measurement = second
          return true
        },
        {
          timeout: 5_000,
          intervals: [100, 150, 200],
          message: `theme=${theme} loading 圆环连续稳定采样未达到对比度阈值`,
        },
      )
      .toBe(true)
    const { samples, disabled } = measurement as Measurement
    // 采样值仅拼入断言失败信息，避免测试正常通过时向控制台输出诊断日志。
    const summary =
      `theme=${theme} ` +
      variants
        .map(
          (variant) =>
            `${variant} arc=${samples[variant].arcContrast.toFixed(2)} ` +
            `track=${samples[variant].trackContrast.toFixed(2)}`,
        )
        .join(' ') +
      ` disabledOpacity=${disabled.opacity} disabledSpinners=${disabled.spinnerCount}`
    for (const variant of variants) {
      const item = samples[variant]
      expect(item.arcContrast, `${theme}/${variant} 顶弧对比度不足（${summary}）`).toBeGreaterThanOrEqual(3)
      expect(
        item.trackContrast,
        `${theme}/${variant} 轨道对比度不足（${summary}）`,
      ).toBeGreaterThanOrEqual(3)
      if (variant !== 'default') {
        expect(item.opacity, `${theme}/${variant} loading 不额外降透明（${summary}）`).toBe(1)
      }
    }
    expect(disabled.opacity, `${theme} 非 loading disabled 保持 0.6（${summary}）`).toBeCloseTo(
      0.6,
      2,
    )
    expect(disabled.spinnerCount, `${theme} 非 loading disabled 无 spinner（${summary}）`).toBe(0)
  }
  expect(errors).toEqual([])
  await context.close()
})

test('上传文件模式读取内容并经 nsb.mixed 上送 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await page.getByLabel('输入方式').selectOption('file')
  await page.getByLabel('IP 列表文件').setInputFiles({
    name: 'ips.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('\uFEFF1.1.1.1:443\r\n2.2.2.2，2053\r\n# 注释\r\n'),
  })
  await page.locator('.nsb__start').click()

  await expect.poll(async () => Boolean((await lastFrame(page, 'nsb/start'))?.data)).toBe(true)
  const start = (await lastFrame(page, 'nsb/start'))!.data as {
    config: { nsb: Record<string, unknown> }
  }
  expect(start.config.nsb).toMatchObject({
    file: '',
    sourceURL: '',
    mixed: '1.1.1.1:443\n2.2.2.2，2053\n# 注释',
  })

  expect(errors).toEqual([])
  await context.close()
})

test('自定义文件按钮：原生外观隐藏、chips 展示与清除 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await page.getByLabel('输入方式').selectOption('file')
  const native = page.locator('[data-path="nsb.file"] input[type="file"]')
  // 原生控件仍在 DOM 中且可聚焦，但视觉上被裁剪为 1px，不暴露浏览器默认文案。
  await expect(native).toHaveCount(1)
  await expect(page.getByText('Choose Files')).toHaveCount(0)
  await expect(page.getByText('No file chosen')).toHaveCount(0)
  const box = await native.boundingBox()
  expect(box?.width ?? 0).toBeLessThanOrEqual(1)
  expect(box?.height ?? 0).toBeLessThanOrEqual(1)
  await native.focus()
  expect(await native.evaluate((el) => el === document.activeElement)).toBe(true)

  await expect(page.getByText('未选择文件')).toBeVisible()
  const chooserPromise = page.waitForEvent('filechooser')
  await page.getByRole('button', { name: '选择文件' }).click()
  const chooser = await chooserPromise
  await chooser.setFiles({
    name: 'alpha.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('1.1.1.1\n'),
  })

  const chips = page.getByRole('list', { name: '已选文件' })
  await expect(chips).toContainText('alpha.txt')
  await expect(page.getByText('未选择文件')).toHaveCount(0)

  await page.getByRole('button', { name: '清除' }).click()
  await expect(page.getByText('未选择文件')).toBeVisible()
  await expect(chips).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('自定义文件按钮在 320/1280 无溢出 @1280px', async ({ browser }) => {
  for (const width of [320, 1280] as const) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openNsb(context)

    await page.getByLabel('输入方式').selectOption('file')
    await page.locator('[data-path="nsb.file"] input[type="file"]').setInputFiles({
      name: 'a-very-long-file-name-for-responsive-check.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('1.1.1.1\n'),
    })
    await expect(page.getByText('未选择文件')).toHaveCount(0)

    const metrics = await page.evaluate(() => {
      const viewportWidth = window.innerWidth
      const picker = document.querySelector<HTMLElement>('.nsb-file-picker')
      const rect = picker?.getBoundingClientRect()
      const chip = picker?.querySelector<HTMLElement>('.nsb-file-picker__chip')
      const chipRect = chip?.getBoundingClientRect()
      return {
        scrollWidth: document.documentElement.scrollWidth,
        viewportWidth,
        pickerRight: rect ? rect.right : 0,
        chipRight: chipRect ? chipRect.right : 0,
        chipWidth: chipRect ? chipRect.width : 0,
      }
    })
    expect(metrics.scrollWidth, `${width} scrollWidth`).toBeLessThanOrEqual(
      metrics.viewportWidth + 1,
    )
    expect(metrics.pickerRight, `${width} 选择器右边界`).toBeLessThanOrEqual(
      metrics.viewportWidth + 1,
    )
    expect(metrics.chipRight, `${width} chip 右边界`).toBeLessThanOrEqual(
      metrics.viewportWidth + 1,
    )
    expect(metrics.chipWidth, `${width} chip 有宽度`).toBeGreaterThan(0)
    expect(errors).toEqual([])
    await context.close()
  }
})

test('混合空输入聚焦 textarea，附加文件切换 file 不残留 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  const startCount = async (): Promise<number> => {
    const flags = await readNsbFlags(page)
    return flags.sent.filter((frame) => frame.type === 'nsb/start').length
  }

  await page.getByLabel('输入方式').selectOption('mixed')
  await page.getByLabel('混合输入').fill('')
  await page.locator('.nsb__start').click()
  expect(await startCount()).toBe(0)
  await expect(page.getByLabel('混合输入')).toBeFocused()
  await expect(page.getByLabel('混合输入')).toHaveAttribute('aria-invalid', 'true')
  await expect(page.locator('.nsb-controls')).toContainText('请填写混合输入或选择文件')

  await page.locator('[data-path="nsb.file"] input[type="file"]').setInputFiles({
    name: 'old.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('8.8.8.8\n'),
  })
  await expect(page.getByRole('list', { name: '已选文件' })).toContainText('old.txt')

  // 切到 file 后旧文件展示与内容一并清空，未选新文件时不能开始。
  await page.getByLabel('输入方式').selectOption('file')
  await expect(page.getByText('old.txt')).toHaveCount(0)
  await expect(page.getByText('未选择文件')).toBeVisible()
  await page.locator('.nsb__start').click()
  expect(await startCount()).toBe(0)
  await expect(page.locator('.nsb-controls')).toContainText('请选择要上传的 IP 列表文件')

  await page.locator('[data-path="nsb.file"] input[type="file"]').setInputFiles({
    name: 'new.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('9.9.9.9\n'),
  })
  await page.locator('.nsb__start').click()
  await expect.poll(startCount).toBe(1)

  const start = (await lastFrame(page, 'nsb/start'))!.data as {
    config: { nsb: Record<string, unknown> }
  }
  expect(start.config.nsb.mixed).toBe('9.9.9.9')
  expect(String(start.config.nsb.mixed)).not.toContain('8.8.8.8')

  expect(errors).toEqual([])
  await context.close()
})

test('超限文件阻止开始并提示可读错误 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await page.getByLabel('输入方式').selectOption('file')
  await page.locator('[data-path="nsb.file"] input[type="file"]').setInputFiles({
    name: 'huge.txt',
    mimeType: 'text/plain',
    buffer: Buffer.alloc(8 * 1024 * 1024 + 1, 0x31),
  })

  await expect(page.locator('.nsb-controls')).toContainText('超过 8 MiB')
  await page.locator('.nsb__start').click()
  expect((await readNsbFlags(page)).sent.some((frame) => frame.type === 'nsb/start')).toBe(false)

  // 混合模式有有效文本时，附加超限文件也必须阻止开始，不得静默只用文本。
  await page.getByLabel('输入方式').selectOption('mixed')
  await page.getByLabel('混合输入').fill('1.1.1.1')
  await page.locator('[data-path="nsb.file"] input[type="file"]').setInputFiles({
    name: 'huge-mixed.txt',
    mimeType: 'text/plain',
    buffer: Buffer.alloc(8 * 1024 * 1024 + 1, 0x31),
  })
  await expect(page.locator('.nsb-controls')).toContainText('超过 8 MiB')
  await page.locator('.nsb__start').click()
  expect((await readNsbFlags(page)).sent.some((frame) => frame.type === 'nsb/start')).toBe(false)

  expect(errors).toEqual([])
  await context.close()
})

test('超限文件错误可清除并按混合文本正常启动 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  const startCount = async (): Promise<number> => {
    const flags = await readNsbFlags(page)
    return flags.sent.filter((frame) => frame.type === 'nsb/start').length
  }

  await page.getByLabel('输入方式').selectOption('mixed')
  await page.getByLabel('混合输入').fill('1.1.1.1')
  await page.locator('[data-path="nsb.file"] input[type="file"]').setInputFiles({
    name: 'huge-clear.txt',
    mimeType: 'text/plain',
    buffer: Buffer.alloc(8 * 1024 * 1024 + 1, 0x31),
  })
  await expect(page.locator('.nsb-controls')).toContainText('超过 8 MiB')

  // 有错误、无文件名时清除按钮也必须可见，点击后错误消失且可继续启动。
  const clear = page.getByRole('button', { name: '清除' })
  await expect(clear).toBeVisible()
  await clear.click()
  await expect(page.locator('.nsb-controls')).not.toContainText('超过 8 MiB')
  await expect(page.getByText('未选择文件')).toBeVisible()

  await page.locator('.nsb__start').click()
  await expect.poll(startCount).toBe(1)
  const start = (await lastFrame(page, 'nsb/start'))!.data as {
    config: { nsb: Record<string, unknown> }
  }
  expect(start.config.nsb.mixed).toBe('1.1.1.1')

  expect(errors).toEqual([])
  await context.close()
})

test('一键/继续/逐行测速上报目标，测速结果合并且 last-wins @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', port: '443', latency: '10ms' }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.2', port: '8443', latency: '20ms' }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.3', port: '443', latency: '30ms' }))
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(3)

  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)
  const batch = (await lastFrame(page, 'speed/batch'))!.data as {
    targets: Array<{ ip: string; port: number }>
    url?: string
    mode?: string
    kind?: string
    tls?: boolean
  }
  expect(batch.targets).toEqual([
    { ip: '104.16.0.1', port: 443 },
    { ip: '104.16.0.2', port: 8443 },
    { ip: '104.16.0.3', port: 443 },
  ])
  expect(batch.url).toBe('auto')
  expect(batch.mode).toBe('nsb')
  expect(batch.kind).toBe('all')
  expect(batch.tls).toBe(true)

  await emitNsb(page, 'speed/progress', {
    snapshot: taskSnapshot({ mode: 'speed', phase: '测速中', percent: 40, running: true, startedAt: 'sp-1' }),
  })
  await expect(page.locator('[role="progressbar"]')).toHaveAttribute('aria-label', '非标测速进度')
  await emitNsb(page, 'speed/result', testResult('104.16.0.1', 443, '5.00MB/s'))
  await emitNsb(page, 'speed/result', testResult('104.16.0.2', 8443, '0.10MB/s'))
  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 2,
      startedAt: 'sp-1',
    }),
  })
  await expect(page.locator('.nsb-results')).toContainText('5.00MB/s')
  await expect(page.locator('.nsb-results')).toContainText('0.10MB/s')

  await page.getByRole('button', { name: '继续测速' }).click()
  await expect.poll(async () => {
    const frame = await lastFrame(page, 'speed/batch')
    return (frame?.data as { targets?: unknown[] } | undefined)?.targets?.length
  }).toBe(1)
  const continued = (await lastFrame(page, 'speed/batch'))!.data as {
    targets: Array<{ ip: string; port: number }>
    mode?: string
    kind?: string
    tls?: boolean
  }
  expect(continued.targets).toEqual([{ ip: '104.16.0.3', port: 443 }])
  expect(continued.mode).toBe('nsb')
  expect(continued.kind).toBe('continue')
  expect(continued.tls).toBe(true)

  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 1,
      startedAt: 'sp-2',
    }),
  })
  await page.locator('.nsb-results .nsb-results__speed-btn').first().click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/start'))?.data)).toBe(true)
  const single = (await lastFrame(page, 'speed/start'))!.data as {
    ip: string
    port: number
    url?: string
    mode?: string
    tls?: boolean
  }
  expect(single).toEqual({
    ip: '104.16.0.1',
    port: 443,
    url: 'auto',
    mode: 'nsb',
    tls: true,
  })

  await emitNsb(page, 'speed/result', testResult('104.16.0.1', 443, '9.00MB/s'))
  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 1,
      startedAt: 'sp-3',
    }),
  })
  await expect(page.locator('.nsb-results')).toContainText('9.00MB/s')
  await expect(page.locator('.nsb-results')).not.toContainText('5.00MB/s')

  expect(errors).toEqual([])
  await context.close()
})

test('关闭“启用 TLS”开关后立即用于单点与批量测速（不保存配置、仍发送 tls:false） @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', port: '443', latency: '10ms' }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.2', port: '8443', latency: '20ms' }))
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(2)

  // 配置回显 nsb.tls=true；关闭可见开关只改本次表单草稿，不保存配置。
  const tls = page.getByRole('switch', { name: '启用 TLS' })
  await expect(tls).toHaveAttribute('aria-checked', 'true')
  await tls.click()
  await expect(tls).toHaveAttribute('aria-checked', 'false')

  // 批量一键测速：payload 携带 tls:false，不带保存值 tls:true。
  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)
  const batch = (await lastFrame(page, 'speed/batch'))!.data as {
    targets: Array<{ ip: string; port: number }>
    mode?: string
    kind?: string
    tls?: boolean
  }
  expect(batch.targets).toEqual([
    { ip: '104.16.0.1', port: 443 },
    { ip: '104.16.0.2', port: 8443 },
  ])
  expect(batch.mode).toBe('nsb')
  expect(batch.kind).toBe('all')
  expect(batch.tls).toBe(false)

  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 2,
      startedAt: 'tls-batch-off',
    }),
  })

  // 单点测速：同一未保存 TLS=false 立即生效。
  await page.locator('.nsb-results .nsb-results__speed-btn').first().click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/start'))?.data)).toBe(true)
  const single = (await lastFrame(page, 'speed/start'))!.data as {
    ip: string
    port: number
    url?: string
    mode?: string
    tls?: boolean
  }
  expect(single).toEqual({
    ip: '104.16.0.1',
    port: 443,
    url: 'auto',
    mode: 'nsb',
    tls: false,
  })

  // 全程未保存配置，且没有任何测速帧回落到保存值 tls:true。
  const flags = await readNsbFlags(page)
  const speedFrames = flags.sent.filter(
    (frame) => frame.type === 'speed/start' || frame.type === 'speed/batch',
  )
  expect(speedFrames).toHaveLength(2)
  expect(speedFrames.every((frame) => (frame.data as { tls?: boolean }).tls === false)).toBe(true)
  expect(flags.sent.some((frame) => frame.type === 'config/save')).toBe(false)

  expect(errors).toEqual([])
  await context.close()
})

test('链路复验：运行中仅显示复验卡，结束恢复主线并替换/取消不替换 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  // 预置两条非标结果与已完成的扫描基准，作为复验目标与主线恢复基准。
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.2', latency: '20ms' }))
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(2)
  await emitNsb(page, 'nsb/progress', {
    snapshot: taskSnapshot({
      label: '非标优选扫描',
      mode: 'nsb',
      phase: '扫描完成',
      percent: 100,
      resultCount: 2,
      scanTotal: 2,
      scanSuccess: 2,
      scanFailed: 0,
      dcCount: 1,
      dcInfo: 'HKG',
      running: false,
      startedAt: 'rl-base',
    }),
  })
  await expect(page.locator('.nsb-progress--main [role="progressbar"]')).toHaveAttribute(
    'aria-label',
    '非标任务进度',
  )
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats')).toContainText('2/2')

  // 点击“链路复验”发 reallink/start，负载仅含 config 且保留 relinkHost/threads/tls。
  await page.locator('.nsb__reallink').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'reallink/start'))?.data)).toBe(true)
  const start = (await lastFrame(page, 'reallink/start'))!.data as {
    config: { nsb: Record<string, unknown> }
  }
  expect(start.config.nsb).toMatchObject({
    threads: 100,
    tls: true,
    relinkHost: 'probe.example',
  })
  expect('targets' in (start as Record<string, unknown>)).toBe(false)
  // 发起时不清空已有非标结果，仅等待 complete 后替换。
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(2)

  await emitNsb(page, 'reallink/progress', {
    snapshot: taskSnapshot({
      label: '链路复验',
      mode: 'reallink',
      phase: '复验中',
      percent: 50,
      current: 1,
      total: 2,
      running: true,
      startedAt: 'rl-success',
    }),
  })
  // 复验运行中：隐藏主线卡片，只显示独立复验卡（保留/剔除为“—”）。
  await expect(page.locator('.nsb-progress--main')).toHaveCount(0)
  const runningCard = page.locator('.nsb-progress--reallink')
  await expect(runningCard).toBeVisible()
  await expect(runningCard.locator('[role="progressbar"]')).toHaveAttribute(
    'aria-label',
    '链路复验进度',
  )
  await expect(runningCard.locator('.nsb-progress__stats dd')).toHaveText(['1/2', '—', '—'])
  await expect(page.locator('.nsb__start')).toBeDisabled()

  // 仅保留一条，完成后用保留项替换非标结果表。
  await emitNsb(page, 'reallink/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await emitNsb(page, 'reallink/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'reallink',
      running: false,
      percent: 100,
      phase: '链路复验完成',
      current: 2,
      total: 2,
      resultCount: 1,
      scanSuccess: 1,
      scanFailed: 1,
      startedAt: 'rl-success',
    }),
  })
  const ips = page.locator('.nsb-results .nsb-ip')
  await expect(ips).toHaveCount(1)
  await expect(ips).toHaveText('104.16.0.1')
  // 复验结束：复验卡片消失，主线卡片恢复并保留原扫描基准。
  await expect(page.locator('.nsb-progress--reallink')).toHaveCount(0)
  const mainBar = page.locator('.nsb-progress--main [role="progressbar"]')
  await expect(mainBar).toHaveCount(1)
  await expect(mainBar).toHaveAttribute('aria-label', '非标任务进度')
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats')).toContainText('2/2')
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats')).toContainText('HKG（1）')

  // 重复 complete 不得二次替换/清空（后端乱序/重放场景）。
  await emitNsb(page, 'reallink/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'reallink',
      running: false,
      percent: 100,
      phase: '链路复验完成',
      resultCount: 1,
      startedAt: 'rl-success',
    }),
  })
  await expect(ips).toHaveCount(1)
  await expect(ips).toHaveText('104.16.0.1')

  // 取消：运行中仍只显示复验卡；结束后复验卡消失、恢复主线且不替换非标结果表。
  await page.locator('.nsb__reallink').click()
  await emitNsb(page, 'reallink/progress', {
    snapshot: taskSnapshot({
      mode: 'reallink',
      phase: '复验中',
      percent: 40,
      current: 1,
      total: 2,
      running: true,
      startedAt: 'rl-stop',
    }),
  })
  await expect(page.locator('.nsb-progress--main')).toHaveCount(0)
  await expect(page.locator('.nsb-progress--reallink')).toBeVisible()
  await emitNsb(page, 'reallink/result', nsbResult({ ip: '104.16.0.3', latency: '30ms' }))
  await emitNsb(page, 'reallink/complete', {
    outcome: 'stopped',
    snapshot: taskSnapshot({
      mode: 'reallink',
      running: false,
      percent: 60,
      phase: '已停止',
      startedAt: 'rl-stop',
    }),
  })
  await expect(page.locator('.nsb-progress--reallink')).toHaveCount(0)
  await expect(page.locator('.nsb-progress--main [role="progressbar"]')).toHaveAttribute(
    'aria-label',
    '非标任务进度',
  )
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats')).toContainText('2/2')
  await expect(ips).toHaveCount(1)
  await expect(ips).toHaveText('104.16.0.1')

  expect(errors).toEqual([])
  await context.close()
})

test('链路复验失败不清空结果，复验卡结束消失并恢复主线，重复 complete 不清空 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  // 预置两条非标结果与扫描基准作为原表与主线恢复基准。
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.2', latency: '20ms' }))
  const ips = page.locator('.nsb-results .nsb-ip')
  await expect(ips).toHaveCount(2)
  await emitNsb(page, 'nsb/progress', {
    snapshot: taskSnapshot({
      label: '非标优选扫描',
      mode: 'nsb',
      phase: '扫描完成',
      percent: 100,
      resultCount: 2,
      scanTotal: 2,
      scanSuccess: 2,
      scanFailed: 0,
      dcCount: 1,
      dcInfo: 'HKG',
      running: false,
      startedAt: 'rl-fail-base',
    }),
  })

  await page.locator('.nsb__reallink').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'reallink/start'))?.data)).toBe(true)
  await emitNsb(page, 'reallink/progress', {
    snapshot: taskSnapshot({
      mode: 'reallink',
      phase: '复验中',
      percent: 50,
      current: 1,
      total: 2,
      running: true,
      startedAt: 'rl-fail',
    }),
  })
  await expect(page.locator('.nsb-progress--main')).toHaveCount(0)
  await expect(page.locator('.nsb-progress--reallink')).toBeVisible()

  // 业务失败：complete + 链路复验失败，且无 result 下发 → 不得清空原表。
  const failedSnapshot = taskSnapshot({
    mode: 'reallink',
    running: false,
    percent: 100,
    phase: '链路复验失败',
    // 空 message 用于覆盖关闭弹窗/无后端安全文案时回退固定失败文案的分支。
    message: '',
    current: 2,
    total: 2,
    scanSuccess: 0,
    scanFailed: 2,
    resultCount: 0,
    startedAt: 'rl-fail',
  })
  await emitNsb(page, 'reallink/complete', { outcome: 'complete', snapshot: failedSnapshot })
  await expect(ips).toHaveCount(2)
  await expect(ips.nth(0)).toHaveText('104.16.0.1')
  await expect(ips.nth(1)).toHaveText('104.16.0.2')
  // 失败结束：复验卡片消失，主线卡片恢复并仅保留原扫描基准，不混入失败复验统计。
  await expect(page.locator('.nsb-progress--reallink')).toHaveCount(0)
  const mainBar = page.locator('.nsb-progress--main [role="progressbar"]')
  await expect(mainBar).toHaveAttribute('aria-label', '非标任务进度')
  const mainStats = page.locator('.nsb-progress--main .nsb-progress__stats')
  await expect(mainStats).toContainText('2/2')
  await expect(mainStats).toContainText('HKG（1）')
  await expect(page.locator('.nsb-progress__stats')).not.toContainText('已复验/总数')
  await expect(page.getByText('链路复验失败，请查看服务端日志')).toHaveCount(1)

  // 重复 complete 同样不得清空，也不得重复弹出失败提示。
  await emitNsb(page, 'reallink/complete', { outcome: 'complete', snapshot: failedSnapshot })
  await expect(ips).toHaveCount(2)
  await expect(page.getByText('链路复验失败，请查看服务端日志')).toHaveCount(1)
  await expect(page.locator('.nsb-progress--reallink')).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('链路复验结果不完整时提示错误并保留原表 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  // 预置两条非标结果与扫描基准作为原表与主线恢复基准。
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.2', latency: '20ms' }))
  const ips = page.locator('.nsb-results .nsb-ip')
  await expect(ips).toHaveCount(2)
  await emitNsb(page, 'nsb/progress', {
    snapshot: taskSnapshot({
      label: '非标优选扫描',
      mode: 'nsb',
      phase: '扫描完成',
      percent: 100,
      resultCount: 2,
      scanTotal: 2,
      scanSuccess: 2,
      scanFailed: 0,
      dcCount: 1,
      dcInfo: 'HKG',
      running: false,
      startedAt: 'rl-short-base',
    }),
  })

  await page.locator('.nsb__reallink').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'reallink/start'))?.data)).toBe(true)
  await emitNsb(page, 'reallink/progress', {
    snapshot: taskSnapshot({
      mode: 'reallink',
      phase: '复验中',
      percent: 50,
      current: 1,
      total: 2,
      running: true,
      startedAt: 'rl-short',
    }),
  })
  await expect(page.locator('.nsb-progress--main')).toHaveCount(0)
  await expect(page.locator('.nsb-progress--reallink')).toBeVisible()

  // 只收到 1 条 reallink/result（且与旧表项不同），但 complete 声称保留 2 条：完整性守卫失败。
  await emitNsb(page, 'reallink/result', nsbResult({ ip: '104.16.0.9', latency: '10ms' }))
  await emitNsb(page, 'reallink/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'reallink',
      running: false,
      percent: 100,
      phase: '链路复验完成',
      current: 2,
      total: 2,
      resultCount: 2,
      scanSuccess: 2,
      scanFailed: 0,
      startedAt: 'rl-short',
    }),
  })

  await expect(
    page.getByText('链路复验结果不完整，复验结果未应用，已保留原结果'),
  ).toBeVisible()
  // 守卫失败不得误报成功 toast。
  await expect(page.locator('.ui-toast-host')).not.toContainText('链路复验完成')
  // 复验结束：复验卡片消失，恢复主线并保留原扫描基准，不展示未应用的复验统计/行。
  await expect(page.locator('.nsb-progress--reallink')).toHaveCount(0)
  await expect(page.locator('.nsb-progress__guard')).toHaveCount(0)
  const mainStats = page.locator('.nsb-progress--main .nsb-progress__stats')
  await expect(page.locator('.nsb-progress--main [role="progressbar"]')).toHaveAttribute(
    'aria-label',
    '非标任务进度',
  )
  await expect(mainStats).toContainText('2/2')
  await expect(mainStats).toContainText('HKG（1）')
  await expect(mainStats).not.toContainText('复验结果未应用')
  // 保留原表：仍是两条旧结果，未被不完整保留项覆盖。
  await expect(ips).toHaveCount(2)
  await expect(ips.nth(0)).toHaveText('104.16.0.1')
  await expect(ips.nth(1)).toHaveText('104.16.0.2')
  await expect(page.locator('.nsb-results')).not.toContainText('104.16.0.9')

  expect(errors).toEqual([])
  await context.close()
})

test('停止发送 task/stop，清空结果后回到空态 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '20ms' }))
  await emitNsb(page, 'nsb/progress', {
    snapshot: taskSnapshot({ percent: 50, running: true }),
  })
  await expect(page.locator('.nsb__stop')).toBeEnabled()
  await page.locator('.nsb__stop').click()
  await expect.poll(async () => (await readNsbFlags(page)).taskStop).not.toBeNull()

  await emitNsb(page, 'nsb/complete', {
    outcome: 'stopped',
    snapshot: taskSnapshot({ running: false, percent: 50, phase: '已停止', startedAt: 'stop-1' }),
  })
  await expect(page.getByText('任务已停止')).toBeVisible()
  await openResultDock(page)
  await page.locator('.nsb__clear').click()
  await expect(page.locator('.ui-empty__title')).toHaveText('尚无非标结果')
  await expect(page.locator('.nsb-results')).toHaveCount(0)
  await expect(page.locator('[role="progressbar"]')).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('双击/连点开始、测速与停止均只发送一帧 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  const count = async (type: NsbFrame['type']): Promise<number> => {
    const flags = await readNsbFlags(page)
    return flags.sent.filter((frame) => frame.type === type).length
  }

  await page.locator('.nsb__start').dblclick()
  expect(await count('nsb/start')).toBe(1)
  await emitNsb(page, 'nsb/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({ running: false, percent: 100, startedAt: 'dbl-start' }),
  })

  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1' }))
  await page.getByRole('button', { name: '一键测速' }).dblclick()
  expect(await count('speed/batch')).toBe(1)
  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 1,
      startedAt: 'dbl-speed',
    }),
  })

  await emitNsb(page, 'nsb/progress', {
    snapshot: taskSnapshot({ running: true, percent: 50, startedAt: 'dbl-stop' }),
  })
  await page.locator('.nsb__stop').dblclick()
  expect(await count('task/stop')).toBe(1)

  expect(errors).toEqual([])
  await context.close()
})

test('操作区分组：≤560 窄屏无边框且首按钮对齐，561 宽屏保留分隔线 @320/390/480/540/560/561', async ({ browser }) => {
  for (const width of [320, 390, 480, 540, 560, 561] as const) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openNsb(context)

    // 制造非标结果 + 运行中任务，使“开始/停止”等单按钮分组同时出现。
    await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '20ms' }))
    await emitNsb(page, 'nsb/progress', { snapshot: taskSnapshot({ running: true }) })
    await expect(page.locator('.nsb__stop')).toBeVisible()
    await openResultDock(page)
    await expect(page.locator('.nsb__clear')).toBeVisible()

    const metrics = await page.evaluate(() => {
      const groups = Array.from(document.querySelectorAll<HTMLElement>('.nsb__action-group'))
      return groups.map((group) => {
        const style = getComputedStyle(group)
        const buttons = Array.from(group.querySelectorAll<HTMLElement>('.ui-button')).map(
          (button) => {
            const rect = button.getBoundingClientRect()
            return { left: rect.left, width: rect.width }
          },
        )
        return {
          buttonCount: buttons.length,
          buttons,
          borderLeft: style.borderLeftWidth,
          borderTop: style.borderTopWidth,
          paddingLeft: style.paddingLeft,
          paddingTop: style.paddingTop,
        }
      })
    })

    // ≤560 窄屏：单按钮分组跨满整行，左缘与宽度必须一致；分组间仅靠 gap 分隔，
    // border/padding 必须全为 0。561 宽屏：恢复非首组左侧分隔线与内边距。
    if (width <= 560) {
      const singles = metrics
        .filter((group) => group.buttonCount === 1)
        .map((group) => group.buttons[0])
      expect(singles.length, `${width} 单按钮分组数`).toBeGreaterThanOrEqual(2)
      expect(new Set(singles.map((item) => Math.round(item.left))).size, `${width} 首按钮左缘`).toBe(1)
      expect(new Set(singles.map((item) => Math.round(item.width))).size, `${width} 首按钮宽度`).toBe(1)
      for (const group of metrics) {
        expect(group.borderLeft, `${width} 分组 border-left`).toBe('0px')
        expect(group.borderTop, `${width} 分组 border-top`).toBe('0px')
        expect(group.paddingLeft, `${width} 分组 padding-left`).toBe('0px')
        expect(group.paddingTop, `${width} 分组 padding-top`).toBe('0px')
      }
      // 结果操作/清空已移入右下角 FAB 弹层，这里的动作分组只剩下“开始/停止”
      // 两个单按钮组，不再存在 3 按钮的结果组，故无需 481–560 的多按钮跨行断言。
    } else {
      // 561 是 max-width:560px 断点的第一档宽屏，非首组应恢复 1px 分隔线与 12px 内边距。
      const rest = metrics.slice(1)
      expect(rest.length, `${width} 非首组数`).toBeGreaterThanOrEqual(1)
      for (const group of rest) {
        expect(group.borderLeft, `${width} 非首组 border-left`).toBe('1px')
        expect(group.paddingLeft, `${width} 非首组 padding-left`).toBe('12px')
      }
    }

    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      viewportWidth: window.innerWidth,
    }))
    expect(overflow.scrollWidth, `${width} 无横向溢出`).toBeLessThanOrEqual(overflow.viewportWidth + 1)
    expect(errors).toEqual([])
    await context.close()
  }
})

test('非标页测速网址 ↺ 与下拉控件同高对齐、hint 在下方 @320/375/414/1280', async ({
  browser,
}) => {
  for (const width of [320, 375, 414, 1280] as const) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openNsb(context)
    await expandAdvanced(page)
    const themes = width === 1280 ? (['light', 'dark'] as const) : (['light'] as const)
    for (const theme of themes) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)
      const field = page.locator('.nsb-controls .speed-url-field')
      await expect(field).toBeVisible()
      logFieldAlignment(`nsb-page/${width}/${theme}`, await expectFieldResetAligned(field))
    }
    expect(errors).toEqual([])
    await context.close()
  }
})

test('非标页响应式：320/390/768/1280 × light/dark 无横向溢出与裁剪', async ({ browser }) => {
  for (const width of WIDTHS) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openNsb(context)

    // 必要项常驻，高级设置默认收起；展开后一并审计折叠区布局。
    await expect(page.getByLabel('输入方式')).toBeVisible()
    await expect(page.getByRole('switch', { name: '启用 TLS' })).toBeVisible()
    await expect(page.locator('[data-testid="advanced-settings"]')).not.toHaveAttribute('open')
    await expandAdvanced(page)

    await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '20ms', ipType: 'IPv4' }))
    await emitNsb(page, 'nsb/result', nsbResult({ ip: '2001:db8::1', port: '8443', latency: '80ms', ipType: 'IPv6' }))
    await expect(page.locator('.nsb-results .nsb-ip')).toHaveCount(2)

    for (const theme of ['light', 'dark'] as const) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)

      const metrics = await page.evaluate(() => {
        const viewportWidth = window.innerWidth
        const controls = Array.from(
          document.querySelectorAll<HTMLElement>(
            '.nsb-controls .ui-input__control, .nsb-controls .ui-select__control, .nsb-controls .ui-switch-field__switch, .nsb__actions .ui-button, .nsb-results__actions .ui-button',
          ),
        )
        const overflowControls = controls
          .filter((element) => {
            const rect = element.getBoundingClientRect()
            return rect.left < -1 || rect.right > viewportWidth + 1
          })
          .map((element) => element.className)
        const clippedLabels = Array.from(
          document.querySelectorAll<HTMLElement>(
            '.nsb-controls .ui-input__label, .nsb-controls .ui-select__label, .nsb-controls .ui-switch-field__label',
          ),
        )
          .filter((element) => element.scrollWidth > element.clientWidth + 1)
          .map((element) => element.textContent ?? '')
        const tableWraps = Array.from(document.querySelectorAll<HTMLElement>('.ui-table__wrap'))
        const overflowTables = tableWraps
          .filter((element) => {
            const rect = element.getBoundingClientRect()
            return rect.left < -1 || rect.right > viewportWidth + 1
          })
          .map((element) => element.className)
        const touchSelectors = [
          '.nsb-ip',
          '.nsb-results__speed-btn',
          '.nsb-results__actions .ui-button',
          '.nsb__actions .ui-button',
        ]
        const smallTargets = touchSelectors.flatMap((selector) =>
          Array.from(document.querySelectorAll<HTMLElement>(selector))
            .filter((element) => {
              const rect = element.getBoundingClientRect()
              return rect.width < 24 || rect.height < 24
            })
            .map((element) => `${selector}:${Math.round(element.getBoundingClientRect().width)}x${Math.round(element.getBoundingClientRect().height)}`),
        )
        const filterTops = Array.from(
          document.querySelectorAll<HTMLElement>('.nsb-results__filters .ui-select'),
        ).map((element) => Math.round(element.getBoundingClientRect().top))
        return {
          scrollWidth: document.documentElement.scrollWidth,
          viewportWidth,
          overflowControls,
          clippedLabels,
          overflowTables,
          smallTargets,
          filterTops,
          staticTable: Boolean(document.querySelector('.nsb-results .ui-table--static')),
        }
      })

      expect(metrics.scrollWidth, `${width}/${theme} scrollWidth`).toBeLessThanOrEqual(
        metrics.viewportWidth + 1,
      )
      expect(metrics.overflowControls, `${width}/${theme} 控件溢出`).toEqual([])
      expect(metrics.clippedLabels, `${width}/${theme} 标签裁剪`).toEqual([])
      expect(metrics.overflowTables, `${width}/${theme} 表格溢出`).toEqual([])
      expect(metrics.smallTargets, `${width}/${theme} 触控目标过小`).toEqual([])
      expect(metrics.staticTable, `${width}/${theme} 结果表静态`).toBe(true)
      if (width >= 768) {
        // 宽屏两个过滤下拉并排（同一行 top），窄屏允许换行。
        expect(new Set(metrics.filterTops).size, `${width}/${theme} 过滤并排`).toBe(1)
      }
    }

    expect(errors).toEqual([])
    await context.close()
  }
})

test('非标结果延迟/丢包/网速数值过滤仅影响展示 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  // A: 10ms/0%/5MB/s；B: 40ms/10%/1MB/s；C: 20ms/0%/未测速。
  await emitNsb(
    page,
    'nsb/result',
    nsbResult({ ip: '104.16.0.1', latency: '10ms', lossRate: '0%', speed: '5.00MB/s', speedQualified: true }),
  )
  await emitNsb(
    page,
    'nsb/result',
    nsbResult({ ip: '104.16.0.2', latency: '40ms', lossRate: '10%', speed: '1.00MB/s', speedQualified: false }),
  )
  await emitNsb(
    page,
    'nsb/result',
    nsbResult({ ip: '104.16.0.3', latency: '20ms', lossRate: '0%', speed: '' }),
  )

  const ips = page.locator('.nsb-results .nsb-ip')
  await expect(ips).toHaveCount(3)
  const filters = page.locator('.nsb-results')
  const latency = filters.getByLabel('延迟上限')
  const loss = filters.getByLabel('丢包率上限')
  const speed = filters.getByLabel('网速下限')

  await latency.fill('20')
  await expect(ips).toHaveCount(1)
  await expect(ips).toHaveText('104.16.0.1')
  await latency.fill('')

  await loss.fill('0')
  await expect(ips).toHaveCount(2)
  await loss.fill('')

  await speed.fill('2')
  await expect(ips).toHaveCount(1)
  await expect(ips).toHaveText('104.16.0.1')
  await speed.fill('')
  await expect(ips).toHaveCount(3)

  // 窄屏：数值过滤工具栏不得造成页面横向溢出。
  await page.setViewportSize({ width: 390, height: 900 })
  const layout = await page.evaluate(() => {
    const element = document.querySelector<HTMLElement>('.nsb-results__filters')
    return {
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      filterOverflow: element ? element.scrollWidth - element.clientWidth : 0,
    }
  })
  expect(layout.scrollWidth).toBeLessThanOrEqual(layout.innerWidth + 1)
  expect(layout.filterOverflow).toBeLessThanOrEqual(1)

  expect(errors).toEqual([])
  await context.close()
})

test('一键测速全部失败时清空非标结果并展示持久提示条 @380px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await expect(page.locator('.nsb-results')).toContainText('104.16.0.1')
  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)

  await emitNsb(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 40,
      running: true,
      startedAt: 'nsb-fail-e2e',
    }),
  })
  await emitNsb(page, 'speed/result', testResult('104.16.0.1', 443, '0.00MB/s'))
  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      phase: '测速完成',
      startedAt: 'nsb-fail-e2e',
      params: { kind: 'all' },
      speedTotal: 1,
      speedSuccess: 0,
      speedFailed: 1,
      speedQualified: 0,
    }),
  })

  const banner = page.locator('.nsb__speed-notice')
  await expect(banner).toBeVisible()
  await expect(banner).toHaveAttribute('role', 'status')
  await expect(banner).toContainText(
    '最近一次一键测速全部失败，当前前端结果已清空，可使用“上次结果”恢复',
  )
  await expect(page.locator('.ui-toast-host')).toContainText(
    '一键测速全部失败，已清空前端结果，可使用“上次结果”恢复',
  )
  await expect(page.locator('.nsb-results')).toHaveCount(0)
  await expect(page.locator('.ui-empty__title')).toHaveText('尚无非标结果')
  // 清空结果后提示条仍常驻在结果区，关闭按钮可手动收起。
  await expect(banner.locator('.ui-notice-banner__close')).toBeVisible()
  await page.setViewportSize({ width: 320, height: 900 })
  const overflow = await page.evaluate(() => {
    const el = document.querySelector<HTMLElement>('.nsb__speed-notice')!
    const rect = el.getBoundingClientRect()
    return {
      left: rect.left,
      right: rect.right,
      scrollWidth: document.documentElement.scrollWidth,
      viewportWidth: window.innerWidth,
    }
  })
  expect(overflow.left).toBeGreaterThanOrEqual(-1)
  expect(overflow.right).toBeLessThanOrEqual(overflow.viewportWidth + 1)
  expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.viewportWidth + 1)
  await banner.locator('.ui-notice-banner__close').click()
  await expect(banner).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('扫描基准保留并叠加测速统计，复验运行中仅显示复验卡、结束后恢复主线测速卡 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await emitNsb(page, 'nsb/progress', {
    snapshot: taskSnapshot({
      label: '非标优选扫描',
      mode: 'nsb',
      phase: '扫描完成',
      percent: 100,
      resultCount: 5,
      scanTotal: 10,
      scanSuccess: 8,
      scanFailed: 2,
      dcCount: 2,
      dcInfo: 'HKG',
      running: false,
      startedAt: 'nsb-scan-e2e',
    }),
  })
  await expect(page.locator('[role="progressbar"]')).toHaveAttribute('aria-label', '非标任务进度')
  await expect(page.locator('.nsb-progress__stats')).toContainText('8/10')

  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)
  await emitNsb(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 40,
      current: 1,
      total: 2,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      dcCount: 0,
      speedTotal: 2,
      speedSuccess: 1,
      speedFailed: 0,
      speedQualified: 1,
      running: true,
      startedAt: 'nsb-speed-e2e',
    }),
  })
  const mainBar = page.locator('[role="progressbar"]')
  await expect(mainBar).toHaveAttribute('aria-label', '非标测速进度')
  await expect(mainBar).toHaveAttribute('aria-valuetext', '测速中 40%：测速成功 1/2')
  await expect(page.locator('.nsb-progress__stats')).toContainText('8/10')
  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速完成',
      percent: 100,
      current: 2,
      total: 2,
      speedTotal: 2,
      speedSuccess: 1,
      speedFailed: 0,
      speedQualified: 1,
      running: false,
      startedAt: 'nsb-speed-e2e',
    }),
  })

  await page.locator('.nsb__reallink').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'reallink/start'))?.data)).toBe(true)
  await emitNsb(page, 'reallink/progress', {
    snapshot: taskSnapshot({
      mode: 'reallink',
      phase: '复验中',
      percent: 50,
      current: 1,
      total: 2,
      running: true,
      startedAt: 'nsb-rl-e2e',
    }),
  })
  // 复验运行中：主线测速卡隐藏，仅显示独立复验卡且保留/剔除为“—”。
  await expect(page.locator('.nsb-progress--main')).toHaveCount(0)
  const reallinkCard = page.locator('.nsb-progress--reallink')
  await expect(reallinkCard).toBeVisible()
  await expect(reallinkCard.locator('[role="progressbar"]')).toHaveAttribute(
    'aria-label',
    '链路复验进度',
  )
  await expect(reallinkCard.locator('.nsb-progress__stats dd')).toHaveText(['1/2', '—', '—'])

  await emitNsb(page, 'reallink/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await emitNsb(page, 'reallink/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'reallink',
      phase: '链路复验完成',
      percent: 100,
      current: 2,
      total: 2,
      resultCount: 1,
      scanSuccess: 1,
      scanFailed: 1,
      running: false,
      startedAt: 'nsb-rl-e2e',
    }),
  })

  // 复验结束：复验卡消失，主线测速卡恢复并保留扫描基准与叠加的测速统计。
  const bars = page.locator('[role="progressbar"]')
  await expect(page.locator('.nsb-progress--reallink')).toHaveCount(0)
  await expect(bars).toHaveCount(1)
  await expect(bars).toHaveAttribute('aria-label', '非标测速进度')
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats')).toContainText('8/10')
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats')).toContainText('1/0')
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats')).toContainText('HKG（2）')

  expect(errors).toEqual([])
  await context.close()
})

test('跨路由测速结束清空/停止：日志页期间全局调度仍归属非标并去重，返回后清理与焦点一致 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsb(context)

  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.1', latency: '10ms' }))
  await expect(page.locator('.nsb-results')).toContainText('104.16.0.1')
  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)

  await page.getByRole('link', { name: '日志' }).click()
  await expect(page).toHaveURL(/\/logs$/)
  const failSnapshot = taskSnapshot({
    mode: 'speed',
    phase: '测速完成',
    running: false,
    percent: 100,
    params: { kind: 'all' },
    speedTotal: 1,
    speedSuccess: 0,
    speedFailed: 1,
    speedQualified: 0,
    startedAt: 'nsb-route-fail',
  })
  await emitNsb(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 40,
      running: true,
      startedAt: 'nsb-route-fail',
    }),
  })
  await emitNsb(page, 'speed/complete', { outcome: 'complete', snapshot: failSnapshot })
  await emitNsb(page, 'task/ended', { outcome: 'complete', snapshot: failSnapshot })
  await expect(
    page.locator('.ui-toast', {
      hasText: '一键测速全部失败，已清空前端结果，可使用“上次结果”恢复',
    }),
  ).toHaveCount(1)

  await page.getByRole('link', { name: '非标优选' }).click()
  await expect(page).toHaveURL(/\/nsb$/)
  const banner = page.locator('.nsb__speed-notice')
  await expect(banner).toBeVisible()
  await expect(page.locator('.nsb-results')).toHaveCount(0)
  await expect(page.locator('.ui-empty__title')).toHaveText('尚无非标结果')

  // 键盘关闭提示条后焦点落到非标结果区（非 body）。
  const close = banner.locator('.ui-notice-banner__close')
  await close.focus()
  await page.keyboard.press('Enter')
  await expect(banner).toHaveCount(0)
  await expect(page.locator('.nsb__results')).toBeFocused()

  // 跨路由用户停止：保留非标结果且不展示失败提示。
  await emitNsb(page, 'nsb/result', nsbResult({ ip: '104.16.0.2', latency: '12ms' }))
  await expect(page.locator('.nsb-results')).toContainText('104.16.0.2')
  await page.getByRole('link', { name: '日志' }).click()
  await expect(page).toHaveURL(/\/logs$/)
  await emitNsb(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 30,
      running: true,
      startedAt: 'nsb-route-stop',
    }),
  })
  await emitNsb(page, 'speed/complete', {
    outcome: 'stopped',
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速失败',
      running: false,
      percent: 100,
      speedQualified: 0,
      startedAt: 'nsb-route-stop',
    }),
  })
  await expect(page.locator('.ui-toast', { hasText: '任务已停止' })).toHaveCount(1)

  await page.getByRole('link', { name: '非标优选' }).click()
  await expect(page.locator('.nsb-results')).toContainText('104.16.0.2')
  await expect(page.locator('.nsb__speed-notice')).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})
