import { expect, test, type BrowserContext, type Page } from '@playwright/test'
import { expectFieldResetAligned, logFieldAlignment } from './support/alignment'

/** 需要审计的配置页宽度：极窄、移动、平板断点两侧与桌面。 */
const WIDTHS = [320, 390, 768, 1280] as const

/** 配置页 tab 文案，与 SettingsView 保持一致。 */
const TABS = ['基础', '官方', '非标', '输出', '网络'] as const

/** 假后端可选行为（用于失败/重连路径）。 */
interface FakeOptions {
  /** 首次 config/get 返回 system/error，用于验证重试。 */
  failFirstGet?: boolean
  /** config/save 是否成功（默认成功）。 */
  saveSuccess?: boolean
  /** config/reset 是否成功（默认成功）。 */
  resetSuccess?: boolean
  /** 首个连接即主动下发 config/init（模拟握手后服务端主动恢复状态）。 */
  initOnFirstConnect?: boolean
  /**
   * 初始配置中 `nsb.mixed` 的字符数；缺省为空串。
   *
   * 传 `8 * 1024 * 1024 + 1` 可在浏览器上下文内构造超限大文本，避免经
   * Node→浏览器参数序列化传输 8 MiB 字符串。
   */
  mixedLength?: number
}

/**
 * 收集非 WebSocket 握手失败相关的 console/page 错误。
 *
 * 与 mobile-layout 用例保持同一放行规则：仅忽略同时含
 * `WebSocket connection to` 与 `/ws` 的握手失败；本用例注入假 WebSocket，
 * 正常情况下应无任何错误。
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

/**
 * 注入假 WebSocket 后端。
 *
 * - 响应 config/get、config/save、config/reset；
 * - 首个连接由前端主动 config/get 加载；后续重连（socketCount > 1）模拟服务端
 *   按协议主动下发 `config/init`，用于验证脏编辑保护；
 * - 暴露 `__reconnect`、`__setServerPort`、`__setServerQualified` 以及失败开关，
 *   供用例驱动重连与错误路径；
 * - fixture 与 `internal/config/defaults.go` 默认值一致。
 *
 * 说明：Playwright `addInitScript` 会把回调序列化后在浏览器执行，无法引用测试模块
 * 顶层的常量/类，因此本函数必须内联完整夹具；超过 80 行属受控例外，内部已按
 * `DEFAULT_CONFIG`、`FakeSocket`、装配逻辑分区。
 */
async function installFakeBackend(
  context: BrowserContext,
  options: FakeOptions = {},
): Promise<void> {
  await context.addInitScript((opts: FakeOptions) => {
    const DEFAULT_CONFIG = {
      schema: 2,
      mode: 'official',
      cli: false,
      scan: { mode: 'tcping' },
      official: {
        ipType: 4,
        threads: 100,
        port: 443,
        delay: 500,
        dc: '',
        speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
      },
      nsb: {
        file: '',
        sourceURL: '',
        mixed: '',
        fallbackPort: 0,
        threads: 100,
        delay: 0,
        dc: '',
        tls: true,
        compact: true,
        relink: true,
        relinkHost: 'auto',
        resultLimit: 1000,
        speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
      },
      compact: { enabled: false },
      runtime: { debug: 'false', progress: true, noColor: false, skipGeo: false },
      output: {
        export: {
          file: 'cfdata-results',
          format: 'txt',
          fields: 'compact',
          custom: '',
          ipType: 'all',
          qualified: 'all',
          v6Bracket: true,
          separator: '-',
          startRow: 1,
          endRow: 20,
          latencyMax: null,
          lossMax: null,
          speedMin: null,
        },
        github: {
          enabled: false,
          repo: '',
          branch: 'main',
          path: '',
          message: 'update cfdata results',
          token: '',
          tokenFile: '',
          upload: '',
        },
        edgeTunnel: { enabled: false, host: '', password: '', mode: 'overwrite' },
      },
      network: { dns: '223.5.5.5,8.8.8.8', dnsForced: false, proxy: '' },
    }

    type Frame = { v: number; type: string; id?: string; data?: unknown }
    type Listener = (event: unknown) => void
    interface WindowFlags {
      __savedCount: number
      __savedConfig: unknown
      __resetCount: number
      __cacheClearCount: number
      __getCount: number
      __initCount: number
      __saveSuccess: boolean
      __resetSuccess: boolean
      __failNextGet: boolean
      __reconnect: () => void
      __setServerPort: (port: number) => void
      __setServerQualified: (value: string) => void
    }

    const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T
    const flags = window as unknown as WindowFlags
    let serverConfig = clone(DEFAULT_CONFIG)
    if (typeof opts.mixedLength === 'number') {
      // 在浏览器内构造超限文本，避免大字符串跨进程序列化。
      serverConfig.nsb.mixed = 'a'.repeat(opts.mixedLength)
    }
    let currentSocket: FakeSocket | null = null
    let socketCount = 0

    flags.__savedCount = 0
    flags.__savedConfig = null
    flags.__resetCount = 0
    flags.__cacheClearCount = 0
    flags.__getCount = 0
    flags.__initCount = 0
    flags.__saveSuccess = opts.saveSuccess ?? true
    flags.__resetSuccess = opts.resetSuccess ?? true
    flags.__failNextGet = opts.failFirstGet ?? false

    /** 按协议信封回包；请求帧带 id 时原样回带。 */
    const makeReply = (frame: Frame, type: string, data: unknown): string => {
      const envelope: Frame = { v: 2, type, data }
      if (frame.id) {
        envelope.id = frame.id
      }
      return JSON.stringify(envelope)
    }

    class FakeSocket {
      readyState = 0
      private readonly listeners = new Map<string, Set<Listener>>()

      constructor() {
        socketCount += 1
        const isReconnect = socketCount > 1
        // 首连可由选项模拟服务端主动下发，用于验证“已有 init 不重复 config/get”。
        const shouldSendInit = isReconnect || (socketCount === 1 && opts.initOnFirstConnect === true)
        currentSocket = this
        queueMicrotask(() => {
          if (this.readyState !== 0) {
            return
          }
          this.readyState = 1
          this.emit('open', {})
          if (shouldSendInit) {
            // 按协议约定主动下发 config/init（连接恢复语义）。
            flags.__initCount += 1
            this.emit('message', {
              data: makeReply({ v: 2, type: 'config/init' }, 'config/init', {
                config: clone(serverConfig),
              }),
            })
          }
        })
      }

      addEventListener(type: string, handler: Listener): void {
        let set = this.listeners.get(type)
        if (!set) {
          set = new Set()
          this.listeners.set(type, set)
        }
        set.add(handler)
      }

      removeEventListener(type: string, handler: Listener): void {
        this.listeners.get(type)?.delete(handler)
      }

      send(raw: string): void {
        const frame = JSON.parse(raw) as Frame
        queueMicrotask(() => this.respond(frame))
      }

      close(): void {
        this.readyState = 3
        this.emit('close', {})
      }

      private respond(frame: Frame): void {
        const reply = (type: string, data: unknown): void => {
          this.emit('message', { data: makeReply(frame, type, data) })
        }

        if (frame.type === 'config/get') {
          flags.__getCount += 1
          if (flags.__failNextGet) {
            flags.__failNextGet = false
            reply('system/error', { message: '模拟加载失败' })
            return
          }
          reply('config/data', { config: clone(serverConfig) })
          return
        }

        if (frame.type === 'config/save') {
          const savedConfig = (frame.data as { config: typeof DEFAULT_CONFIG }).config
          flags.__savedCount += 1
          flags.__savedConfig = savedConfig
          if (!flags.__saveSuccess) {
            reply('config/saved', { success: false, message: '保存被拒绝（模拟）' })
            return
          }
          // 保存成功后服务端持有的配置与前端一致，后续重连 init 使用该值。
          serverConfig = clone(savedConfig)
          reply('config/saved', { success: true, message: '已保存' })
          return
        }

        if (frame.type === 'config/reset') {
          flags.__resetCount += 1
          if (!flags.__resetSuccess) {
            reply('config/reset_result', {
              success: false,
              deleted: [],
              missing: [],
              failed: [],
              reminder: '重置失败（模拟）',
            })
            return
          }
          serverConfig = clone(DEFAULT_CONFIG)
          reply('config/reset_result', {
            success: true,
            deleted: ['cfdata-config.json'],
            missing: [],
            failed: [],
            reminder: '已重置',
          })
        }

        if (frame.type === 'cache/clear') {
          flags.__cacheClearCount += 1
          reply('cache/clear_result', {
            success: true,
            deleted: ['ips-v4.txt'],
            missing: ['ips-v6.txt'],
            failed: [],
            reminder: '本地缓存已清理',
          })
        }
      }

      private emit(type: string, event: unknown): void {
        for (const handler of Array.from(this.listeners.get(type) ?? [])) {
          handler(event)
        }
      }
    }

    flags.__reconnect = () => currentSocket?.close()
    flags.__setServerPort = (port) => {
      serverConfig.official.port = port
    }
    flags.__setServerQualified = (value) => {
      serverConfig.output.export.qualified = value
    }

    Object.defineProperty(window, 'WebSocket', { value: FakeSocket, configurable: true })
  }, options)
}

/** 读取假后端计数与最近一次保存的端口。 */
function readFlags(page: Page): Promise<{
  saved: number
  reset: number
  cacheClear: number
  savedPort: number | null
  initCount: number
  getCount: number
}> {
  return page.evaluate(() => {
    const flags = window as unknown as {
      __savedCount: number
      __resetCount: number
      __cacheClearCount: number
      __initCount: number
      __getCount: number
      __savedConfig: { official?: { port?: number } } | null
    }
    return {
      saved: flags.__savedCount,
      reset: flags.__resetCount,
      cacheClear: flags.__cacheClearCount,
      initCount: flags.__initCount,
      getCount: flags.__getCount,
      savedPort: flags.__savedConfig?.official?.port ?? null,
    }
  })
}

/** 触发一次真实底层断开，等待 WsClient 自动重连并由假服务端下发 config/init。 */
async function forceReconnect(page: Page): Promise<void> {
  const before = (await readFlags(page)).initCount
  await page.evaluate(() => {
    ;(window as unknown as { __reconnect: () => void }).__reconnect()
  })
  await expect
    .poll(async () => (await readFlags(page)).initCount, { timeout: 10_000 })
    .toBeGreaterThan(before)
}

/** 读取假后端最近一次保存的 output.export 数值筛选字段。 */
function readSavedExport(page: Page): Promise<{
  saved: number
  latencyMax: number | null
  lossMax: number | null
  speedMin: number | null
}> {
  return page.evaluate(() => {
    const flags = window as unknown as {
      __savedCount: number
      __savedConfig: {
        output?: {
          export?: {
            latencyMax?: number | null
            lossMax?: number | null
            speedMin?: number | null
          }
        }
      } | null
    }
    const exportConfig = flags.__savedConfig?.output?.export ?? {}
    return {
      saved: flags.__savedCount,
      latencyMax: exportConfig.latencyMax ?? null,
      lossMax: exportConfig.lossMax ?? null,
      speedMin: exportConfig.speedMin ?? null,
    }
  })
}

/** 设置假服务端端口（下次重连 init 生效）。 */
async function setServerPort(page: Page, port: number): Promise<void> {
  await page.evaluate((next) => {
    ;(window as unknown as { __setServerPort: (value: number) => void }).__setServerPort(next)
  }, port)
}

/** 读取 body 的滚动锁状态。 */
function bodyOverflow(page: Page): Promise<string> {
  return page.evaluate(() => document.body.style.overflow)
}

/** 读取当前焦点元素的 href（无则返回 null）。 */
function focusedHref(page: Page): Promise<string | null> {
  return page.evaluate(() => document.activeElement?.getAttribute('href') ?? null)
}

/** 新建上下文、注入假后端并打开设置页（不等待表单）。 */
async function openSettings(
  context: BrowserContext,
  options: FakeOptions = {},
): Promise<{ page: Page; errors: string[] }> {
  await installFakeBackend(context, options)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/settings')
  return { page, errors }
}

/** 打开设置页并等待表单加载完成。 */
async function setup(
  context: BrowserContext,
  options: FakeOptions = {},
): Promise<{ page: Page; errors: string[] }> {
  const result = await openSettings(context, options)
  await result.page.waitForSelector('.settings__save')
  return result
}

/** 单个开关的几何/颜色采样（均在浏览器内由计算样式读出）。 */
interface SwitchSample {
  checked: boolean
  controlWidth: string
  controlHeight: string
  thumbWidth: string
  thumbHeight: string
  thumbTop: string
  thumbLeft: string
  transform: string
  borderWidth: string
  borderColor: [number, number, number]
  borderToken: [number, number, number]
  onToken: [number, number, number]
  thumbVsTrack: number
}

/** 带主题与 tab 来源的开关采样。 */
type SwitchSampleWithTab = SwitchSample & { theme: 'light' | 'dark'; tab: string }

/**
 * 采集当前可见 tab 内所有开关的几何与对比度数据。
 *
 * 仅读取 DOM/计算样式，不引用测试闭包；隐藏面板（`v-show`）的 rect 为 0 会被过滤。
 */
async function collectSwitchSamples(page: Page): Promise<SwitchSample[]> {
  return page.evaluate(() => {
    type Rgb = [number, number, number]
    const parse = (value: string): Rgb => {
      const hex = value.trim().match(/^#([0-9a-fA-F]{6})$/)
      if (hex) {
        const int = Number.parseInt(hex[1], 16)
        return [(int >> 16) & 0xff, (int >> 8) & 0xff, int & 0xff]
      }
      const match = value.match(/rgba?\(([^)]+)\)/)
      if (!match) {
        throw new Error(`无法解析颜色: ${value}`)
      }
      const parts = match[1].split(',').map((part) => Number.parseFloat(part.trim()))
      return [parts[0], parts[1], parts[2]]
    }
    const luminance = ([r, g, b]: Rgb): number => {
      const channel = (value: number): number => {
        const scaled = value / 255
        return scaled <= 0.03928 ? scaled / 12.92 : Math.pow((scaled + 0.055) / 1.055, 2.4)
      }
      return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
    }
    const contrast = (a: Rgb, b: Rgb): number => {
      const high = Math.max(luminance(a), luminance(b))
      const low = Math.min(luminance(a), luminance(b))
      return (high + 0.05) / (low + 0.05)
    }
    const rootStyle = getComputedStyle(document.documentElement)
    const borderToken = parse(rootStyle.getPropertyValue('--cf-border-control').trim())
    const onToken = parse(rootStyle.getPropertyValue('--cf-switch-on').trim())

    // 仅采集当前可见 tab 的开关（v-show 隐藏面板的 rect 为 0）。
    const controls = Array.from(
      document.querySelectorAll<HTMLElement>('.settings__panel .ui-switch__control'),
    ).filter((element) => element.getBoundingClientRect().width > 0)

    return controls.map((control) => {
      const thumb = control.querySelector<HTMLElement>('.ui-switch__thumb')
      if (!thumb) {
        throw new Error('开关缺少拇指')
      }
      const controlStyle = getComputedStyle(control)
      const thumbStyle = getComputedStyle(thumb)
      return {
        checked: control.getAttribute('aria-checked') === 'true',
        controlWidth: controlStyle.width,
        controlHeight: controlStyle.height,
        thumbWidth: thumbStyle.width,
        thumbHeight: thumbStyle.height,
        thumbTop: thumbStyle.top,
        thumbLeft: thumbStyle.left,
        transform: thumbStyle.transform,
        borderWidth: controlStyle.borderTopWidth,
        borderColor: parse(controlStyle.borderTopColor),
        thumbVsTrack: contrast(
          parse(thumbStyle.backgroundColor),
          parse(controlStyle.backgroundColor),
        ),
        borderToken,
        onToken,
      }
    })
  })
}

test('配置页加载回显、校验阻止保存、修正后保存成功 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  await expect(page.getByLabel('运行模式')).toHaveValue('official')
  const officialTab = page.getByRole('tab', { name: '官方' })
  await officialTab.click()
  await expect(officialTab).toHaveAttribute('aria-selected', 'true')
  await expect(officialTab).toHaveAttribute('tabindex', '0')
  await expect(officialTab).toHaveAttribute('aria-controls', 'settings-tabs-panel-official')
  const panel = page.locator('#settings-tabs-panel-official')
  await expect(panel).toHaveAttribute('role', 'tabpanel')
  await expect(panel).toHaveAttribute('aria-labelledby', 'settings-tabs-tab-official')
  const port = page.locator('[data-path="official.port"] select')
  await expect(port).toHaveValue('443')
  // 端口下拉仅提供 v1 兼容的 13 个官方端口。
  await expect(port.locator('option')).toHaveCount(13)
  await expect(port.locator('option').first()).toHaveText('443 (HTTPS，默认)')

  // 后端下发非官方端口时：保留原值并以禁用兜底项展示；保存被本地校验拦截且聚焦该字段。
  await setServerPort(page, 1234)
  await forceReconnect(page)
  await expect(port).toHaveValue('1234')
  await expect(port.locator('option:checked')).toHaveText('不支持的端口 1234')
  await expect(port.locator('option:checked')).toBeDisabled()
  await page.locator('.settings__save').click()
  await expect(page.getByRole('alert')).toContainText('需要修正')
  await expect(page.getByRole('alert')).toContainText('官方端口仅支持')
  await expect(port).toBeFocused()
  expect((await readFlags(page)).saved).toBe(0)

  // 选择合法端口后保存成功，脏标记清除且后端收到 8443。
  await port.selectOption('8443')
  await page.locator('.settings__save').click()
  await expect.poll(async () => (await readFlags(page)).saved).toBe(1)
  const flags = await readFlags(page)
  expect(flags.savedPort).toBe(8443)
  await expect(page.locator('.settings__head-badges')).not.toContainText('未保存')

  expect(errors).toEqual([])
  await context.close()
})

test('nsb.mixed 超 8 MiB 阻止保存、切到非标页并聚焦 textarea 展示内联错误 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const limit = 8 * 1024 * 1024 + 1
  const { page, errors } = await setup(context, { mixedLength: limit })

  // 初始停在基础页；超限值应经 config/data 回填并触发保存前本地校验。
  await expect
    .poll(() =>
      page.evaluate(() => {
        const el = document.querySelector<HTMLTextAreaElement>(
          '[data-path="nsb.mixed"] textarea',
        )
        return el?.value.length ?? 0
      }),
    )
    .toBe(limit)
  await page.locator('.settings__save').click()

  await expect(page.getByRole('alert')).toContainText('混合输入超过 8 MiB 上限')
  await expect(page.getByRole('tab', { name: '非标' })).toHaveAttribute('aria-selected', 'true')
  const textarea = page.locator('[data-path="nsb.mixed"] textarea')
  await expect(textarea).toHaveAttribute('aria-invalid', 'true')
  await expect(textarea).toBeFocused()
  await expect(page.locator('#settings-tabs-panel-nsb')).toContainText('混合输入超过 8 MiB 上限')
  const alertId = await textarea.getAttribute('aria-describedby')
  expect(alertId).toBeTruthy()
  await expect(page.locator(`#${alertId}`)).toHaveText('混合输入超过 8 MiB 上限')
  expect((await readFlags(page)).saved).toBe(0)
  expect(errors).toEqual([])
  await context.close()
})

test('敏感字段使用密码输入且重置需确认 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  await page.getByRole('tab', { name: '输出' }).click()
  await expect(page.getByLabel('Token', { exact: true })).toHaveAttribute('type', 'password')
  await expect(page.getByLabel('密码', { exact: true })).toHaveAttribute('type', 'password')

  // 重置需二次确认：确认前不发送 config/reset。
  await page.locator('.settings__reset').click()
  await expect(page.getByRole('dialog')).toBeVisible()
  expect((await readFlags(page)).reset).toBe(0)
  await page.locator('[data-confirm-reset]').click()
  await expect.poll(async () => (await readFlags(page)).reset).toBe(1)
  await expect(page.locator('.ui-empty__title')).toHaveText('配置已重置')
  // 空状态替换表单后焦点应落到“重新加载”，而非 body。
  await expect
    .poll(() =>
      page.evaluate(
        () => document.activeElement?.classList.contains('settings__reload') ?? false,
      ),
    )
    .toBe(true)

  // 重新加载后表单恢复。
  await page.getByRole('button', { name: '重新加载' }).click()
  await expect(page.locator('.settings__save')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('清理本地缓存需确认且不重置配置 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  // 确认前不发送 cache/clear。
  await page.locator('[data-clear-cache]').first().click()
  await expect(page.getByRole('dialog', { name: '清理本地缓存' })).toBeVisible()
  expect((await readFlags(page)).cacheClear).toBe(0)
  await page.locator('[data-confirm-cache-clear]').click()
  await expect.poll(async () => (await readFlags(page)).cacheClear).toBe(1)

  // 清理缓存不改变当前配置：保存按钮仍在，且未触发 config/reset。
  await expect(page.locator('.settings__save')).toBeVisible()
  expect((await readFlags(page)).reset).toBe(0)

  expect(errors).toEqual([])
  await context.close()
})

test('设置页官方/非标测速网址 ↺ 与下拉控件同高对齐、hint 在下方 @320/375/414/1280', async ({
  browser,
}) => {
  for (const width of [320, 375, 414, 1280] as const) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await setup(context)
    const themes = width === 1280 ? (['light', 'dark'] as const) : (['light'] as const)
    for (const theme of themes) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)

      // 设置页 → 官方设置（OfficialSettings → SpeedFields → SpeedUrlField）。
      await page.getByRole('tab', { name: '官方' }).click()
      const officialField = page.locator(
        '#settings-tabs-panel-official .speed-url-field',
      )
      await expect(officialField).toBeVisible()
      logFieldAlignment(
        `settings/official/${width}/${theme}`,
        await expectFieldResetAligned(officialField),
      )

      // 设置页 → 非标设置（NsbSettings → SpeedFields → 同一 SpeedUrlField）。
      await page.getByRole('tab', { name: '非标' }).click()
      const nsbField = page.locator('#settings-tabs-panel-nsb .speed-url-field')
      await expect(nsbField).toBeVisible()
      logFieldAlignment(
        `settings/nsb/${width}/${theme}`,
        await expectFieldResetAligned(nsbField),
      )
    }
    expect(errors).toEqual([])
    await context.close()
  }
})

test('链路复验 ↺ 与下拉控件同高对齐、hint 在下方 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)
  await page.getByRole('tab', { name: '非标' }).click()

  const control = page.locator('.relink-field__select .ui-select__control')
  const reset = page.locator('.relink-field__reset')
  await expect(control).toBeVisible()
  await expect(reset).toBeVisible()
  const controlBox = await control.boundingBox()
  const resetBox = await reset.boundingBox()
  expect(controlBox).not.toBeNull()
  expect(resetBox).not.toBeNull()
  // ↺ 与选择框控件同顶同高（允许 1px 亚像素误差），不再与下方 hint 底部对齐。
  expect(Math.abs(resetBox!.y - controlBox!.y)).toBeLessThanOrEqual(1)
  expect(Math.abs(resetBox!.height - controlBox!.height)).toBeLessThanOrEqual(1)

  // hint 仍在控件下方，不夹在行内。
  const hint = page.locator('.relink-field__select .ui-select__message')
  await expect(hint).toBeVisible()
  const hintBox = await hint.boundingBox()
  expect(hintBox).not.toBeNull()
  expect(hintBox!.y).toBeGreaterThanOrEqual(controlBox!.y + controlBox!.height)

  expect(errors).toEqual([])
  await context.close()
})

test('保存失败展示后端消息并保留脏标记 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context, { saveSuccess: false })

  await page.getByRole('tab', { name: '官方' }).click()
  await page.locator('[data-path="official.port"] select').selectOption('8443')
  await page.locator('.settings__save').click()

  await expect.poll(async () => (await readFlags(page)).saved).toBe(1)
  await expect(page.locator('.settings__error-banner')).toContainText('保存被拒绝（模拟）')
  await expect(page.locator('.settings__head-badges')).toContainText('未保存')

  // 关闭错误横幅：清除 lastError，焦点回到标题。
  await page.locator('.settings__error-banner').getByRole('button', { name: '关闭' }).click()
  await expect(page.locator('.settings__error-banner')).toHaveCount(0)
  await expect
    .poll(() => page.evaluate(() => document.activeElement?.tagName ?? ''))
    .toBe('H1')

  expect(errors).toEqual([])
  await context.close()
})

test('重置失败保留配置并展示错误 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context, { resetSuccess: false })

  await page.locator('.settings__reset').click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.locator('[data-confirm-reset]').click()

  await expect.poll(async () => (await readFlags(page)).reset).toBe(1)
  await expect(page.locator('.settings__error-banner')).toContainText('重置失败（模拟）')
  // 失败不得清空表单。
  await expect(page.locator('.settings__save')).toBeVisible()
  await expect(page.locator('.ui-empty__title')).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('首次加载失败后可重试成功 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openSettings(context, { failFirstGet: true })

  await expect(page.getByText('加载失败：模拟加载失败')).toBeVisible()
  await page.getByRole('button', { name: '重试' }).click()
  await expect(page.locator('.settings__save')).toBeVisible()
  await expect(page.getByLabel('运行模式')).toHaveValue('official')

  expect(errors).toEqual([])
  await context.close()
})

test('已加载后手动重载失败显示错误横幅，再次重载成功清除 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  // 下次 config/get 失败：表单仍保持可见，但应展示错误横幅。
  await page.evaluate(() => {
    ;(window as unknown as { __failNextGet: boolean }).__failNextGet = true
  })
  await page.locator('.settings__actions').getByRole('button', { name: '重新加载' }).click()
  await expect(page.locator('.settings__error-banner')).toContainText('模拟加载失败')
  await expect(page.locator('.settings__save')).toBeVisible()

  // 再次重载成功：横幅清除。
  await page.locator('.settings__actions').getByRole('button', { name: '重新加载' }).click()
  await expect(page.locator('.settings__error-banner')).toHaveCount(0)
  await expect(page.locator('.settings__save')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('重连保留未保存编辑并提示，非脏时应用服务端配置 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  // 初始加载走一次显式 config/get；后续重连应依赖 config/init，不再重复请求。
  const initialGets = (await readFlags(page)).getCount
  expect(initialGets).toBe(1)

  await page.getByRole('tab', { name: '官方' }).click()
  const port = page.locator('[data-path="official.port"] select')
  await port.selectOption('8443')
  await expect(page.locator('.settings__head-badges')).toContainText('未保存')

  // 服务端默认 443；重连 init 不得覆盖未保存的 8443。
  await forceReconnect(page)
  await expect(port).toHaveValue('8443')
  await expect(page.locator('.settings__head-badges')).toContainText('未保存')
  await expect(page.locator('.settings__notice')).toContainText('已保留当前编辑')
  // 已收到 config/init 时不得再发 config/get。
  expect((await readFlags(page)).getCount).toBe(initialGets)

  // 手动关闭提示后焦点回到标题，而非 body。
  await page.locator('.settings__notice').getByRole('button', { name: '知道了' }).click()
  await expect(page.locator('.settings__notice')).toHaveCount(0)
  await expect
    .poll(() => page.evaluate(() => document.activeElement?.tagName ?? ''))
    .toBe('H1')

  // 保存成功后脏标记与提示均清除。
  await page.locator('.settings__save').click()
  await expect.poll(async () => (await readFlags(page)).saved).toBe(1)
  await expect(page.locator('.settings__head-badges')).not.toContainText('未保存')
  await expect(page.locator('.settings__notice')).toHaveCount(0)

  // 非脏状态下重连应应用服务端新值。
  await setServerPort(page, 2053)
  await forceReconnect(page)
  await expect(port).toHaveValue('2053')
  await expect(page.locator('.settings__head-badges')).not.toContainText('未保存')
  expect((await readFlags(page)).getCount).toBe(initialGets)

  expect(errors).toEqual([])
  await context.close()
})

test('首连即收到 config/init 时不重复请求 config/get @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context, { initOnFirstConnect: true })

  // 服务端主动 init 已回显：不应再发 config/get。
  expect((await readFlags(page)).getCount).toBe(0)
  expect((await readFlags(page)).initCount).toBe(1)
  await expect(page.getByLabel('运行模式')).toHaveValue('official')
  await page.getByRole('tab', { name: '官方' }).click()
  await expect(page.locator('[data-path="official.port"] select')).toHaveValue('443')

  expect(errors).toEqual([])
  await context.close()
})

test('空 qualified 下拉显示可见的“未指定”选项 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  await page.getByRole('tab', { name: '输出' }).click()
  const qualified = page.getByLabel('合格筛选')
  await qualified.selectOption('')
  await expect(qualified).toHaveValue('')
  await expect(qualified.locator('option:checked')).toHaveText('未指定')

  expect(errors).toEqual([])
  await context.close()
})

test('输出数值筛选三键：空=null、0 保留、非整数拦截并可回显 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  await page.getByRole('tab', { name: '输出' }).click()
  const latency = page.locator('[data-path="output.export.latencyMax"] input')
  const loss = page.locator('[data-path="output.export.lossMax"] input')
  const speed = page.locator('[data-path="output.export.speedMin"] input')

  // 首次保存正数/小数，后端收到对应数值。
  await latency.fill('120')
  await loss.fill('10')
  await speed.fill('2.5')
  await page.locator('.settings__save').click()
  await expect.poll(async () => (await readSavedExport(page)).saved).toBe(1)
  const first = await readSavedExport(page)
  expect(first.latencyMax).toBe(120)
  expect(first.lossMax).toBe(10)
  expect(first.speedMin).toBe(2.5)

  // 0 保留、空写为 null。
  await latency.fill('0')
  await loss.fill('0')
  await speed.fill('')
  await page.locator('.settings__save').click()
  await expect.poll(async () => (await readSavedExport(page)).saved).toBe(2)
  const second = await readSavedExport(page)
  expect(second.latencyMax).toBe(0)
  expect(second.lossMax).toBe(0)
  expect(second.speedMin).toBeNull()

  // 非整数延迟上限被本地校验拦截，不发送 config/save。
  await latency.fill('1.5')
  await page.locator('.settings__save').click()
  await expect(page.getByRole('alert')).toContainText('延迟上限')
  expect((await readSavedExport(page)).saved).toBe(2)

  // 修正后保存成功并回显。
  await latency.fill('90')
  await page.locator('.settings__save').click()
  await expect.poll(async () => (await readSavedExport(page)).saved).toBe(3)
  await expect(latency).toHaveValue('90')

  expect(errors).toEqual([])
  await context.close()
})

test('dirty 时站内导航弹确认，留在本页与离开均正确 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)

  await page.getByLabel('运行模式').selectOption('nsb')
  await expect(page.locator('.settings__head-badges')).toContainText('未保存')

  // 第一次导航：弹确认并停留在本页。
  await page.locator('.app-nav__link', { hasText: '日志' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page).toHaveURL(/\/settings$/)
  await page.locator('[data-cancel-discard]').click()
  await expect(page.getByRole('dialog')).toBeHidden()
  await expect(page).toHaveURL(/\/settings$/)
  await expect(page.locator('.settings__head-badges')).toContainText('未保存')

  // 第二次导航：确认放弃后离开。
  await page.locator('.app-nav__link', { hasText: '日志' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.locator('[data-confirm-discard]').click()
  await expect(page).toHaveURL(/\/logs$/)

  expect(errors).toEqual([])
  await context.close()
})

test('覆盖层栈合成回归（DOM click 触发）：Esc LIFO、Tab 圈闭与滚动锁 @390px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 390, height: 900 } })
  const { page, errors } = await setup(context)
  const menu = page.locator('.app-header__menu')
  const nav = page.locator('.app-nav')
  const main = page.locator('.app-main')
  const dialog = page.getByRole('dialog')

  await menu.click()
  await expect(nav).toHaveClass(/is-open/)
  await expect(main).toHaveAttribute('inert', /.*/)
  await expect.poll(() => bodyOverflow(page)).toBe('hidden')
  await expect.poll(() => focusedHref(page)).toBe('/')

  // 抽屉打开时正文为 inert，真实用户无法用指针点到重置按钮；用 DOM click 触发
  // 同一 Vue handler，合成“抽屉在下、Modal 在上”状态，专门回归覆盖层栈的 Esc LIFO、
  // Tab 圈闭与滚动锁计数（该双层状态真实用户不可达）。
  await page.evaluate(() => {
    document.querySelector<HTMLButtonElement>('.settings__reset')?.click()
  })
  await expect(dialog).toBeVisible()
  await expect(nav).toHaveClass(/is-open/)
  await expect(main).toHaveAttribute('inert', /.*/)
  await expect.poll(() => bodyOverflow(page)).toBe('hidden')

  // Tab/Shift+Tab 只约束 Modal，不会进入抽屉或正文。
  for (const key of ['Tab', 'Tab', 'Shift+Tab', 'Tab']) {
    await page.keyboard.press(key)
  }
  const focusInsideModal = await page.evaluate(() => {
    const active = document.activeElement
    return active instanceof HTMLElement && !!active.closest('.ui-modal__panel')
  })
  const focusOutsideDrawer = await page.evaluate(() => {
    const active = document.activeElement
    return !(active instanceof HTMLElement) || !active.closest('.app-nav')
  })
  expect(focusInsideModal).toBe(true)
  expect(focusOutsideDrawer).toBe(true)

  // Esc 只关闭 Modal：抽屉仍开、滚动锁仍由抽屉持有。
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(nav).toHaveClass(/is-open/)
  await expect.poll(() => bodyOverflow(page)).toBe('hidden')
  // 焦点归还 Modal 打开前的抽屉导航链接；main 为 inert，重置按钮不可聚焦，
  // 因此回到该链接是正确语义（而非 inert 中的重置按钮）。
  await expect.poll(() => focusedHref(page)).toBe('/')

  // 再次打开并用 Modal 关闭按钮关闭，抽屉仍保持打开。
  await page.evaluate(() => {
    document.querySelector<HTMLButtonElement>('.settings__reset')?.click()
  })
  await expect(dialog).toBeVisible()
  await dialog.getByRole('button', { name: '关闭' }).click()
  await expect(dialog).toBeHidden()
  await expect(nav).toHaveClass(/is-open/)
  await expect.poll(() => bodyOverflow(page)).toBe('hidden')

  // 最后 Esc 关闭抽屉：恢复滚动锁并把焦点归还汉堡。
  await page.keyboard.press('Escape')
  await expect(nav).not.toHaveClass(/is-open/)
  await expect.poll(() => bodyOverflow(page)).toBe('')
  await expect
    .poll(() =>
      page.evaluate(() => document.activeElement?.classList.contains('app-header__menu') ?? false),
    )
    .toBe(true)

  expect(errors).toEqual([])
  await context.close()
})

test('关闭重连提示不改变滚动位置且焦点回到标题 @390px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 390, height: 480 } })
  const { page, errors } = await setup(context)

  await page.getByRole('tab', { name: '官方' }).click()
  await page.locator('[data-path="official.port"] select').selectOption('8443')
  await forceReconnect(page)
  await expect(page.locator('.settings__notice')).toContainText('已保留当前编辑')

  // 滚到下方后关闭顶部横幅；用 DOM click 避免 Playwright 自动滚入视口干扰断言。
  // 取较小偏移，避免横幅移除后页面变短导致滚动位置被浏览器钳制。
  const scrollBefore = await page.evaluate(() => {
    const max = document.documentElement.scrollHeight - window.innerHeight
    window.scrollTo(0, Math.min(100, max))
    return window.scrollY
  })
  expect(scrollBefore).toBeGreaterThan(0)
  await page.evaluate(() => {
    document
      .querySelector<HTMLButtonElement>('.settings__notice .settings__banner-dismiss')
      ?.click()
  })

  await expect(page.locator('.settings__notice')).toHaveCount(0)
  await expect
    .poll(() => page.evaluate(() => document.activeElement?.tagName ?? ''))
    .toBe('H1')
  // preventScroll：焦点到页面标题时不得跳回顶部。
  expect(await page.evaluate(() => window.scrollY)).toBe(scrollBefore)

  expect(errors).toEqual([])
  await context.close()
})

test('开关几何与对比度：44×24/18×18、OFF 2px、ON translateX(20px)、ON/OFF ≥3:1（light/dark） @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await setup(context)
  // 关闭过渡，避免切换主题后立即读取到中间色值。
  await page.addStyleTag({
    content: '*,*::before,*::after{transition:none!important;animation:none!important}',
  })

  const offSamples: SwitchSampleWithTab[] = []
  const onSamples: SwitchSampleWithTab[] = []

  for (const theme of ['light', 'dark'] as const) {
    await page.evaluate((next) => {
      document.documentElement.dataset.theme = next
    }, theme)

    for (const tab of TABS) {
      await page.getByRole('tab', { name: tab }).click()

      for (const sample of await collectSwitchSamples(page)) {
        const record: SwitchSampleWithTab = { theme, tab, ...sample }
        if (sample.checked) {
          onSamples.push(record)
        } else {
          offSamples.push(record)
        }
      }
    }
  }

  expect(offSamples.length, '应至少有一个 OFF 开关').toBeGreaterThan(0)
  expect(onSamples.length, '应至少有一个 ON 开关').toBeGreaterThan(0)

  for (const sample of [...offSamples, ...onSamples]) {
    const label = `${sample.theme}/${sample.tab}/${sample.checked ? 'ON' : 'OFF'}`
    expect(sample.controlWidth, `${label} control 宽`).toBe('44px')
    expect(sample.controlHeight, `${label} control 高`).toBe('24px')
    expect(sample.thumbWidth, `${label} thumb 宽`).toBe('18px')
    expect(sample.thumbHeight, `${label} thumb 高`).toBe('18px')
    expect(sample.borderWidth, `${label} 边框宽度`).toBe('1px')
  }

  for (const sample of offSamples) {
    const label = `${sample.theme}/${sample.tab}/OFF`
    // OFF：thumb 偏移 2px，边框来自 --cf-border-control，拇指对轨道 ≥3:1。
    expect(sample.thumbTop, `${label} thumb top`).toBe('2px')
    expect(sample.thumbLeft, `${label} thumb left`).toBe('2px')
    expect(sample.borderColor, `${label} 边框颜色`).toEqual(sample.borderToken)
    expect(sample.thumbVsTrack, `${label} thumbVsTrack`).toBeGreaterThanOrEqual(3)
  }

  for (const sample of onSamples) {
    const label = `${sample.theme}/${sample.tab}/ON`
    // ON：位移固定 20px，边框/轨道来自 --cf-switch-on，拇指对轨道 ≥3:1。
    expect(sample.transform, `${label} 位移`).toBe('matrix(1, 0, 0, 1, 20, 0)')
    expect(sample.borderColor, `${label} 边框颜色`).toEqual(sample.onToken)
    expect(sample.thumbVsTrack, `${label} thumbVsTrack`).toBeGreaterThanOrEqual(3)
  }

  expect(errors).toEqual([])
  await context.close()
})

test('重置成功后的空状态操作按钮间距清晰且不重叠 @1280/390/320', async ({ browser }) => {
  for (const width of [1280, 390, 320] as const) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await setup(context)

    await page.locator('.settings__reset').click()
    await expect(page.getByRole('dialog')).toBeVisible()
    await page.locator('[data-confirm-reset]').click()
    await expect(page.locator('.ui-empty__title')).toHaveText('配置已重置')

    const reload = page.locator('.settings__reload')
    const clear = page.locator('.settings__clear-cache')
    await expect(reload).toBeVisible()
    await expect(clear).toBeVisible()
    const reloadBox = await reload.boundingBox()
    const clearBox = await clear.boundingBox()
    expect(reloadBox).not.toBeNull()
    expect(clearBox).not.toBeNull()

    // 同排（纵向区间相交）时要求右/左间距 ≥8px；窄屏换行时则要求垂直间距 ≥8px，任何情况均不得重叠。
    const sameRow = reloadBox!.y < clearBox!.y + clearBox!.height &&
      clearBox!.y < reloadBox!.y + reloadBox!.height
    if (sameRow) {
      const horizontalGap = clearBox!.x - (reloadBox!.x + reloadBox!.width)
      expect(horizontalGap, `${width}px 横排按钮间距`).toBeGreaterThanOrEqual(8)
    } else {
      const verticalGap = clearBox!.y - (reloadBox!.y + reloadBox!.height)
      expect(verticalGap, `${width}px 换行按钮间距`).toBeGreaterThanOrEqual(8)
    }

    expect(errors).toEqual([])
    await context.close()
  }
})

test('配置页响应式：320/390/768/1280 × light/dark 无横向溢出与裁剪', async ({ browser }) => {
  for (const width of WIDTHS) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await setup(context)

    for (const theme of ['light', 'dark'] as const) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)

      for (const tab of TABS) {
        await page.getByRole('tab', { name: tab }).click()
        const metrics = await page.evaluate(() => {
          const viewportWidth = window.innerWidth
          const controls = Array.from(
            document.querySelectorAll<HTMLElement>(
              '.settings__panel .ui-input__control, .settings__panel .ui-select__control',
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
              '.settings__panel .ui-input__label, .settings__panel .ui-select__label',
            ),
          )
            .filter((element) => element.scrollWidth > element.clientWidth + 1)
            .map((element) => element.textContent ?? '')
          return {
            scrollWidth: document.documentElement.scrollWidth,
            viewportWidth,
            overflowControls,
            clippedLabels,
          }
        })

        expect(metrics.scrollWidth, `${width}/${theme}/${tab} scrollWidth`).toBeLessThanOrEqual(
          metrics.viewportWidth + 1,
        )
        expect(metrics.overflowControls, `${width}/${theme}/${tab} 控件溢出`).toEqual([])
        expect(metrics.clippedLabels, `${width}/${theme}/${tab} 标签裁剪`).toEqual([])
      }
    }

    expect(errors).toEqual([])
    await context.close()
  }
})
