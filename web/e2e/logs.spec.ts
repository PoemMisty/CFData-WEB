import { expect, test, type BrowserContext, type Page } from '@playwright/test'

/** 日志页响应式审计宽度。 */
const WIDTHS = [320, 390, 768, 1280] as const

/**
 * 注入日志夹具：6 条 `system/log`、统计标志与内存剪贴板。
 *
 * addInitScript 会序列化回调、无法引用测试模块常量，故日志条目内联并挂到
 * `window.__logEntries`，供后续假 WebSocket 脚本读取；剪贴板写入记录到 `__copied`。
 * 覆盖 debug/info/warn/error，以及带句末点号与带路径斜杠的两句代理 userinfo。
 */
async function installLogFixtures(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    interface LogWindow {
      __copied: string[]
      __socketCount: number
      __logEntries: Array<{ time: string; level: string; scope: string; message: string }>
    }
    const flags = window as unknown as LogWindow
    flags.__copied = []
    flags.__socketCount = 0
    flags.__logEntries = [
      { time: '2026-01-01T08:09:10.000Z', level: 'debug', scope: 'geo', message: '加载地理位置' },
      { time: '2026-01-01T08:09:11.000Z', level: 'info', scope: 'task', message: '任务已启动' },
      { time: '2026-01-01T08:09:12.000Z', level: 'warn', scope: 'net', message: '网络重试中' },
      { time: '2026-01-01T08:09:13.000Z', level: 'error', scope: 'web', message: '模拟错误' },
      { time: '2026-01-01T08:09:14.000Z', level: 'info', scope: 'net', message: 'failed user:p@ss@host:1080.' },
      { time: '2026-01-01T08:09:15.000Z', level: 'info', scope: 'net', message: 'failed user:p@ss@host:1080/path' },
    ]
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          flags.__copied.push(text)
        },
      },
    })
  })
}

/**
 * 注入日志假 WebSocket 基类：打开连接后推送夹具日志，提供事件订阅/移除与关闭。
 *
 * 仅定义类并挂到 `window.__FakeSocket`；`system/log_download` 预检响应由
 * `installLogDownloadResponder` 通过原型补挂 `send`，并安装为全局 WebSocket。
 */
async function installFakeSocket(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    type Frame = { v: number; type: string; id?: string; data?: unknown }
    type Listener = (event: unknown) => void
    interface SocketWindow {
      __socketCount: number
      __logEntries: Array<{ time: string; level: string; scope: string; message: string }>
      __FakeSocket?: new (url: string) => WebSocket
    }
    const flags = window as unknown as SocketWindow
    /** 生成下行事件信封（无 id）。 */
    const eventData = (type: string, data: unknown): string =>
      JSON.stringify({ v: 2, type, data } satisfies Frame)

    class FakeSocket {
      readyState = 0
      private readonly listeners = new Map<string, Set<Listener>>()

      constructor() {
        flags.__socketCount += 1
        queueMicrotask(() => {
          if (this.readyState !== 0) return
          this.readyState = 1
          this.emit('open', {})
          for (const entry of flags.__logEntries) {
            this.emit('message', { data: eventData('system/log', entry) })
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

    flags.__FakeSocket = FakeSocket as unknown as SocketWindow['__FakeSocket']
  })
}

/**
 * 补齐日志假 WebSocket 的 `send`：收到 `system/log_download` 时延迟 300ms 回
 * `system/log_download_result`（可用性预检，含大小），并将该类安装为全局 WebSocket。
 *
 * 延迟回包用于断言 loading 期间按钮宽度与工具栏/list 布局稳定。
 */
async function installLogDownloadResponder(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    type Frame = { v: number; type: string; id?: string; data?: unknown }
    interface Instance {
      readyState: number
      emit: (type: string, event: unknown) => void
    }
    interface ResponderWindow {
      __FakeSocket: new (url: string) => WebSocket
    }
    const flags = window as unknown as ResponderWindow
    const proto = flags.__FakeSocket.prototype as unknown as {
      send?: (this: Instance, raw?: unknown) => void
    }
    proto.send = function (raw?: unknown): void {
      if (typeof raw !== 'string') return
      let frame: Frame
      try {
        frame = JSON.parse(raw) as Frame
      } catch {
        return
      }
      if (frame.type !== 'system/log_download' || !frame.id) return
      const id = frame.id
      setTimeout(() => {
        if (this.readyState !== 1) return
        this.emit('message', {
          data: JSON.stringify({
            v: 2,
            type: 'system/log_download_result',
            id,
            data: { available: true, size: 42 },
          } satisfies Frame),
        })
      }, 300)
    }
    Object.defineProperty(window, 'WebSocket', { value: flags.__FakeSocket, configurable: true })
  })
}

/** 注入日志页假后端：夹具、假 WebSocket 与下载预检响应（无需真实后端）。 */
async function installFakeBackend(context: BrowserContext): Promise<void> {
  await installLogFixtures(context)
  await installFakeSocket(context)
  await installLogDownloadResponder(context)
}

/** 收集除已知 `/ws` 握手噪声外的 console/page 错误。 */
function trackConsoleErrors(page: Page): string[] {
  const errors: string[] = []
  const isWsNoise = (text: string): boolean =>
    text.includes('WebSocket connection to') && text.includes('/ws')
  page.on('console', (message) => {
    if (message.type() === 'error' && !isWsNoise(message.text())) {
      errors.push(message.text())
    }
  })
  page.on('pageerror', (error) => {
    if (!isWsNoise(error.message)) {
      errors.push(error.message)
    }
  })
  return errors
}

/** 打开日志页并等待首批日志渲染。 */
async function openLogs(
  context: BrowserContext,
): Promise<{ page: Page; errors: string[] }> {
  await installFakeBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/logs')
  await expect(page.locator('.logs__row').first()).toBeVisible()
  // 生产 router 的标题同步应生效（meta.title 见 src/router/index.ts）。
  await expect(page).toHaveTitle('日志 · CFData-Web')
  return { page, errors }
}

test('日志渲染、级别过滤、复制、清空与 Esc 无副作用 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openLogs(context)

  await expect(page.locator('.logs__row')).toHaveCount(6)
  await expect(page.locator('.logs__count')).toContainText('已显示 6 / 共 6')

  // 句末英文点号与带路径斜杠的代理 userinfo 均已脱敏：DOM 不含密文原文。
  const listText = await page.locator('.logs__list').innerText()
  expect(listText).toContain('****@host:1080.')
  expect(listText).toContain('****@host:1080/path')
  expect(listText).not.toContain('p@ss')

  await page.getByLabel('日志级别').selectOption('error')
  await expect(page.locator('.logs__row')).toHaveCount(1)
  await expect(page.locator('.logs__row').first()).toContainText('模拟错误')
  await expect(page.locator('.logs__count')).toContainText('已显示 1 / 共 6')

  await page.getByLabel('日志级别').selectOption('all')
  await page.locator('.logs__copy').click()
  await expect
    .poll(() =>
      page.evaluate(() => (window as unknown as { __copied: string[] }).__copied.length),
    )
    .toBe(1)
  const copied = await page.evaluate(
    () => (window as unknown as { __copied: string[] }).__copied[0],
  )
  expect(copied.split('\n')).toHaveLength(6)
  expect(copied).toContain('info task 任务已启动')
  expect(copied).toContain('error web 模拟错误')
  // 复制文本同样不得泄露句末点号与路径斜杠场景的密文。
  expect(copied).toContain('****@host:1080.')
  expect(copied).toContain('****@host:1080/path')
  expect(copied).not.toContain('p@ss')

  // Esc 对本页无覆盖层可关闭，不应产生错误或改变日志。
  await page.keyboard.press('Escape')
  await expect(page.locator('.logs__row')).toHaveCount(6)

  await page.locator('.logs__clear').click()
  await expect(page.locator('.logs__row')).toHaveCount(0)
  await expect(page.locator('.logs__empty')).toContainText('暂无日志')

  expect(errors).toEqual([])
  await context.close()
})

/** 下载布局回归的桌面宽度。 */
const DOWNLOAD_WIDTHS = [1280, 1366, 1440] as const

test('下载服务端日志：原生下载文件名与布局稳定 @1280/1366/1440', async ({ browser }) => {
  for (const width of DOWNLOAD_WIDTHS) {
    const context = await browser.newContext({
      viewport: { width, height: 900 },
      acceptDownloads: true,
    })
    const { page, errors } = await openLogs(context)
    await page.evaluate(async () => {
      await document.fonts?.ready
    })
    // 静态预览服务无真实后端；拦截下载端点并返回附件响应，验证下载与布局。
    await page.route('**/logs/debug', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'text/plain; charset=utf-8',
        headers: { 'Content-Disposition': 'attachment; filename="cfdata-debug.log"' },
        body: 'server debug log\n',
      }),
    )

    const layout = (): Promise<{
      toolbarHeight: number
      listTop: number
      buttonWidth: number
    }> =>
      page.evaluate(() => {
        const toolbar = document.querySelector<HTMLElement>('.logs__toolbar')
        const list = document.querySelector<HTMLElement>('.logs__list')
        const button = document.querySelector<HTMLElement>('.logs__download')
        return {
          toolbarHeight: toolbar?.getBoundingClientRect().height ?? 0,
          listTop: list?.getBoundingClientRect().top ?? 0,
          buttonWidth: button?.getBoundingClientRect().width ?? 0,
        }
      })

    const downloadButton = page.locator('.logs__download')
    await expect(downloadButton).toBeVisible()
    await expect(downloadButton).toContainText('下载服务端日志')
    const before = await layout()

    const downloadPromise = page.waitForEvent('download')
    await downloadButton.click()
    // 假后端延迟 300ms 回包，期间应显示 spinner 且按钮宽度/工具栏/列表位置不变。
    await expect(downloadButton.locator('.ui-spinner')).toBeVisible()
    const during = await layout()

    const download = await downloadPromise
    expect(download.suggestedFilename()).toMatch(/^cfdata-debug_\d{8}_\d{6}\.log$/)
    await expect(downloadButton.locator('.ui-spinner')).toHaveCount(0)
    const after = await layout()

    for (const current of [during, after]) {
      // loading 期间内容透明占位、spinner 绝对定位，宽度与布局应逐像素稳定。
      expect(current.toolbarHeight, `${width} toolbarHeight`).toBeCloseTo(
        before.toolbarHeight,
        1,
      )
      expect(current.listTop, `${width} listTop`).toBeCloseTo(before.listTop, 1)
      expect(Math.abs(current.buttonWidth - before.buttonWidth), `${width} buttonWidth`).toBeLessThan(
        0.5,
      )
    }
    expect(errors).toEqual([])
    await context.close()
  }
})

test('日志页响应式：320/390/768/1280 × light/dark 无横向溢出与控件越界', async ({
  browser,
}) => {
  for (const width of WIDTHS) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openLogs(context)

    for (const theme of ['light', 'dark'] as const) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)

      const metrics = await page.evaluate(() => {
        const viewportWidth = window.innerWidth
        const toolbar = document.querySelector<HTMLElement>('.logs__toolbar')
        const list = document.querySelector<HTMLElement>('.logs__list')
        const count = document.querySelector<HTMLElement>('.logs__count')
        const controls = Array.from(toolbar?.querySelectorAll<HTMLElement>('select,button') ?? [])
        const overflowControls = controls
          .filter((element) => {
            const rect = element.getBoundingClientRect()
            return rect.left < -1 || rect.right > viewportWidth + 1
          })
          .map((element) => element.className)
        // 触控目标最小 24×24（WCAG 2.5.8），避免窄屏工具栏按钮过小难以点按。
        const undersizedControls = controls
          .filter((element) => {
            const rect = element.getBoundingClientRect()
            return rect.width < 24 || rect.height < 24
          })
          .map((element) => ({
            className: element.className,
            width: element.getBoundingClientRect().width,
            height: element.getBoundingClientRect().height,
          }))
        return {
          scrollWidth: document.documentElement.scrollWidth,
          viewportWidth,
          overflowControls,
          undersizedControls,
          countClipped: count ? count.scrollWidth > count.clientWidth + 1 : true,
          listScrollWidth: list?.scrollWidth ?? 0,
          listClientWidth: list?.clientWidth ?? 0,
        }
      })

      expect(metrics.scrollWidth, `${width}/${theme} scrollWidth`).toBeLessThanOrEqual(
        metrics.viewportWidth + 1,
      )
      expect(metrics.overflowControls, `${width}/${theme} 控件越界`).toEqual([])
      expect(metrics.undersizedControls, `${width}/${theme} 触控目标 <24×24`).toEqual([])
      expect(metrics.countClipped, `${width}/${theme} 计数裁剪`).toBe(false)
      expect(
        metrics.listScrollWidth,
        `${width}/${theme} 列表横向滚动`,
      ).toBeLessThanOrEqual(metrics.listClientWidth + 1)
    }

    expect(errors).toEqual([])
    await context.close()
  }
})
