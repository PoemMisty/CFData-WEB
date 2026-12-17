import { expect, test, type BrowserContext, type Page } from '@playwright/test'

/** 假后端可选行为。 */
interface FakeOptions {
  /** 初始持久化配置中的 `network.proxy`（原样展示，便于用户编辑）。 */
  configProxy?: string
  /** `proxy/set` 是否成功。 */
  setSuccess?: boolean
  /** `proxy/set` 回执消息（可含 userinfo，用于验证脱敏）。 */
  setMessage?: string
}

/** 已发送帧记录。 */
interface SentFrame {
  v: number
  type: string
  id?: string
  data?: unknown
}

/** 假后端初始化脚本入参：测试选项与预构建的初始配置。 */
interface FakeInitPayload {
  options: FakeOptions
  config: Record<string, unknown>
}

/** 构建假后端初始配置；放在测试进程侧，避免初始化脚本内联大段常量。 */
function buildFakeConfig(opts: FakeOptions): Record<string, unknown> {
  return {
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
      fallbackPort: 0,
      threads: 100,
      delay: 0,
      dc: '',
      tls: true,
      compact: true,
      relink: true,
      relinkHost: '',
      resultLimit: 1000,
      speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
    },
    compact: { enabled: false },
    runtime: { debug: 'false', progress: true, noColor: false, skipGeo: false },
    output: {
      export: {
        file: '',
        format: 'txt',
        fields: '',
        custom: '',
        ipType: 'all',
        qualified: 'all',
        v6Bracket: false,
        separator: '-',
        startRow: 1,
        endRow: 0,
      },
      github: {
        enabled: false,
        repo: '',
        branch: '',
        path: '',
        message: '',
        token: '',
        tokenFile: '',
        upload: '',
      },
      edgeTunnel: { enabled: false, host: '', password: '', mode: 'overwrite' },
    },
    network: { dns: '', dnsForced: false, proxy: opts.configProxy ?? '' },
  }
}

/**
 * 注入假后端共享状态与断连控制。
 *
 * 该回调会被 Playwright 序列化后在页面执行，不能引用测试模块变量，故类型与状态
 * 在回调内自建；状态挂在页面私有属性 `__fakeState` 上供第二段 WebSocket 脚本读取。
 */
function installFakeState(payload: FakeInitPayload): void {
  type Frame = { v: number; type: string; id?: string; data?: unknown }
  interface SocketLike {
    close: () => void
  }
  interface FakeState {
    options: FakeOptions
    config: Record<string, unknown>
    blocked: boolean
    current: SocketLike | null
    reply: (frame: Frame, type: string, data: unknown) => string
    respond: (frame: Frame, emit: (type: string, event: unknown) => void) => void
  }
  interface WindowFlags {
    __frames: Frame[]
    __drop: () => void
    __fakeState?: FakeState
  }

  const flags = window as unknown as WindowFlags
  flags.__frames = []
  const reply = (frame: Frame, type: string, data: unknown): string => {
    const envelope: Frame = { v: 2, type, data }
    if (frame.id) {
      envelope.id = frame.id
    }
    return JSON.stringify(envelope)
  }
  const respond = (frame: Frame, emit: (type: string, event: unknown) => void): void => {
    if (frame.type === 'config/get') {
      emit('message', { data: reply(frame, 'config/data', { config: payload.config }) })
      return
    }
    if (frame.type === 'proxy/get') {
      emit('message', {
        data: reply(frame, 'proxy/data', { proxy: 'socks5://user:p@ss@host:1080' }),
      })
      return
    }
    if (frame.type === 'proxy/set') {
      const success = payload.options.setSuccess ?? true
      emit('message', {
        data: reply(frame, 'proxy/saved', {
          success,
          message: payload.options.setMessage ?? (success ? '已应用' : '代理不可用'),
        }),
      })
    }
  }
  const state: FakeState = {
    options: payload.options,
    config: payload.config,
    blocked: false,
    current: null,
    reply,
    respond,
  }
  Object.defineProperty(flags, '__fakeState', { value: state, configurable: true })
  flags.__drop = () => {
    state.blocked = true
    state.current?.close()
  }
}

/**
 * 注入代理相关假 WebSocket 类。
 *
 * 同样作为序列化初始化脚本独立执行，只通过 `window.__fakeState` 读取配置、选项与
 * 断连状态；必须注册在 `installFakeState` 之后。
 */
function installFakeSocket(): void {
  type Frame = { v: number; type: string; id?: string; data?: unknown }
  type Listener = (event: unknown) => void
  interface SocketLike {
    close: () => void
  }
  interface FakeState {
    options: FakeOptions
    config: Record<string, unknown>
    blocked: boolean
    current: SocketLike | null
    reply: (frame: Frame, type: string, data: unknown) => string
    respond: (frame: Frame, emit: (type: string, event: unknown) => void) => void
  }
  interface WindowFlags {
    __frames: Frame[]
    __fakeState: FakeState
  }

  const flags = window as unknown as WindowFlags
  const state = flags.__fakeState

  class FakeSocket implements SocketLike {
    readyState = 0
    private readonly listeners = new Map<string, Set<Listener>>()

    constructor() {
      state.current = this
      if (state.blocked) {
        return
      }
      queueMicrotask(() => {
        if (this.readyState !== 0) {
          return
        }
        this.readyState = 1
        this.emit('open', {})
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
      flags.__frames.push(frame)
      queueMicrotask(() => state.respond(frame, (type, event) => this.emit(type, event)))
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

  Object.defineProperty(window, 'WebSocket', { value: FakeSocket, configurable: true })
}

/**
 * 注入代理相关假 WebSocket。
 *
 * `addInitScript` 会序列化回调，无法引用测试模块常量，故夹具拆为两段自包含脚本：
 * 先建立配置/状态与断连入口，再安装 FakeSocket；两段都只依赖页面 `window`。
 * 响应 `config/get`、`proxy/get`、`proxy/set`，并把上行帧记录到 `window.__frames`。
 * 暴露 `__drop` 切断连接并阻止后续重连成功，用于验证未连接禁用路径。
 */
async function installFakeBackend(context: BrowserContext, options: FakeOptions = {}): Promise<void> {
  const payload: FakeInitPayload = { options, config: buildFakeConfig(options) }
  await context.addInitScript(installFakeState, payload)
  await context.addInitScript(installFakeSocket)
}

/** 收集全量 console 文本，并单独汇总除 `/ws` 握手噪声外的 console/page 错误。 */
function trackConsole(page: Page): { errors: string[]; consoleTexts: string[] } {
  const errors: string[] = []
  const consoleTexts: string[] = []
  const isWsNoise = (text: string): boolean =>
    text.includes('WebSocket connection to') && text.includes('/ws')
  page.on('console', (message) => {
    // 全量收集（含 handshake 噪声），用于断言敏感串从未出现在 console。
    consoleTexts.push(message.text())
    if (message.type() === 'error' && !isWsNoise(message.text())) {
      errors.push(message.text())
    }
  })
  page.on('pageerror', (error) => {
    if (!isWsNoise(error.message)) {
      errors.push(error.message)
    }
  })
  return { errors, consoleTexts }
}

/** 打开设置页并切到“网络” tab，等待运行时应用区块可见。 */
async function openNetwork(
  context: BrowserContext,
  options: FakeOptions = {},
): Promise<{ page: Page; errors: string[]; consoleTexts: string[] }> {
  await installFakeBackend(context, options)
  const page = await context.newPage()
  const { errors, consoleTexts } = trackConsole(page)
  await page.goto('/settings')
  await page.getByRole('tab', { name: '网络' }).click()
  await expect(page.locator('.network-proxy__read')).toBeVisible()
  // 页面就绪后主动写一条良性 console 输出，保证全量收集非空；否则空集会让
  // 敏感串 `not.toContain` 断言无判别力地通过。该输出不含任何 userinfo。
  await page.evaluate(() => console.debug('fixture-ready'))
  return { page, errors, consoleTexts }
}

/**
 * 断言 console 全量收集有效且不含代理敏感串。
 *
 * 先要求收集非空（由 `openNetwork` 的良性输出保证），确保后续 `not.toContain`
 * 有实际判别力；再断言全量文本不含 `p@ss`/`user:pass`。
 */
function expectNoSensitiveConsole(consoleTexts: string[]): void {
  expect(consoleTexts.length).toBeGreaterThan(0)
  const text = consoleTexts.join('\n')
  expect(text).not.toContain('p@ss')
  expect(text).not.toContain('user:pass')
}

/** 读取已发送帧。 */
function sentFrames(page: Page): Promise<SentFrame[]> {
  return page.evaluate(() => (window as unknown as { __frames: SentFrame[] }).__frames)
}

test('读取生效代理：proxy/get 带 id 与空 data，展示脱敏 userinfo @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors, consoleTexts } = await openNetwork(context)

  await page.locator('.network-proxy__read').click()
  await expect(page.locator('.network-proxy__effective-value')).toHaveText(
    'socks5://****@host:1080',
  )
  const panelText = (await page.locator('.network-proxy').innerText()).replace(
    /socks5:\/\/\*\*\*\*@host:1080/g,
    '',
  )
  expect(panelText).not.toContain('p@ss')

  const frames = await sentFrames(page)
  const getFrame = frames.find((frame) => frame.type === 'proxy/get')
  expect(getFrame?.id).toBeTruthy()
  expect(getFrame?.data ?? null).toBeNull()

  expect(page.url()).not.toContain('p@ss')
  expect(errors).toEqual([])
  // 全量文本允许既有 /ws 握手噪声，但收集须非空且不含 userinfo 敏感串。
  expectNoSensitiveConsole(consoleTexts)
  await context.close()
})

test('应用代理：proxy/set 仅含 proxy 键，失败回执脱敏 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors, consoleTexts } = await openNetwork(context, {
    configProxy: 'socks5://user:p@ss@host:1080',
    setSuccess: false,
    setMessage: '不可用 socks5://user:p@ss@host:1080',
  })

  await page.locator('.network-proxy__apply').click()
  const alert = page.getByRole('alert')
  await expect(alert).toContainText('socks5://****@host:1080')
  await expect(alert).not.toContainText('p@ss')

  const frames = await sentFrames(page)
  const setFrame = frames.find((frame) => frame.type === 'proxy/set')
  expect(setFrame?.data).toEqual({ proxy: 'socks5://user:p@ss@host:1080' })
  expect(Object.keys(setFrame?.data as Record<string, unknown>)).toEqual(['proxy'])

  const panelText = await page.locator('.network-proxy').innerText()
  expect(panelText).not.toContain('p@ss')
  expect(page.url()).not.toContain('p@ss')
  expect(errors).toEqual([])
  expectNoSensitiveConsole(consoleTexts)
  await context.close()
})

test('未连接时读取/应用按钮禁用且不发送 proxy/* 帧 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors, consoleTexts } = await openNetwork(context)

  // 断开并阻止重连成功：连接状态离开 open，按钮应禁用。
  await page.evaluate(() => (window as unknown as { __drop: () => void }).__drop())
  await expect(page.locator('.network-proxy__read')).toBeDisabled()
  await expect(page.locator('.network-proxy__apply')).toBeDisabled()
  await expect(page.locator('.network-proxy__hint')).toContainText('未连接')

  const before = (await sentFrames(page)).filter((frame) => frame.type.startsWith('proxy/')).length
  await page.evaluate(() => {
    const read = document.querySelector<HTMLButtonElement>('.network-proxy__read')
    const apply = document.querySelector<HTMLButtonElement>('.network-proxy__apply')
    read?.click()
    apply?.click()
  })
  const after = (await sentFrames(page)).filter((frame) => frame.type.startsWith('proxy/')).length
  expect(after).toBe(before)
  expect(after).toBe(0)

  expect(page.url()).not.toContain('p@ss')
  expect(errors).toEqual([])
  expectNoSensitiveConsole(consoleTexts)
  await context.close()
})
