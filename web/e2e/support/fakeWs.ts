import { expect, type BrowserContext, type Page } from '@playwright/test'

/** 上行帧记录。 */
export interface SentFrame {
  v: number
  type: string
  id?: string
  data?: unknown
}

/** 官方页假后端可读标志。 */
export interface OfficialFlags {
  sent: SentFrame[]
  officialStart: unknown
  officialTest: unknown
  speedStart: unknown
  speedBatch: unknown
  taskStop: unknown
  queryCount: number
}

/** 安装官方页假 WebSocket 后端选项。 */
export interface OfficialBackendOptions {
  /** 首次 open 是否主动下发 config/init（默认 true，用于验证回显）。 */
  initOnOpen?: boolean
  /**
   * system/proxy_country 检测结果。
   *
   * 默认返回 CN/不告警，保证既有动作用例自动放行；代理告警用例可传
   * `{ cfCountry: 'HK', proxyWarning: true, geoCheckOK: true }`。
   */
  proxyCountry?: Record<string, unknown>
  /**
   * 连接后下发的 `speed/url_status` 快照。
   *
   * 缺省两个内置源均可用；可用性标记用例可传 CF 不可用等组合。
   */
  speedURLStatus?: {
    ready: boolean
    urls: Array<{ url: string; label: string; available: boolean; tested: boolean }>
  }
  /**
   * 模拟后端持久化的官方测试端口；缺省 443。
   *
   * 传 1234 等非法值可验证前端下拉兜底展示及启动阻断（不静默改写原值）。
   */
  officialPort?: number
  /**
   * `system/version_check` 的响应负载；省略时不回复该请求（保持既有静默失败行为）。
   * 用于覆盖 Header 更新提醒存在时的布局与焦点。
   */
  versionCheck?: {
    current: string
    latest: string
    hasUpdate: boolean
    url?: string
  }
}

/**
 * 注入官方页假 WebSocket。
 *
 * addInitScript 会序列化回调，无法引用测试模块常量，因此夹具必须内联；
 * 内部按默认配置、FakeSocket 与窗口标志分区。`installOfficialBackend` 函数超过
 * 80 行，属 E2E 假后端受控例外（与 settings 夹具同类）。
 */
export async function installOfficialBackend(
  context: BrowserContext,
  options: OfficialBackendOptions = {},
): Promise<void> {
  await context.addInitScript((opts: OfficialBackendOptions) => {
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
    if (opts.officialPort !== undefined) {
      DEFAULT_CONFIG.official.port = opts.officialPort
    }

    type Frame = { v: number; type: string; id?: string; data?: unknown }
    type Listener = (event: unknown) => void
    interface WindowFlags {
      __sent: Frame[]
      __officialStart: unknown
      __officialTest: unknown
      __speedStart: unknown
      __speedBatch: unknown
      __taskStop: unknown
      __queryCount: number
      __dropSend: boolean
      __lastResults: Record<string, unknown>
      __officialEmit: (type: string, data: unknown) => void
    }

    const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T
    const proxyCountry = opts.proxyCountry ?? { cfCountry: 'CN', proxyWarning: false, geoCheckOK: true }
    const flags = window as unknown as WindowFlags
    let currentSocket: FakeSocket | null = null
    let socketCount = 0

    flags.__sent = []
    flags.__officialStart = null
    flags.__officialTest = null
    flags.__speedStart = null
    flags.__speedBatch = null
    flags.__taskStop = null
    flags.__queryCount = 0
    flags.__dropSend = false
    flags.__lastResults = {}

    /** 生成下行事件信封（无 id）。 */
    const eventData = (type: string, data: unknown): string =>
      JSON.stringify({ v: 2, type, data } satisfies Frame)

    /** 生成回包信封；请求帧带 id 时原样回带。 */
    const replyData = (frame: Frame, type: string, data: unknown): string => {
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
        const shouldInit = opts.initOnOpen !== false || socketCount > 1
        currentSocket = this
        queueMicrotask(() => {
          if (this.readyState !== 0) {
            return
          }
          this.readyState = 1
          this.emit('open', {})
          if (shouldInit) {
            this.emit('message', {
              data: eventData('config/init', { config: clone(DEFAULT_CONFIG) }),
            })
          }
          this.emit('message', {
            data: eventData('system/proxy_country', clone(proxyCountry)),
          })
          // 连接后模拟后端两阶段下发中的 ready 快照，供测速地址可用性标记使用。
          this.emit('message', {
            data: eventData(
              'speed/url_status',
              clone(
                opts.speedURLStatus ?? {
                  ready: true,
                  urls: [
                    {
                      url: 'speed.cloudflare.com/__down?bytes=99999999',
                      label: 'CF',
                      available: true,
                      tested: true,
                    },
                    { url: 'speed.okl.abrdns.com', label: '内置', available: true, tested: true },
                  ],
                },
              ),
            ),
          })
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
        if (flags.__dropSend) {
          flags.__dropSend = false
          throw new Error('send disabled')
        }
        const frame = JSON.parse(raw) as Frame
        flags.__sent.push(frame)
        queueMicrotask(() => this.respond(frame))
      }

      close(): void {
        this.readyState = 3
        this.emit('close', {})
      }

      emitMessage(type: string, data: unknown): void {
        this.emit('message', { data: eventData(type, data) })
      }

      private respond(frame: Frame): void {
        const reply = (type: string, data: unknown): void => {
          this.emit('message', { data: replyData(frame, type, data) })
        }

        if (frame.type === 'config/get') {
          reply('config/data', { config: clone(DEFAULT_CONFIG) })
          return
        }
        if (frame.type === 'system/proxy_country') {
          reply('system/proxy_country', clone(proxyCountry))
          return
        }
        if (frame.type === 'system/version_check') {
          if (opts.versionCheck) {
            reply('system/version', clone(opts.versionCheck))
          }
          return
        }
        if (frame.type === 'task/query') {
          flags.__queryCount += 1
          return
        }
        if (frame.type === 'official/start') {
          flags.__officialStart = frame.data
          return
        }
        if (frame.type === 'official/test') {
          flags.__officialTest = frame.data
          return
        }
        if (frame.type === 'speed/start') {
          flags.__speedStart = frame.data
          return
        }
        if (frame.type === 'speed/batch') {
          flags.__speedBatch = frame.data
          return
        }
        if (frame.type === 'task/stop') {
          flags.__taskStop = frame.data
        }
        if (frame.type === 'result/last_query') {
          const mode = (frame.data as { mode?: string } | null)?.mode ?? ''
          const payload = flags.__lastResults[mode] ?? { mode, available: false }
          reply('result/last', payload)
        }
      }

      private emit(type: string, event: unknown): void {
        for (const handler of Array.from(this.listeners.get(type) ?? [])) {
          handler(event)
        }
      }
    }

    flags.__officialEmit = (type, data) => currentSocket?.emitMessage(type, data)
    Object.defineProperty(window, 'WebSocket', { value: FakeSocket, configurable: true })
  }, options)
}

/**
 * 预设某模式的 `result/last_query` 响应负载。
 *
 * 假后端在收到查询时按 mode 取该负载回复；未预设时回复 `available=false`。
 */
export async function setLastResult(
  page: Page,
  mode: 'official' | 'nsb',
  payload: unknown,
): Promise<void> {
  await page.evaluate(
    ([targetMode, value]) => {
      const flags = window as unknown as { __lastResults?: Record<string, unknown> }
      flags.__lastResults = flags.__lastResults ?? {}
      flags.__lastResults[targetMode] = value
    },
    [mode, payload] as const,
  )
}

/** 读取官方页假后端记录的上行帧与最近负载。 */
export function readOfficialFlags(page: Page): Promise<OfficialFlags> {
  return page.evaluate(() => {
    const flags = window as unknown as {
      __sent: SentFrame[]
      __officialStart: unknown
      __officialTest: unknown
      __speedStart: unknown
      __speedBatch: unknown
      __taskStop: unknown
      __queryCount: number
    }
    return {
      sent: flags.__sent,
      officialStart: flags.__officialStart,
      officialTest: flags.__officialTest,
      speedStart: flags.__speedStart,
      speedBatch: flags.__speedBatch,
      taskStop: flags.__taskStop,
      queryCount: flags.__queryCount,
    }
  })
}

/** 从页面下发一条官方/测速/任务下行事件。 */
export async function emitOfficial(
  page: Page,
  type: string,
  data: unknown,
): Promise<void> {
  await page.evaluate(
    ([eventType, eventData]) => {
      ;(window as unknown as { __officialEmit: (type: string, data: unknown) => void }).__officialEmit(
        eventType,
        eventData,
      )
    },
    [type, data] as const,
  )
}

/**
 * 让下一次底层 `WebSocket.send` 抛错，用于模拟 `WsClient.send` 返回 false。
 *
 * 连接状态保持 open，便于覆盖“发送失败但连接未断开”的 UI 分支。
 */
export async function dropNextSend(page: Page): Promise<void> {
  await page.evaluate(() => {
    ;(window as unknown as { __dropSend: boolean }).__dropSend = true
  })
}

/**
 * 展开“高级设置”（若尚未展开）。
 *
 * 用 `<details>.open` DOM 属性判稳：展开后属性值为空字符串 `open=""`，若直接以
 * 属性字符串判真会被误判为未展开；只读布尔属性可避免竞态与重复点击。展开后等待
 * `open` 属性出现，确保后续操作折叠区内字段时已完成渲染。
 */
export async function expandAdvanced(page: Page): Promise<void> {
  const advanced = page.locator('[data-testid="advanced-settings"]')
  if (await advanced.evaluate((el) => (el as HTMLDetailsElement).open)) {
    return
  }
  await page.locator('[data-testid="advanced-settings-summary"]').click()
  await expect(advanced).toHaveAttribute('open', '')
}
