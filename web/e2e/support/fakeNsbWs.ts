import type { BrowserContext, Page } from '@playwright/test'

/** 上行帧记录。 */
export interface NsbFrame {
  v: number
  type: string
  id?: string
  data?: unknown
}

/** 非标页假后端可读标志。 */
export interface NsbFlags {
  sent: NsbFrame[]
  nsbStart: unknown
  speedStart: unknown
  speedBatch: unknown
  taskStop: unknown
  queryCount: number
}

/** nsb/start 收到后的假后端延迟回包行为。 */
export interface NsbStartSimulation {
  /** 收到 nsb/start 后延迟毫秒数；可大于 10_000 模拟后端长加载。 */
  delayMs: number
  /** success 下发 nsb/progress + nsb/complete；failure 下发 nsb/start_failed。 */
  outcome: 'success' | 'failure'
  /** failure 时的固定安全提示文案。 */
  message?: string
  /** success 进度的百分比（默认 55）。 */
  percent?: number
}

/** 安装非标页假 WebSocket 后端选项。 */
export interface NsbBackendOptions {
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
   * 可选 nsb/start 延迟回包；缺省不回包，由测试用 emitNsb 手动驱动。
   *
   * 延迟成功/失败与真实后端一致：加载期间无任何即时下行，超过前端旧 10s
   * 等待后仍应保持 pending，直到进度或固定失败事件到达。
   */
  nsbStart?: NsbStartSimulation
}

/**
 * 注入非标页假 WebSocket。
 *
 * addInitScript 会序列化回调，无法引用测试模块常量，因此默认配置、FakeSocket 与
 * 窗口标志必须内联。该函数因此超过普通单函数 80 行约束，属 E2E 假后端受控例外
 * （与 settings/official 夹具同类）。
 */
export async function installNsbBackend(
  context: BrowserContext,
  options: NsbBackendOptions = {},
): Promise<void> {
  await context.addInitScript((opts: NsbBackendOptions) => {
    const DEFAULT_CONFIG = {
      schema: 2,
      mode: 'nsb',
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
        sourceURL: 'https://example.com/list.txt',
        mixed: '',
        fallbackPort: 0,
        threads: 100,
        delay: 0,
        dc: '',
        tls: true,
        compact: false,
        relink: false,
        relinkHost: 'probe.example',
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

    type Frame = { v: number; type: string; id?: string; data?: unknown }
    type Listener = (event: unknown) => void
    interface WindowFlags {
      __sent: Frame[]
      __nsbStart: unknown
      __speedStart: unknown
      __speedBatch: unknown
      __taskStop: unknown
      __queryCount: number
      __lastResults: Record<string, unknown>
      __nsbEmit: (type: string, data: unknown) => void
    }

    const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T
    const proxyCountry = opts.proxyCountry ?? { cfCountry: 'CN', proxyWarning: false, geoCheckOK: true }
    const flags = window as unknown as WindowFlags
    let currentSocket: FakeSocket | null = null
    let socketCount = 0

    flags.__sent = []
    flags.__nsbStart = null
    flags.__speedStart = null
    flags.__speedBatch = null
    flags.__taskStop = null
    flags.__queryCount = 0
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
            data: eventData('speed/url_status', {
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
            }),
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
        if (frame.type === 'task/query') {
          flags.__queryCount += 1
          return
        }
        if (frame.type === 'nsb/start') {
          flags.__nsbStart = frame.data
          if (opts.nsbStart) {
            this.scheduleStartResult(opts.nsbStart)
          }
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

      /** 按配置延迟模拟后端加载成功/失败（真实耗时 >10s 场景）。 */
      private scheduleStartResult(sim: NsbStartSimulation): void {
        setTimeout(() => {
          if (this.readyState !== 1) {
            return
          }
          if (sim.outcome === 'failure') {
            this.emitMessage('nsb/start_failed', {
              message: sim.message ?? '非标输入加载失败，请查看服务端日志',
            })
            return
          }
          const base = {
            label: '非标优选',
            mode: 'nsb',
            phase: '扫描中',
            message: '正在扫描',
            current: 1,
            total: 10,
            percent: sim.percent ?? 55,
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
          }
          this.emitMessage('nsb/progress', { snapshot: base })
          this.emitMessage('nsb/complete', {
            outcome: 'complete',
            snapshot: { ...base, phase: '扫描完成', message: '扫描完成', percent: 100, running: false },
          })
        }, sim.delayMs)
      }

      private emit(type: string, event: unknown): void {
        for (const handler of Array.from(this.listeners.get(type) ?? [])) {
          handler(event)
        }
      }
    }

    flags.__nsbEmit = (type, data) => currentSocket?.emitMessage(type, data)
    Object.defineProperty(window, 'WebSocket', { value: FakeSocket, configurable: true })
  }, options)
}

/**
 * 预设某模式的 `result/last_query` 响应负载（与官方假后端同一窗口标志）。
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

/** 读取非标页假后端记录的上行帧与最近负载。 */
export function readNsbFlags(page: Page): Promise<NsbFlags> {
  return page.evaluate(() => {
    const flags = window as unknown as {
      __sent: NsbFrame[]
      __nsbStart: unknown
      __speedStart: unknown
      __speedBatch: unknown
      __taskStop: unknown
      __queryCount: number
    }
    return {
      sent: flags.__sent,
      nsbStart: flags.__nsbStart,
      speedStart: flags.__speedStart,
      speedBatch: flags.__speedBatch,
      taskStop: flags.__taskStop,
      queryCount: flags.__queryCount,
    }
  })
}

/** 从页面下发一条非标/测速/任务下行事件。 */
export async function emitNsb(page: Page, type: string, data: unknown): Promise<void> {
  await page.evaluate(
    ([eventType, eventData]) => {
      ;(window as unknown as { __nsbEmit: (type: string, data: unknown) => void }).__nsbEmit(
        eventType,
        eventData,
      )
    },
    [type, data] as const,
  )
}
