import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import NSBView from './NSBView.vue'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { SPEED_CLEARED_BANNER_TEXT, SPEED_CLEARED_TOAST_TEXT } from '../lib/progress'
import { installSpeedEndedDispatcher } from '../composables/useSpeedEnded'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useTaskStore } from '../stores/task'
import { useToastStore } from '../stores/toast'
import {
  NSB_START_FAILED_FALLBACK,
  NSB_START_PENDING_TIMEOUT_MS,
} from '../composables/useOfficialPending'
import { PROXY_WARNING_COUNTDOWN_SECONDS, useProxyCountryStore } from '../stores/proxyCountry'
import type { WsClient } from '../lib/ws/client'
import type { ConfigFile, NSBResult, TaskSnapshot } from '../lib/ws/protocol'

/** 后端默认配置（非标分节带可校验输入与未暴露字段）。 */
function fullConfig(): ConfigFile {
  return {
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
        latencyMax: null,
        lossMax: null,
        speedMin: null,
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
    network: { dns: '', dnsForced: false, proxy: '' },
  }
}

/** 构造任务快照夹具。 */
function snapshot(overrides: Partial<TaskSnapshot> = {}): TaskSnapshot {
  return {
    label: '非标优选',
    mode: 'nsb',
    phase: '扫描中',
    message: '正在扫描',
    current: 1,
    total: 10,
    percent: 42,
    resultCount: 2,
    speedCount: 0,
    scanTotal: 10,
    scanSuccess: 8,
    scanFailed: 2,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: 1,
    dcInfo: 'HKG',
    running: false,
    startedAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:01Z',
    ...overrides,
  }
}

/** 构造非标结果夹具。 */
function nsb(part: Partial<NSBResult> = {}): NSBResult {
  return { ip: '1.1.1.1', port: '443', latency: '10ms', speed: '', ...part }
}

/** 记录上行并回放配置请求的假客户端；state 可在测试中切换失败行为。 */
function fakeClient(
  status: 'open' | 'closed' = 'open',
  state: {
    failConfig: boolean
    failSend: boolean
    lastResult?: unknown
    failLastResult?: boolean
    proxyCountry?: Record<string, unknown>
  } = { failConfig: false, failSend: false },
) {
  const sent: Array<{ type: string; data: unknown }> = []
  const listeners = new Map<string, Set<(data: unknown) => void>>()
  const client = {
    status,
    attempt: 0,
    send: vi.fn((type: string, data: unknown) => {
      if (state.failSend) {
        return false
      }
      sent.push({ type, data })
      return true
    }),
    request: vi.fn(async (type: string) => {
      if (type === 'config/get') {
        if (state.failConfig) {
          throw new Error('配置加载失败')
        }
        return { config: fullConfig() }
      }
      if (type === 'result/last_query') {
        if (state.failLastResult) {
          throw new Error('获取上次结果失败')
        }
        return state.lastResult ?? { mode: 'nsb', available: false }
      }
      if (type === 'system/proxy_country') {
        // 默认无代理告警，保证动作守卫直接放行；告警用例可覆盖此状态。
        return state.proxyCountry ?? { cfCountry: 'CN', proxyWarning: false, geoCheckOK: true }
      }
      return {}
    }),
    onStatus: vi.fn((handler: (next: string) => void) => {
      handler(status)
      return () => {}
    }),
    onOpen: vi.fn(() => () => {}),
    onProtocolError: vi.fn(() => () => {}),
    on: vi.fn((type: string, handler: (data: unknown) => void) => {
      let set = listeners.get(type)
      if (!set) {
        set = new Set()
        listeners.set(type, set)
      }
      set.add(handler)
      return () => {
        set?.delete(handler)
      }
    }),
    connect: vi.fn(),
    disconnect: vi.fn(),
    dispose: vi.fn(),
  }
  /** 触发指定类型的下行订阅处理器，模拟 WsClient.dispatch 精确匹配订阅。 */
  const emit = (type: string, data: unknown): void => {
    for (const handler of Array.from(listeners.get(type) ?? [])) {
      handler(data)
    }
  }
  return { client: client as unknown as WsClient, sent, state, emit }
}

let pinia: Pinia
let wrapper: VueWrapper | null = null
let stopSpeedEnded: (() => void) | null = null

/** 新建 Pinia 并安装全局测速结束调度器（模拟 main.ts 常驻层）。 */
function resetPinia(): void {
  stopSpeedEnded?.()
  pinia = createPinia()
  setActivePinia(pinia)
  stopSpeedEnded = installSpeedEndedDispatcher()
}

beforeEach(() => {
  resetPinia()
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  stopSpeedEnded?.()
  stopSpeedEnded = null
  document.body.innerHTML = ''
})

/** 挂载非标页并按需回填已加载配置。 */
function mountPage(
  status: 'open' | 'closed' = 'open',
  options: {
    preload?: boolean
    failConfig?: boolean
    staleError?: string
    proxyCountry?: Record<string, unknown>
  } = {},
) {
  const fake = fakeClient(status, {
    failConfig: options.failConfig ?? false,
    failSend: false,
    ...(options.proxyCountry ? { proxyCountry: options.proxyCountry } : {}),
  })
  const connection = useConnectionStore()
  const config = useConfigStore()
  connection.setClient(fake.client)
  config.setClient(fake.client)
  if (options.preload !== false) {
    config.applyConfig(fullConfig())
  }
  if (options.staleError) {
    // 模拟上一页遗留的配置错误，验证进入本页时被清理。
    config.lastError = options.staleError
  }
  const view = mount(NSBView, { global: { plugins: [pinia] } })
  wrapper = view
  return { view, fake, connection, config }
}

/** 打开右下角结果操作悬浮菜单；清空/结果操作仅在菜单展开后渲染。 */
async function openDock(view: VueWrapper): Promise<void> {
  await view.get('.result-dock__fab').trigger('click')
  await flushPromises()
}

describe('NSBView', () => {
  it('开始扫描发送完整 nsb 覆盖并保留未暴露字段', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.get('.nsb-controls select').setValue('mixed')
    await view
      .find('[data-path="nsb.mixed"] textarea')
      .setValue('1.1.1.1：443\n# 注释\n2.2.2.2，2053')
    await view.find('[data-path="nsb.fallbackPort"] input').setValue('8443')
    await view.get('.nsb__start').trigger('click')

    const frame = fake.sent.find((item) => item.type === 'nsb/start')
    expect(frame).toBeTruthy()
    const config = (frame!.data as { config: Partial<ConfigFile> }).config
    expect(Object.keys(config)).toEqual(['nsb'])
    expect(config.nsb).toEqual({
      file: '',
      sourceURL: '',
      mixed: '1.1.1.1：443\n# 注释\n2.2.2.2，2053',
      fallbackPort: 8443,
      threads: 100,
      delay: 0,
      dc: '',
      tls: true,
      compact: false,
      resultLimit: 1000,
      speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
    })
  })

  it('代理告警时开始扫描被拦截，强制继续后才发送', async () => {
    // 仅伪造 setInterval，保留真实 setTimeout 供 flushPromises 使用。
    vi.useFakeTimers({ toFake: ['setInterval'] })
    try {
      const { view, fake } = mountPage('open', {
        proxyCountry: { cfCountry: 'US', proxyWarning: true, geoCheckOK: true },
      })
      await flushPromises()

      await view.get('.nsb__start').trigger('click')
      await flushPromises()

      expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)
      const proxy = useProxyCountryStore()
      expect(proxy.modalOpen).toBe(true)
      expect(proxy.country).toBe('US')

      await vi.advanceTimersByTimeAsync(PROXY_WARNING_COUNTDOWN_SECONDS * 1000)
      proxy.confirmForce()
      await flushPromises()

      expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(true)
      expect(proxy.modalOpen).toBe(false)
    } finally {
      vi.useRealTimers()
    }
  })

  it('上传文件模式读取并规范化文件内容，经 mixed 上送', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.get('.nsb-controls select').setValue('file')
    const input = view.find('[data-path="nsb.file"] input[type="file"]')
    const file = new File(['\uFEFF1.1.1.1\r\n2.2.2.2:2053\r\n'], 'ips.txt', { type: 'text/plain' })
    Object.defineProperty(input.element, 'files', {
      value: [file],
      configurable: true,
    })
    await input.trigger('change')
    await flushPromises()
    await vi.waitFor(() => expect(view.text()).toContain('ips.txt'))

    await view.get('.nsb__start').trigger('click')
    const frame = fake.sent.find((item) => item.type === 'nsb/start')
    expect(frame).toBeTruthy()
    const config = (frame!.data as { config: Partial<ConfigFile> }).config
    expect(config.nsb).toMatchObject({
      file: '',
      sourceURL: '',
      mixed: '1.1.1.1\n2.2.2.2:2053',
    })
  })

  it('混合模式空输入首错聚焦 textarea', async () => {
    const { view } = mountPage()
    // mount 默认不挂载到 document，手动挂载以便校验 focus 落点。
    document.body.appendChild(view.element)
    await flushPromises()

    await view.get('.nsb-controls select').setValue('mixed')
    await view.find('[data-path="nsb.mixed"] textarea').setValue('')
    await view.get('.nsb__start').trigger('click')
    await flushPromises()

    expect(view.text()).toContain('请填写混合输入或选择文件')
    const textarea = view.find('[data-path="nsb.mixed"] textarea').element
    expect(document.activeElement).toBe(textarea)
  })

  it('mixed 附加文件后切到 file 会清空旧文件内容并阻止直接开始', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.get('.nsb-controls select').setValue('mixed')
    await view.find('[data-path="nsb.mixed"] textarea').setValue('')
    const mixedFile = view.find('[data-path="nsb.file"] input[type="file"]')
    Object.defineProperty(mixedFile.element, 'files', {
      value: [new File(['8.8.8.8\n'], 'old.txt', { type: 'text/plain' })],
      configurable: true,
    })
    await mixedFile.trigger('change')
    await flushPromises()
    await vi.waitFor(() => expect(view.text()).toContain('old.txt'))

    // 切到 file：旧文件内容与展示必须同时清空，且没有新文件时不能发送。
    await view.get('.nsb-controls select').setValue('file')
    await flushPromises()
    expect(view.text()).not.toContain('old.txt')
    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)
    expect(view.text()).toContain('请选择要上传的 IP 列表文件')

    // 选择新文件后才允许发送，且只包含新文件内容。
    const fileInput = view.find('[data-path="nsb.file"] input[type="file"]')
    Object.defineProperty(fileInput.element, 'files', {
      value: [new File(['9.9.9.9\n'], 'new.txt', { type: 'text/plain' })],
      configurable: true,
    })
    await fileInput.trigger('change')
    await flushPromises()
    await vi.waitFor(() => expect(view.text()).toContain('new.txt'))
    await view.get('.nsb__start').trigger('click')

    const frame = fake.sent.find((item) => item.type === 'nsb/start')
    expect(frame).toBeTruthy()
    const config = (frame!.data as { config: Partial<ConfigFile> }).config
    expect(config.nsb?.mixed).toBe('9.9.9.9')
    expect(config.nsb?.mixed).not.toContain('8.8.8.8')
  })

  it('混合模式附加超限文件时报错并阻止开始', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.get('.nsb-controls select').setValue('mixed')
    await view.find('[data-path="nsb.mixed"] textarea').setValue('1.1.1.1')
    const fileInput = view.find('[data-path="nsb.file"] input[type="file"]')
    Object.defineProperty(fileInput.element, 'files', {
      value: [new File([new Uint8Array(8 * 1024 * 1024 + 1)], 'huge.txt')],
      configurable: true,
    })
    await fileInput.trigger('change')
    await flushPromises()
    await vi.waitFor(() => expect(view.text()).toContain('超过 8 MiB'))

    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)
  })

  it('手写文本与附加文件合计超 8 MiB 时报错并阻止开始', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.get('.nsb-controls select').setValue('mixed')
    // 手写文本与文件各自低于 8 MiB，但按最终上送文本（含换行）合计超过上限。
    const half = 4 * 1024 * 1024
    await view.find('[data-path="nsb.mixed"] textarea').setValue('a'.repeat(half))
    const fileInput = view.find('[data-path="nsb.file"] input[type="file"]')
    Object.defineProperty(fileInput.element, 'files', {
      value: [new File(['b'.repeat(half + 1)], 'half.txt', { type: 'text/plain' })],
      configurable: true,
    })
    await fileInput.trigger('change')
    // 等文件内容异步读取完成（文件名出现），否则此刻 fileText 仍为空。
    await vi.waitFor(() => expect(view.text()).toContain('half.txt'))

    // 合计超限在提交校验时暴露：点开始后报错且不发送 nsb/start。
    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)
    expect(view.text()).toContain('混合输入合计超过 8 MiB')
  })

  it('file 模式多文件合计 8 MiB + 换行超限时在文件区域报错并阻止开始', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.get('.nsb-controls select').setValue('file')
    // 两个 4 MiB 文件：单文件与合计文件字节均未超，但 join 换行后文本为 8 MiB + 1 字节。
    const quarter = 4 * 1024 * 1024
    const fileInput = view.find('[data-path="nsb.file"] input[type="file"]')
    Object.defineProperty(fileInput.element, 'files', {
      value: [
        new File(['a'.repeat(quarter)], 'a.txt', { type: 'text/plain' }),
        new File(['b'.repeat(quarter)], 'b.txt', { type: 'text/plain' }),
      ],
      configurable: true,
    })
    await fileInput.trigger('change')
    // 等两个文件异步读取完成（文件名出现），否则此刻 fileText 仍为空。
    await vi.waitFor(() => expect(view.text()).toContain('b.txt'))

    // 超限错误落到可见的 nsb.file 区域，点开始不发送 nsb/start。
    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)
    expect(view.text()).toContain('混合输入合计超过 8 MiB')
    // 8 MiB 文本构造 + File 异步读取在并行/高负载下可能超过默认 5s，单独放宽超时。
  }, 20000)

  it('非标表单每个字段都渲染 hint', async () => {
    const { view } = mountPage()
    await flushPromises()

    const fields = view.findAll(
      '.nsb-controls .ui-input, .nsb-controls .ui-select, .nsb-controls .ui-textarea, .nsb-controls .ui-switch-field',
    )
    expect(fields.length).toBeGreaterThan(10)
    for (const field of fields) {
      const hint = field.find(
        '.ui-input__message, .ui-select__message, .ui-textarea__message, .ui-switch-field__hint',
      )
      expect(hint.exists(), `字段缺少 hint: ${field.html()}`).toBe(true)
      expect(hint.text().trim().length).toBeGreaterThan(0)
    }
  })

  it('高级设置默认收起、必要项常驻，高级字段报错时自动展开', async () => {
    const { view } = mountPage()
    await flushPromises()

    const advanced = view.get('[data-testid="advanced-settings"]')
    expect(advanced.attributes('open')).toBeUndefined()
    // 必要项（输入方式、TLS）渲染在折叠区之外，而非 advanced 的后代。
    const necessaryGrid = view.get('.nsb-controls > fieldset > .settings-grid')
    expect(necessaryGrid.find('select').exists()).toBe(true)
    expect(necessaryGrid.text()).toContain('启用 TLS')
    expect(advanced.text()).not.toContain('启用 TLS')

    await view.find('[data-path="nsb.resultLimit"] input').setValue('0')
    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(advanced.attributes('open')).toBeDefined()

    // 用户手动收起后，同一错误状态下不应被强制重开。
    ;(advanced.element as HTMLDetailsElement).open = false
    await advanced.trigger('toggle')
    expect(advanced.attributes('open')).toBeUndefined()

    // 再次提交产生新的 errors 引用，错误仍在 → 应重新展开。
    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(advanced.attributes('open')).toBeDefined()
  })

  it('非法输入阻止发送并标记 aria-invalid，修正后可发送', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.find('[data-path="nsb.sourceURL"] input').setValue('')
    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)
    expect(view.text()).toContain('请填写网络 URL')
    expect(
      view.find('[data-path="nsb.sourceURL"] input').attributes('aria-invalid'),
    ).toBe('true')

    await view.find('[data-path="nsb.sourceURL"] input').setValue('https://example.com/list.txt')
    await view.find('[data-path="nsb.threads"] input').setValue('0')
    await view.get('.nsb__start').trigger('click')
    expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)

    await view.find('[data-path="nsb.threads"] input').setValue('100')
    await view.get('.nsb__start').trigger('click')
    expect(fake.sent.filter((item) => item.type === 'nsb/start')).toHaveLength(1)
  })

  it('连点开始只发送一帧', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    const start = view.get('.nsb__start')
    await start.trigger('click')
    await start.trigger('click')
    expect(fake.sent.filter((item) => item.type === 'nsb/start')).toHaveLength(1)
  })

  it('一键测速发送全部有效行，继续测速只发送未测速行', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443', latency: '30ms', speed: '' }))
    results.append('nsb', nsb({ ip: '2.2.2.2', port: '8443', latency: '10ms', speed: '5.00MB/s' }))
    results.append('nsb', nsb({ ip: '3.3.3.3', port: '443', latency: '20ms', speed: '2.00MB/s' }))
    await flushPromises()

    // 测速操作独占一行，不再作为过滤工具栏的子节点。
    expect(view.find('.nsb-results__toolbar .nsb-results__actions').exists()).toBe(false)
    expect(view.get('.nsb-results__actions').text()).toContain('一键测速')

    await view.get('.nsb-results__actions .ui-button').trigger('click')
    const all = fake.sent.find((item) => item.type === 'speed/batch')
    expect((all!.data as { targets: unknown[] }).targets).toEqual([
      { ip: '2.2.2.2', port: 8443 },
      { ip: '3.3.3.3', port: 443 },
      { ip: '1.1.1.1', port: 443 },
    ])
    expect((all!.data as { url?: string }).url).toBe('auto')

    // 首个请求的 pending 由任务快照复位后，才允许继续测速。
    task.applyProgress(snapshot({ mode: 'nsb', running: false }))
    await flushPromises()
    await view.findAll('.nsb-results__actions .ui-button')[1].trigger('click')
    const continued = fake.sent.filter((item) => item.type === 'speed/batch')[1]
    expect((continued.data as { targets: unknown[] }).targets).toEqual([
      { ip: '1.1.1.1', port: 443 },
    ])
  })

  it('全部结果已测速时隐藏继续测速', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443', speed: '5.00MB/s' }))
    await flushPromises()

    expect(view.find('.nsb-results__actions').exists()).toBe(true)
    expect(view.text()).toContain('一键测速')
    expect(view.text()).not.toContain('继续测速')
  })

  it('逐行测速发送 speed/start，网址为空时省略 url', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '8443' }))
    await flushPromises()

    await view.find('[data-path="nsb.speed.url"] select').setValue('custom')
    await view.get('.nsb-results__speed-btn').trigger('click')
    const frame = fake.sent.find((item) => item.type === 'speed/start')
    expect(frame!.data).toEqual({ ip: '1.1.1.1', port: 8443, mode: 'nsb', tls: true })
  })

  it('批量测速在网址为空时省略 url 字段', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    await flushPromises()

    await view.find('[data-path="nsb.speed.url"] select').setValue('custom')
    await view.get('.nsb-results__actions .ui-button').trigger('click')
    const frame = fake.sent.find((item) => item.type === 'speed/batch')
    expect(frame).toBeTruthy()
    expect(frame!.data).toEqual({
      targets: [{ ip: '1.1.1.1', port: 443 }],
      mode: 'nsb',
      kind: 'all',
      tls: true,
    })
    expect('url' in (frame!.data as Record<string, unknown>)).toBe(false)
  })

  it('逐行测速按钮按未测速语义显示“测速”或“重新测速”', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443', latency: '10ms', speed: '' }))
    results.append('nsb', nsb({ ip: '2.2.2.2', port: '443', latency: '20ms', speed: '-' }))
    results.append('nsb', nsb({ ip: '3.3.3.3', port: '443', latency: '30ms', speed: '5.00MB/s' }))
    await flushPromises()

    const labels = view
      .findAll('.nsb-results__speed-btn')
      .map((button) => button.text().trim())
    expect(labels).toEqual(['测速', '测速', '重新测速'])
  })

  it('任务运行中禁用开关：点击“启用 TLS”字段名不改变 aria-checked', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    await flushPromises()

    const findTlsField = () =>
      view.findAll('.ui-switch-field').find((field) => field.text().includes('启用 TLS'))!
    expect(findTlsField().get('button').attributes('aria-checked')).toBe('true')

    task.applyProgress(snapshot({ mode: 'nsb', running: true }))
    await flushPromises()

    const field = findTlsField()
    expect(field.get('button').attributes('disabled')).toBeDefined()
    // 运行中点击字段名必须被 UiSwitchField 的 disabled 拦截，不得绕过胶囊按钮。
    await field.get('.ui-switch-field__label').trigger('click')
    expect(findTlsField().get('button').attributes('aria-checked')).toBe('true')
  })

  it('停止发送 task/stop，清空后回到空态并清空 NSB 测速桶', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    task.applyProgress(snapshot({ mode: 'nsb', running: true }))
    results.append('nsb', nsb({ ip: '1.1.1.1' }))
    results.append('nsbSpeed', {
      ip: '1.1.1.1',
      port: 443,
      dc: '',
      dcCountry: '',
      region: '',
      city: '',
      minLatency: '',
      maxLatency: '',
      avgLatency: '',
      lossRate: 0,
      speed: '1.00MB/s',
    })
    await flushPromises()

    await view.get('.nsb__stop').trigger('click')
    expect(fake.sent.some((item) => item.type === 'task/stop')).toBe(true)

    task.applyEnded({ outcome: 'stopped', snapshot: snapshot({ running: false }) })
    await flushPromises()
    await openDock(view)
    await view.get('.nsb__clear').trigger('click')
    expect(results.nsb).toHaveLength(0)
    expect(results.speedFor('nsb')).toHaveLength(0)
    expect(view.text()).toContain('尚无非标结果')
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
  })

  it('进度在 nsb 或归属 nsb 的 speed 任务展示，其他任务显示提示', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    await flushPromises()

    task.applyProgress(snapshot({ mode: 'nsb', running: true, percent: 42 }))
    await flushPromises()
    const bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-label')).toBe('非标任务进度')
    expect(bar.attributes('aria-valuenow')).toBe('42')
    expect(view.text()).not.toContain('其他任务运行中')
    // 扫描任务运行时“开始扫描”按钮应处于 loading。
    expect(view.get('.nsb__start').attributes('aria-busy')).toBe('true')

    results.setSpeedOwner('nsb')
    task.applyProgress(snapshot({ mode: 'speed', running: true, percent: 60 }))
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('非标测速进度')
    // 归属非标的测速任务只展示进度条，开始按钮不应 loading。
    expect(view.get('.nsb__start').attributes('aria-busy')).toBe('false')

    results.setSpeedOwner('official')
    task.applyProgress(snapshot({ mode: 'official', running: true }))
    await flushPromises()
    expect(view.text()).toContain('其他任务运行中')
  })

  it('进行中测速进度与结束规则同源：合法 section 优先、缺失回退 speedOwner、null 归官方', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    await flushPromises()

    // speedOwner=null 但快照 section=nsb：归非标展示并记录。
    expect(results.speedOwner).toBeNull()
    task.applyProgress(
      snapshot({
        mode: 'speed',
        running: true,
        phase: '测速中',
        percent: 20,
        params: { section: 'nsb', kind: 'all' },
      }),
    )
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('非标测速进度')
    expect(progress.nsbSpeed?.percent).toBe(20)

    // 快照 section=nsb 与 speedOwner=official 冲突时以 section 为准，归非标。
    results.setSpeedOwner('official')
    task.applyProgress(
      snapshot({
        mode: 'speed',
        running: true,
        phase: '测速中',
        percent: 35,
        params: { section: 'nsb', kind: 'all' },
      }),
    )
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('非标测速进度')
    expect(progress.nsbSpeed?.percent).toBe(35)

    // 非法 section 且 speedOwner=nsb：回退非标并记录。
    results.setSpeedOwner('nsb')
    task.applyProgress(
      snapshot({
        mode: 'speed',
        running: true,
        phase: '测速中',
        percent: 45,
        params: { section: 'invalid', kind: 'all' },
      }),
    )
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('非标测速进度')
    expect(progress.nsbSpeed?.percent).toBe(45)

    // 缺失 section 且 speedOwner=official：回退官方，非标不展示/不记录。
    results.setSpeedOwner('official')
    task.applyProgress(
      snapshot({ mode: 'speed', running: true, phase: '测速中', percent: 55 }),
    )
    await flushPromises()
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
    expect(view.text()).toContain('其他任务运行中')
    expect(progress.nsbSpeed?.percent).toBe(45)

    // speedOwner=null 且缺失 section：默认官方，非标不展示且不误记录。
    results.setSpeedOwner(null)
    task.applyProgress(
      snapshot({ mode: 'speed', running: true, phase: '测速中', percent: 65 }),
    )
    await flushPromises()
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
    expect(view.text()).toContain('其他任务运行中')
    expect(progress.nsbSpeed?.percent).toBe(45)

    // 快照 section=official 覆盖 speedOwner=nsb：非标不展示也不记录。
    results.setSpeedOwner('nsb')
    task.applyProgress(
      snapshot({
        mode: 'speed',
        running: true,
        phase: '测速中',
        percent: 75,
        params: { section: 'official', kind: 'all' },
      }),
    )
    await flushPromises()
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
    expect(view.text()).toContain('其他任务运行中')
    expect(progress.nsbSpeed?.percent).toBe(45)
  })

  it('已编辑后 config 到达不覆盖；载入当前设置强制同步；恢复默认后不被覆盖', async () => {
    const { view, config } = mountPage()
    const sourceInput = () =>
      view.find('[data-path="nsb.sourceURL"] input').element as HTMLInputElement
    await flushPromises()

    await view.find('[data-path="nsb.sourceURL"] input').setValue('https://draft.example/list.txt')
    await flushPromises()
    expect(sourceInput().value).toBe('https://draft.example/list.txt')

    const first = fullConfig()
    first.nsb.sourceURL = 'https://server.example/list.txt'
    config.applyConfig(first)
    await flushPromises()
    expect(sourceInput().value).toBe('https://draft.example/list.txt')

    await view.get('.nsb-controls__load').trigger('click')
    await flushPromises()
    expect(sourceInput().value).toBe('https://server.example/list.txt')

    await view.get('.nsb-controls__defaults').trigger('click')
    await flushPromises()
    expect(sourceInput().value).toBe('')

    const third = fullConfig()
    third.nsb.sourceURL = 'https://later.example/list.txt'
    config.applyConfig(third)
    await flushPromises()
    expect(sourceInput().value).toBe('')
  })

  it('发送失败提示错误且 pending 复位后可再次操作', async () => {
    const { view, fake } = mountPage()
    const toast = useToastStore()
    await flushPromises()

    fake.state.failSend = true
    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'nsb/start')).toBe(false)
    expect(
      toast.items.some((item) => item.tone === 'error' && item.message.includes('发送失败')),
    ).toBe(true)
    expect(view.get('.nsb__start').attributes('disabled')).toBeUndefined()

    fake.state.failSend = false
    await view.get('.nsb__start').trigger('click')
    expect(fake.sent.filter((item) => item.type === 'nsb/start')).toHaveLength(1)
  })

  it('非标开始加载超过 10s 不误报超时，进度到达后结算 pending', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const { view, fake } = mountPage()
      const task = useTaskStore()
      const toast = useToastStore()
      await flushPromises()

      await view.get('.nsb__start').trigger('click')
      await flushPromises()
      expect(view.get('.nsb__start').attributes('disabled')).toBeDefined()
      expect(view.get('.nsb__start').attributes('aria-busy')).toBe('true')
      // 发送成功不提前弹“已开始非标扫描”，由真实进度/完成或失败事件反馈。
      expect(toast.items.some((item) => item.message.includes('已开始非标扫描'))).toBe(false)

      await vi.advanceTimersByTimeAsync(10_000)
      await flushPromises()
      expect(fake.sent.filter((item) => item.type === 'nsb/start')).toHaveLength(1)
      expect(toast.items.some((item) => item.message.includes('请求超时'))).toBe(false)
      expect(toast.items.some((item) => item.message.includes('已开始非标扫描'))).toBe(false)
      expect(view.get('.nsb__start').attributes('aria-busy')).toBe('true')
      expect(view.get('.nsb__start').attributes('disabled')).toBeDefined()

      // 真实加载超过旧 10s 后才下发进度：结算 pending 并清理旧超时计时器。
      task.applyProgress(snapshot({ mode: 'nsb', running: true, percent: 42 }))
      await flushPromises()
      expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('非标任务进度')
      await vi.advanceTimersByTimeAsync(NSB_START_PENDING_TIMEOUT_MS)
      await flushPromises()
      expect(toast.items.some((item) => item.message.includes('超时'))).toBe(false)

      task.applyEnded({
        outcome: 'stopped',
        snapshot: snapshot({ mode: 'nsb', running: false }),
      })
      await flushPromises()
      expect(view.get('.nsb__start').attributes('disabled')).toBeUndefined()
    } finally {
      vi.useRealTimers()
    }
  })

  it('非标开始无回执时等待 35s 回退提示并复位可重试，迟到失败事件被忽略', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const { view, fake } = mountPage()
      const toast = useToastStore()
      await flushPromises()

      await view.get('.nsb__start').trigger('click')
      await flushPromises()
      await vi.advanceTimersByTimeAsync(10_000)
      await flushPromises()
      expect(toast.items.some((item) => item.message.includes('请求超时'))).toBe(false)
      expect(view.get('.nsb__start').attributes('disabled')).toBeDefined()

      await vi.advanceTimersByTimeAsync(NSB_START_PENDING_TIMEOUT_MS - 10_001)
      await flushPromises()
      expect(view.get('.nsb__start').attributes('disabled')).toBeDefined()

      await vi.advanceTimersByTimeAsync(1)
      await flushPromises()
      expect(
        toast.items.some(
          (item) => item.tone === 'info' && item.message.includes('非标输入加载超时'),
        ),
      ).toBe(true)
      expect(view.get('.nsb__start').attributes('disabled')).toBeUndefined()

      // 计时器回退后 pending 已空，迟到失败事件不得再触发提示。
      fake.emit('nsb/start_failed', { message: '迟到的失败提示' })
      await flushPromises()
      expect(toast.items.some((item) => item.message.includes('迟到的失败提示'))).toBe(false)

      await view.get('.nsb__start').trigger('click')
      expect(fake.sent.filter((item) => item.type === 'nsb/start')).toHaveLength(2)
    } finally {
      vi.useRealTimers()
    }
  })

  it('nsb/start_failed 提示安全文案并复位 pending，可重试且忽略无 pending 事件', async () => {
    const { view, fake } = mountPage()
    const toast = useToastStore()
    await flushPromises()

    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(view.get('.nsb__start').attributes('disabled')).toBeDefined()
    expect(view.get('.nsb__start').attributes('aria-busy')).toBe('true')

    const message = '非标输入加载失败，请查看服务端日志'
    fake.emit('nsb/start_failed', { message })
    await flushPromises()
    expect(
      toast.items.filter((item) => item.tone === 'error' && item.message === message),
    ).toHaveLength(1)
    expect(view.get('.nsb__start').attributes('disabled')).toBeUndefined()
    expect(view.get('.nsb__start').attributes('aria-busy')).toBe('false')
    expect(useTaskStore().running).toBe(false)

    // 过期/重复的失败事件在无 pending 时忽略，不重复弹提示。
    fake.emit('nsb/start_failed', { message: '重复失败提示' })
    await flushPromises()
    expect(toast.items.filter((item) => item.tone === 'error')).toHaveLength(1)

    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    expect(fake.sent.filter((item) => item.type === 'nsb/start')).toHaveLength(2)
    expect(view.get('.nsb__start').attributes('disabled')).toBeDefined()
  })

  it('nsb/start_failed 脱敏 URL userinfo 并在空负载时回退固定中文提示', async () => {
    const { view, fake } = mountPage()
    const toast = useToastStore()
    await flushPromises()

    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    fake.emit('nsb/start_failed', {
      message: '加载失败：https://user:secret@example.com/list.txt',
    })
    await flushPromises()
    const redacted = toast.items.find((item) => item.tone === 'error')
    expect(redacted?.message).toBe('加载失败：https://****@example.com/list.txt')
    expect(redacted?.message).not.toContain('secret')

    await view.get('.nsb__start').trigger('click')
    await flushPromises()
    fake.emit('nsb/start_failed', { message: '' })
    await flushPromises()
    const fallbackErrors = toast.items.filter((item) => item.tone === 'error')
    expect(fallbackErrors[fallbackErrors.length - 1]?.message).toBe(NSB_START_FAILED_FALLBACK)
  })

  it('config/get 失败显示 role=alert，重试成功后清除', async () => {
    const { view, fake, config } = mountPage('open', { preload: false, failConfig: true })
    await flushPromises()
    expect(view.get('.nsb__banner--error').attributes('role')).toBe('alert')
    expect(view.text()).toContain('配置操作失败')

    fake.state.failConfig = false
    await view.get('.nsb__retry-config').trigger('click')
    await flushPromises()
    expect(config.loaded).toBe(true)
    expect(view.find('.nsb__banner--error').exists()).toBe(false)
  })

  it('进入页面清理上一页遗留的配置错误', async () => {
    const { view, config } = mountPage('open', { staleError: '上一页保存失败' })
    await flushPromises()
    expect(config.lastError).toBeNull()
    expect(view.find('.nsb__banner--error').exists()).toBe(false)
  })

  it('链路复验按钮仅在有非标结果时出现，并上报 tls/relinkHost 覆盖（threads 为基底保留）', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    await flushPromises()

    expect(view.find('.nsb__reallink').exists()).toBe(false)

    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    await flushPromises()
    const button = view.get('.nsb__reallink')
    expect(button.attributes('disabled')).toBeUndefined()
    // 链路复验属于“非标结果”卡片，不放进右下角悬浮操作面板。
    expect(view.find('.result-dock__menu .nsb__reallink').exists()).toBe(false)
    expect(button.element.closest('.ui-card')).not.toBeNull()

    await button.trigger('click')
    const frame = fake.sent.find((item) => item.type === 'reallink/start')
    expect(frame).toBeTruthy()
    const config = (frame!.data as { config: Partial<ConfigFile> }).config
    expect(Object.keys(config)).toEqual(['nsb'])
    expect(config.nsb).toMatchObject({
      // threads 仍为 100 仅是已保存配置的基底保留，并非表单上报的复验并发覆盖；
      // 服务端链路复验固定使用 reallink.DefaultThreads（10）并忽略该字段。
      threads: 100,
      tls: true,
      relinkHost: 'probe.example',
    })
    // 负载不含 targets：目标由服务端取最近非标结果。
    expect('targets' in (frame!.data as Record<string, unknown>)).toBe(false)
  })

  it('开始链路复验只清 reallink 残留，不提前清空 nsb', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    results.append('reallink', nsb({ ip: '9.9.9.9', port: '443' }))
    await flushPromises()

    await view.get('.nsb__reallink').trigger('click')

    expect(results.nsb.map((item) => item.ip)).toEqual(['1.1.1.1'])
    expect(results.reallink).toHaveLength(0)
  })

  it('清空结果同时清除 reallink 残留并隐藏/重置复验与主线进度卡片', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    results.append('reallink', nsb({ ip: '9.9.9.9', port: '443' }))
    task.applyProgress(
      snapshot({ mode: 'nsb', phase: '扫描完成', running: false, startedAt: 'clear-base' }),
    )
    await flushPromises()
    task.applyProgress(
      snapshot({ mode: 'reallink', phase: '复验中', running: true, startedAt: 'clear-rl' }),
    )
    await flushPromises()
    expect(view.find('.nsb-progress--main').exists()).toBe(false)
    expect(view.find('.nsb-progress--reallink').exists()).toBe(true)

    await openDock(view)
    await view.get('.nsb__clear').trigger('click')
    await flushPromises()

    expect(results.nsb).toHaveLength(0)
    expect(results.reallink).toHaveLength(0)
    expect(progress.nsbScan).toBeNull()
    expect(progress.nsbReallink).toBeNull()
    expect(view.find('.nsb-progress--reallink').exists()).toBe(false)
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
  })

  it('未连接时链路复验按钮禁用，未连接横幅提示链路复验', async () => {
    const { view } = mountPage('closed')
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    await flushPromises()

    expect(view.get('.nsb__banner').text()).toContain('链路复验')
    expect(view.get('.nsb__reallink').attributes('disabled')).toBeDefined()
  })

  it('其它任务运行时链路复验按钮禁用', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    task.applyProgress(snapshot({ mode: 'official', running: true }))
    await flushPromises()

    expect(view.get('.nsb__reallink').attributes('disabled')).toBeDefined()
  })

  it('链路复验发送失败提示错误并复位 pending', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    const toast = useToastStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    await flushPromises()

    fake.state.failSend = true
    await view.get('.nsb__reallink').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'reallink/start')).toBe(false)
    expect(
      toast.items.some((item) => item.tone === 'error' && item.message.includes('发送失败')),
    ).toBe(true)
    expect(view.get('.nsb__reallink').attributes('disabled')).toBeUndefined()
  })

  it('mode=reallink 运行中仅显示“链路复验进度”并隐藏主线卡片，开始按钮禁用', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('nsb', nsb({ ip: '1.1.1.1', port: '443' }))
    task.applyProgress(snapshot({ mode: 'reallink', running: true, percent: 30 }))
    await flushPromises()

    const bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-label')).toBe('链路复验进度')
    expect(view.find('.nsb-progress--main').exists()).toBe(false)
    expect(view.find('.nsb-progress--reallink').exists()).toBe(true)
    expect(view.get('.nsb__start').attributes('disabled')).toBeDefined()
    // 复验运行中，链路复验按钮也不可用。
    expect(view.get('.nsb__reallink').attributes('disabled')).toBeDefined()
  })

  it('lifecycle 不再对链路复验弹 toast（提示已集中到 bind）', async () => {
    mountPage()
    const task = useTaskStore()
    const toast = useToastStore()
    await flushPromises()
    toast.clear()

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'reallink',
        phase: '链路复验完成',
        running: false,
        startedAt: 'rl-life',
      }),
    })
    await flushPromises()

    // lifecycle 只负责 nsb/speed；若有人把 reallink 提示加回，此处会立刻失败。
    expect(toast.items).toHaveLength(0)
  })

  it('链路复验运行中隐藏主线且保留/剔除为“—”，失败结束后隐藏复验卡并恢复扫描基准', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    await flushPromises()

    // 先建立非标扫描基准，供复验结束后恢复主线卡片。
    task.applyProgress(
      snapshot({
        label: '非标优选扫描',
        mode: 'nsb',
        phase: '扫描完成',
        percent: 100,
        resultCount: 5,
        scanTotal: 10,
        scanSuccess: 8,
        scanFailed: 2,
        dcCount: 3,
        dcInfo: 'HKG',
        running: false,
        startedAt: 'nsb-base-fail',
      }),
    )
    await flushPromises()

    task.applyProgress(
      snapshot({
        label: '链路复验',
        mode: 'reallink',
        phase: '复验中',
        running: true,
        percent: 50,
        current: 1,
        total: 2,
        scanTotal: 0,
        scanSuccess: 0,
        scanFailed: 0,
        dcCount: 0,
        dcInfo: undefined,
        startedAt: 'rl-fail-1',
      }),
    )
    await flushPromises()

    expect(view.find('.nsb-progress--main').exists()).toBe(false)
    const runningCard = view.get('.nsb-progress--reallink')
    expect(runningCard.get('[role="progressbar"]').attributes('aria-label')).toBe(
      '链路复验进度',
    )
    // 运行中保留/剔除尚未结算，统一显示“—”，避免误读为真实 0/1。
    expect(
      runningCard.get('[role="progressbar"]').attributes('aria-valuetext'),
    ).toBe('复验中 50%：已复验 1/2，保留 —')
    expect(
      runningCard.findAll('.nsb-progress__stats dd').map((item) => item.text()),
    ).toEqual(['1/2', '—', '—'])
    // 不展示会造成 0/N 矛盾的扫描/测速统计。
    expect(runningCard.text()).not.toContain('扫描成功/总数')

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        label: '链路复验',
        mode: 'reallink',
        running: false,
        phase: '链路复验失败',
        percent: 100,
        current: 2,
        total: 2,
        scanTotal: 0,
        scanSuccess: 0,
        scanFailed: 2,
        resultCount: 0,
        dcCount: 0,
        dcInfo: undefined,
        startedAt: 'rl-fail-1',
      }),
    })
    await flushPromises()

    // 失败结束：复验卡片消失，主线卡片恢复并保留原扫描基准，不混入失败复验统计。
    expect(view.find('.nsb-progress--reallink').exists()).toBe(false)
    const main = view.get('.nsb-progress--main')
    expect(main.get('[role="progressbar"]').attributes('aria-label')).toBe('非标任务进度')
    expect(main.findAll('.nsb-progress__stats dd').map((item) => item.text())).toEqual([
      '8/10',
      '2',
      '5',
      '0/0',
      '0',
      'HKG（3）',
    ])
  })

  it('结果操作按钮仅在已有结果时出现，打开后以非标为默认来源', async () => {
    const { view } = mountPage()
    await flushPromises()
    expect(view.find('.result-dock__fab').exists()).toBe(false)
    expect(view.find('.nsb__result-actions').exists()).toBe(false)

    useResultsStore().append('nsb', nsb({ ip: '1.1.1.1', port: '443', latency: '10ms' }))
    await flushPromises()
    await openDock(view)
    await view.get('.nsb__result-actions').trigger('click')
    await flushPromises()

    const dialog = document.body.querySelector('[role="dialog"]')
    expect(dialog).not.toBeNull()
    expect(dialog?.getAttribute('aria-label')).toBe('结果操作')
    const source = dialog?.querySelector('.result-export__config select') as HTMLSelectElement
    expect(source.value).toBe('nsb')
    expect(dialog?.textContent).toContain('后端最近结果 CSV')
    expect(dialog?.textContent).toContain('1.1.1.1')
  })

  it('上次结果按钮常驻，未连接时禁用', async () => {
    const { view } = mountPage('closed')
    await flushPromises()

    expect(view.find('.nsb__last-result').exists()).toBe(true)
    expect(view.get('.nsb__last-result').attributes('disabled')).toBeDefined()
  })

  it('上次结果按钮在任务运行中禁用', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    await flushPromises()

    expect(view.get('.nsb__last-result').attributes('disabled')).toBeUndefined()
    task.applyProgress(snapshot({ running: true }))
    await flushPromises()
    expect(view.get('.nsb__last-result').attributes('disabled')).toBeDefined()
  })

  it('点击上次结果无结果时提示且不打开弹窗', async () => {
    const { view } = mountPage()
    const toast = useToastStore()
    await flushPromises()

    await view.get('.nsb__last-result').trigger('click')
    await flushPromises()

    expect(toast.items.some((item) => item.message.includes('暂无上次结果'))).toBe(true)
    expect(document.body.querySelector('.last-result')).toBeNull()
  })

  it('点击上次结果打开弹窗，恢复后结果表与 FAB 出现', async () => {
    const { view, fake } = mountPage()
    const toast = useToastStore()
    const results = useResultsStore()
    await flushPromises()
    fake.state.lastResult = {
      mode: 'nsb',
      available: true,
      scanMode: 'httping',
      nsb: [nsb({ ip: '6.6.6.6', port: '8443', latency: '12ms' })],
      csv: {
        headers: ['IP地址', '端口号'],
        rows: [['6.6.6.6', '8443']],
        file: 'last-nsb.csv',
        status: 'success',
        message: '完成',
        qualifiedCount: 0,
      },
    }

    await view.get('.nsb__last-result').trigger('click')
    await flushPromises()
    expect(document.body.querySelector('.last-result')).not.toBeNull()
    expect(document.body.textContent).toContain('last-nsb.csv')

    const restore = document.body.querySelector<HTMLButtonElement>('.last-result__restore')
    expect(restore).not.toBeNull()
    restore!.click()
    await flushPromises()

    expect(results.nsb.map((item) => item.ip)).toEqual(['6.6.6.6'])
    expect(results.nsbSpeed).toHaveLength(0)
    expect(view.find('.result-dock__fab').exists()).toBe(true)
    expect(toast.items.some((item) => item.message.includes('已恢复上次结果'))).toBe(true)
  })

  it('非标结果行按 form.speedMinMB 挂蒙版，IP 复制为 ip:port 并渲染 ⓘ/ⓗ', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append(
      'nsb',
      nsb({ ip: '1.1.1.1', port: '8443', speed: '0.50MB/s', originalInput: 'example.com' }),
    )
    results.append('nsb', nsb({ ip: '2.2.2.2', port: '443', speed: '0.05MB/s' }))
    await flushPromises()

    expect(view.findAll('.nsb-results tbody tr')[0].classes()).toContain('row-qualified')
    expect(view.findAll('.nsb-results tbody tr')[1].classes()).toContain('row-unqualified')
    expect(view.get('.nsb-results .nsb-ip').attributes('title')).toBe('复制 1.1.1.1:8443')
    expect(view.findAll('.nsb-results .ip-detail-link')).toHaveLength(2)
    expect(view.get('.nsb-results .ip-origin-marker').attributes('title')).toBe(
      '来源域名: example.com',
    )

    // 调高测速阈值后同一行按新阈值重新判定为不合格。
    await view.find('[data-path="nsb.speed.minMB"] input').setValue('1')
    await flushPromises()
    expect(view.findAll('.nsb-results tbody tr')[0].classes()).toContain('row-unqualified')
  })

  it('非标一键测速全部失败后清空非标结果/测速/复验残留，保留官方结果与 CSV 元数据并展示提示条', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    await flushPromises()

    results.append('officialScan', {
      ip: '9.9.9.9',
      port: 443,
      dc: 'HKG',
      dcCountry: 'HK',
      region: 'HK',
      city: 'HK',
      latencyStr: '10ms',
    })
    results.append('nsb', nsb({ ip: '1.1.1.1' }))
    results.append('nsbSpeed', {
      ip: '1.1.1.1',
      port: 443,
      dc: '',
      dcCountry: '',
      region: '',
      city: '',
      minLatency: '',
      maxLatency: '',
      avgLatency: '',
      lossRate: 0,
      speed: '5.00MB/s',
    })
    results.append('reallink', nsb({ ip: '2.2.2.2' }))
    results.setSortPriorities('nsb', ['latency'])
    results.setCsvHeader({ headers: ['IP地址', '端口号'], rows: [], file: 'x-nsb.csv' })
    results.setCsv({
      headers: ['IP地址', '端口号'],
      rows: [['1.1.1.1', '443']],
      file: 'x-nsb.csv',
      status: 'success',
      message: '完成',
      qualifiedCount: 1,
    })
    results.setSpeedOwner('nsb')

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'speed',
        label: '测速',
        phase: '测速完成',
        running: false,
        speedTotal: 2,
        speedSuccess: 0,
        speedFailed: 2,
        params: { kind: 'all' },
        startedAt: 'nsb-fail',
      }),
    })
    await flushPromises()

    expect(results.nsb).toEqual([])
    expect(results.nsbSpeed).toEqual([])
    expect(results.reallink).toEqual([])
    expect(results.officialScan.map((item) => item.ip)).toEqual(['9.9.9.9'])
    expect(results.nsbSortPriorities).toEqual(['latency'])
    expect(results.lastCsvHeader?.file).toBe('x-nsb.csv')
    expect(results.lastCsv?.file).toBe('x-nsb.csv')
    expect(progress.speedCleared).toEqual({ official: false, nsb: true })
    expect(view.find('.nsb-results').exists()).toBe(false)
    expect(view.get('.ui-empty__title').text()).toBe('尚无非标结果')
    const banner = view.get('.nsb__speed-notice')
    expect(banner.attributes('role')).toBe('status')
    expect(banner.text()).toContain(SPEED_CLEARED_BANNER_TEXT)
    expect(
      toast.items.filter(
        (item) => item.tone === 'error' && item.message === SPEED_CLEARED_TOAST_TEXT,
      ),
    ).toHaveLength(1)
    expect(
      toast.items.some(
        (item) => item.message.includes('非标测速完成') || item.message.includes('非标任务完成'),
      ),
    ).toBe(false)

    await banner.get('.ui-notice-banner__close').trigger('click')
    await flushPromises()
    expect(progress.speedCleared.nsb).toBe(false)
    expect(view.find('.nsb__speed-notice').exists()).toBe(false)
  })

  it('关闭测速结束清空提示条后焦点落到结果区而非 body', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    await flushPromises()
    document.body.appendChild(view.element)

    results.append('nsb', nsb({ ip: '1.1.1.1' }))
    results.setSpeedOwner('nsb')
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'speed',
        phase: '测速完成',
        running: false,
        speedTotal: 1,
        speedSuccess: 0,
        speedFailed: 1,
        params: { kind: 'all' },
        startedAt: 'nsb-focus',
      }),
    })
    await flushPromises()

    const close = view.get('.nsb__speed-notice .ui-notice-banner__close')
    const closeButton = close.element as HTMLButtonElement
    closeButton.focus()
    await close.trigger('click')
    await flushPromises()

    expect(view.find('.nsb__speed-notice').exists()).toBe(false)
    const region = view.get('.nsb__results').element
    expect(document.activeElement).toBe(region)
    expect(document.activeElement).not.toBe(document.body)
    expect(region.getAttribute('role')).toBe('region')
    expect(region.getAttribute('aria-label')).toBe('非标结果区域')
  })

  it('一键测速全部失败时清空；用户停止不清空也不显示失败提示', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    await flushPromises()
    results.append('nsb', nsb({ ip: '1.1.1.1' }))
    results.setSpeedOwner('nsb')

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'speed',
        label: '测速',
        phase: '测速完成',
        running: false,
        speedTotal: 2,
        speedSuccess: 0,
        speedFailed: 2,
        params: { kind: 'all' },
        startedAt: 'nsb-zero',
      }),
    })
    await flushPromises()
    expect(results.nsb).toEqual([])
    expect(progress.speedCleared.nsb).toBe(true)
    expect(view.find('.nsb__speed-notice').exists()).toBe(true)

    // 重新准备结果后用户主动停止：不清空、不展示失败提示，只提示任务已停止。
    results.append('nsb', nsb({ ip: '2.2.2.2' }))
    results.append('nsbSpeed', {
      ip: '2.2.2.2',
      port: 443,
      dc: '',
      dcCountry: '',
      region: '',
      city: '',
      minLatency: '',
      maxLatency: '',
      avgLatency: '',
      lossRate: 0,
      speed: '3.00MB/s',
    })
    progress.clearSpeedFailure('nsb')
    const toastBefore = useToastStore().items.length
    task.applyEnded({
      outcome: 'stopped',
      snapshot: snapshot({
        mode: 'speed',
        label: '测速',
        phase: '测速失败',
        running: false,
        speedQualified: 0,
        startedAt: 'nsb-stop',
      }),
    })
    await flushPromises()

    expect(results.nsb).toHaveLength(1)
    expect(results.nsbSpeed).toHaveLength(1)
    expect(progress.speedCleared.nsb).toBe(false)
    expect(view.find('.nsb__speed-notice').exists()).toBe(false)
    const added = useToastStore().items.slice(toastBefore)
    expect(added.some((item) => item.message === '任务已停止')).toBe(true)
    expect(added.some((item) => item.message === SPEED_CLEARED_TOAST_TEXT)).toBe(false)
  })

  it('恢复上次结果清除测速结束清空提示条', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    await flushPromises()
    results.append('nsb', nsb({ ip: '1.1.1.1' }))
    results.setSpeedOwner('nsb')
    // 模拟旧扫描/测速叠加与上一轮链路复验卡片，恢复后必须一并清除。
    progress.recordNsbScan(
      snapshot({ mode: 'nsb', label: '非标优选扫描', scanTotal: 10, scanSuccess: 8, startedAt: 'old-nsb' }),
    )
    progress.recordNsbSpeed(
      snapshot({ mode: 'speed', speedTotal: 4, startedAt: 'old-nsb-speed' }),
    )
    progress.recordNsbReallink(
      snapshot({ mode: 'reallink', label: '链路复验', startedAt: 'old-rl' }),
    )
    progress.setNsbReallinkApplied(true)
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'speed',
        label: '测速',
        phase: '测速完成',
        running: false,
        speedTotal: 1,
        speedSuccess: 0,
        speedFailed: 1,
        params: { kind: 'all' },
        startedAt: 'nsb-fail-restore',
      }),
    })
    await flushPromises()
    expect(progress.speedCleared.nsb).toBe(true)

    fake.state.lastResult = {
      mode: 'nsb',
      available: true,
      scanMode: 'httping',
      nsb: [nsb({ ip: '6.6.6.6', port: '8443', latency: '12ms' })],
      csv: {
        headers: ['IP地址', '端口号'],
        rows: [['6.6.6.6', '8443']],
        file: 'last-nsb.csv',
        status: 'success',
        message: '完成',
        qualifiedCount: 0,
      },
    }
    await view.get('.nsb__last-result').trigger('click')
    await flushPromises()
    const restore = document.body.querySelector<HTMLButtonElement>('.last-result__restore')
    expect(restore).not.toBeNull()
    restore!.click()
    await flushPromises()
    expect(progress.speedCleared.nsb).toBe(false)
    expect(view.find('.nsb__speed-notice').exists()).toBe(false)
    // 恢复后旧复验卡片与已应用标记、旧测速叠加全部清除，按恢复行重建非零扫描基线。
    expect(progress.nsbSpeed).toBeNull()
    expect(progress.nsbReallink).toBeNull()
    expect(progress.nsbReallinkApplied).toBe(false)
    expect(view.find('.nsb-progress--reallink').exists()).toBe(false)
    expect(progress.nsbScan).toMatchObject({
      scanTotal: 1,
      scanSuccess: 1,
      resultCount: 1,
      startedAt: 'restored-last-result',
    })

    // 恢复后立即测速：主线进度卡片沿用恢复后的非零扫描基线。
    task.applyProgress(
      snapshot({
        mode: 'speed',
        label: '测速',
        phase: '测速中',
        percent: 50,
        current: 1,
        total: 1,
        scanTotal: 0,
        scanSuccess: 0,
        scanFailed: 0,
        resultCount: 0,
        speedTotal: 1,
        speedSuccess: 0,
        speedFailed: 0,
        speedQualified: 0,
        running: true,
        startedAt: 'restore-nsb-speed',
      }),
    )
    await flushPromises()
    expect(view.get('.nsb-progress--main [role="progressbar"]').attributes('aria-label')).toBe(
      '非标测速进度',
    )
    expect(
      view
        .findAll('.nsb-progress--main .nsb-progress__stats dd')
        .map((item) => item.text()),
    ).toEqual(['1/1', '0', '1', '0/0', '0'])
  })

  it('非标扫描基准在测速中保留并叠加；复验运行中仅显示复验卡，结束后恢复主线测速卡', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    await flushPromises()
    results.append('nsb', nsb({ ip: '1.1.1.1' }))
    results.setSpeedOwner('nsb')

    task.applyProgress(
      snapshot({
        label: '非标优选扫描',
        mode: 'nsb',
        phase: '扫描完成',
        current: 10,
        total: 10,
        percent: 100,
        resultCount: 5,
        scanTotal: 10,
        scanSuccess: 8,
        scanFailed: 2,
        dcCount: 3,
        dcInfo: 'HKG',
        running: false,
        startedAt: 'nsb-scan-1',
      }),
    )
    await flushPromises()
    task.applyProgress(
      snapshot({
        label: '测速',
        mode: 'speed',
        phase: '测速中',
        current: 1,
        total: 3,
        percent: 33,
        resultCount: 0,
        scanTotal: 0,
        scanSuccess: 0,
        scanFailed: 0,
        speedTotal: 3,
        speedSuccess: 2,
        speedFailed: 1,
        speedQualified: 2,
        testCount: 0,
        dcCount: 0,
        dcInfo: undefined,
        running: true,
        startedAt: 'nsb-speed-1',
      }),
    )
    await flushPromises()

    let bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-label')).toBe('非标测速进度')
    expect(bar.attributes('aria-valuetext')).toBe('测速中 33%：测速成功 2/3')
    expect(view.findAll('.nsb-progress__stats dd').map((item) => item.text())).toEqual([
      '8/10',
      '2',
      '5',
      '2/1',
      '2',
      'HKG（3）',
    ])

    task.applyProgress(
      snapshot({
        label: '链路复验',
        mode: 'reallink',
        phase: '复验中',
        current: 1,
        total: 2,
        percent: 50,
        resultCount: 0,
        scanTotal: 0,
        scanSuccess: 0,
        scanFailed: 0,
        dcCount: 0,
        dcInfo: undefined,
        running: true,
        startedAt: 'nsb-rl-1',
      }),
    )
    await flushPromises()
    // 复验运行中：主线测速卡隐藏，只显示独立复验卡。
    expect(view.find('.nsb-progress--main').exists()).toBe(false)
    expect(view.findAll('[role="progressbar"]')).toHaveLength(1)
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('链路复验进度')
    expect(
      view.findAll('.nsb-progress--reallink .nsb-progress__stats dd').map((item) => item.text()),
    ).toEqual(['1/2', '—', '—'])
    expect(progress.nsbReallink?.mode).toBe('reallink')

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        label: '链路复验',
        mode: 'reallink',
        phase: '链路复验完成',
        current: 2,
        total: 2,
        percent: 100,
        resultCount: 1,
        scanTotal: 0,
        scanSuccess: 1,
        scanFailed: 1,
        dcCount: 0,
        dcInfo: undefined,
        running: false,
        startedAt: 'nsb-rl-1',
      }),
    })
    // 模拟实时结束处理器：复验实际替换成功后写入已应用标记。
    progress.setNsbReallinkApplied(true)
    await flushPromises()

    // 复验结束：独立复验卡消失，主线测速卡恢复并保留扫描基准与测速统计。
    expect(view.find('.nsb-progress--reallink').exists()).toBe(false)
    expect(view.findAll('[role="progressbar"]')).toHaveLength(1)
    expect(view.get('.nsb-progress--main [role="progressbar"]').attributes('aria-label')).toBe(
      '非标测速进度',
    )
    expect(
      view.findAll('.nsb-progress--main .nsb-progress__stats dd').map((item) => item.text()),
    ).toEqual(['8/10', '2', '5', '2/1', '2', 'HKG（3）'])

    // 开始新一轮复验清掉旧复验状态，主线卡片保持可用。
    await view.get('.nsb__reallink').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'reallink/start')).toBe(true)
    expect(progress.nsbReallink).toBeNull()
    expect(view.find('.nsb-progress--reallink').exists()).toBe(false)
    expect(view.findAll('[role="progressbar"]')).toHaveLength(1)
    expect(view.get('.nsb-progress--main [role="progressbar"]').attributes('aria-label')).toBe(
      '非标测速进度',
    )
  })

  it('新一轮非标扫描替换扫描基准并清除旧测速/复验叠加', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    await flushPromises()
    results.setSpeedOwner('nsb')

    task.applyProgress(
      snapshot({
        label: '非标优选扫描',
        mode: 'nsb',
        phase: '扫描完成',
        resultCount: 5,
        scanTotal: 10,
        scanSuccess: 8,
        scanFailed: 2,
        dcCount: 3,
        dcInfo: 'HKG',
        running: false,
        startedAt: 'nsb-old',
      }),
    )
    await flushPromises()
    task.applyProgress(
      snapshot({
        label: '测速',
        mode: 'speed',
        phase: '测速完成',
        speedTotal: 3,
        speedSuccess: 2,
        speedFailed: 1,
        speedQualified: 2,
        scanTotal: 0,
        scanSuccess: 0,
        scanFailed: 0,
        resultCount: 0,
        dcCount: 0,
        dcInfo: undefined,
        running: false,
        startedAt: 'nsb-speed-old',
      }),
    )
    await flushPromises()

    // 上一轮复验运行中状态也应随新一轮扫描重置（主线先隐藏，新扫描后恢复显示）。
    task.applyProgress(
      snapshot({
        label: '链路复验',
        mode: 'reallink',
        phase: '复验中',
        percent: 50,
        current: 1,
        total: 2,
        running: true,
        startedAt: 'nsb-reallink-old',
      }),
    )
    await flushPromises()
    expect(view.find('.nsb-progress--reallink').exists()).toBe(true)
    expect(view.find('.nsb-progress--main').exists()).toBe(false)

    task.applyProgress(
      snapshot({
        label: '非标优选扫描',
        mode: 'nsb',
        phase: '扫描中',
        current: 2,
        total: 12,
        percent: 17,
        resultCount: 1,
        scanTotal: 12,
        scanSuccess: 2,
        scanFailed: 0,
        speedTotal: 0,
        speedSuccess: 0,
        speedFailed: 0,
        speedQualified: 0,
        dcCount: 1,
        dcInfo: 'SJC',
        running: true,
        startedAt: 'nsb-new',
        updatedAt: 'u-new',
      }),
    )
    await flushPromises()

    const bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-label')).toBe('非标任务进度')
    expect(bar.attributes('aria-valuetext')).toBe(
      '扫描中 17%：扫描 2/12，结果 1，测速 0',
    )
    expect(view.findAll('.nsb-progress__stats dd').map((item) => item.text())).toEqual([
      '2/12',
      '0',
      '1',
      '0/0',
      '0',
      'SJC（1）',
    ])
    expect(view.find('.nsb-progress--reallink').exists()).toBe(false)
    expect(useProgressStore().nsbReallink).toBeNull()
  })

})
