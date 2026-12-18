import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import OfficialView from './OfficialView.vue'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { SPEED_CLEARED_BANNER_TEXT, SPEED_CLEARED_TOAST_TEXT } from '../lib/progress'
import { installSpeedEndedDispatcher } from '../composables/useSpeedEnded'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useTaskStore } from '../stores/task'
import { useToastStore } from '../stores/toast'
import { PROXY_WARNING_COUNTDOWN_SECONDS, useProxyCountryStore } from '../stores/proxyCountry'
import type { WsClient } from '../lib/ws/client'
import type { ConfigFile, ScanResult, TaskSnapshot, TestResult } from '../lib/ws/protocol'

/** 后端默认配置。 */
function fullConfig(): ConfigFile {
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
      mixed: '',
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
    label: '官方优选',
    mode: 'official',
    phase: '测试中',
    message: '正在测试',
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
    testCount: 3,
    dcCount: 1,
    dcInfo: 'HKG',
    running: false,
    startedAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:01Z',
    ...overrides,
  }
}

/** 扫描结果夹具。 */
function scan(ip: string, latencyStr: string, dc = 'HKG', city = 'HK'): ScanResult {
  return { ip, port: 443, dc, dcCountry: 'HK', region: 'HK', city, latencyStr }
}

/** 测试结果夹具。 */
function test(ip: string, avgLatency: string, speed = '', dc = 'HKG'): TestResult {
  return {
    ip,
    port: 443,
    dc,
    dcCountry: 'HK',
    region: 'HK',
    city: 'HK',
    minLatency: avgLatency,
    maxLatency: avgLatency,
    avgLatency,
    lossRate: 0,
    speed,
  }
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
        return state.lastResult ?? { mode: 'official', available: false }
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
    on: vi.fn(() => () => {}),
    connect: vi.fn(),
    disconnect: vi.fn(),
    dispose: vi.fn(),
  }
  return { client: client as unknown as WsClient, sent, state }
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

/** 挂载官方页并按需回填已加载配置。 */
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
  const view = mount(OfficialView, { global: { plugins: [pinia] } })
  wrapper = view
  return { view, fake, connection, config }
}

/** 展开“扫描结果”卡片；该卡片现默认收起，需交互其表格前先展开。 */
async function expandScan(view: VueWrapper): Promise<void> {
  const toggle = view.find('.official__scan-toggle')
  if (toggle.exists() && toggle.attributes('aria-expanded') !== 'true') {
    await toggle.trigger('click')
    await flushPromises()
  }
}

/** 打开右下角结果操作悬浮菜单；清空/结果操作仅在菜单展开后渲染。 */
async function openDock(view: VueWrapper): Promise<void> {
  await view.get('.result-dock__fab').trigger('click')
  await flushPromises()
}

describe('OfficialView', () => {
  it('官方表单每个字段都渲染 hint', async () => {
    const { view } = mountPage()
    await flushPromises()

    const fields = view.findAll(
      '.official-controls .ui-input, .official-controls .ui-select',
    )
    expect(fields.length).toBeGreaterThan(5)
    for (const field of fields) {
      const hint = field.find('.ui-input__message, .ui-select__message')
      expect(hint.exists(), `字段缺少 hint: ${field.html()}`).toBe(true)
      expect(hint.text().trim().length).toBeGreaterThan(0)
    }
  })

  it('开始扫描发送完整 official 覆盖配置', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    await view.find('[data-path="official.port"] select').setValue('8443')
    await view.get('.official__start').trigger('click')

    const frame = fake.sent.find((item) => item.type === 'official/start')
    expect(frame).toBeTruthy()
    const override = (frame!.data as { config: Partial<ConfigFile> }).config
    expect(override).toEqual({
      scan: { mode: 'tcping' },
      official: {
        ipType: 4,
        threads: 100,
        port: 8443,
        delay: 500,
        dc: '',
        speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
      },
    })
  })

  it('代理告警时开始扫描被拦截，强制继续后才发送', async () => {
    // 仅伪造 setInterval，保留真实 setTimeout 供 flushPromises 使用。
    vi.useFakeTimers({ toFake: ['setInterval'] })
    try {
      const { view, fake } = mountPage('open', {
        proxyCountry: { cfCountry: 'HK', proxyWarning: true, geoCheckOK: true },
      })
      await flushPromises()

      await view.get('.official__start').trigger('click')
      await flushPromises()

      expect(fake.sent.some((item) => item.type === 'official/start')).toBe(false)
      const proxy = useProxyCountryStore()
      expect(proxy.modalOpen).toBe(true)
      expect(proxy.country).toBe('HK')

      await vi.advanceTimersByTimeAsync(PROXY_WARNING_COUNTDOWN_SECONDS * 1000)
      proxy.confirmForce()
      await flushPromises()

      expect(fake.sent.some((item) => item.type === 'official/start')).toBe(true)
      expect(proxy.modalOpen).toBe(false)
    } finally {
      vi.useRealTimers()
    }
  })

  it('高级设置默认收起、必要项常驻，高级字段报错时自动展开', async () => {
    const { view } = mountPage()
    await flushPromises()

    const advanced = view.get('[data-testid="advanced-settings"]')
    expect(advanced.attributes('open')).toBeUndefined()
    // 必要项（IP 类型、测试端口）渲染在折叠区之外，而非 advanced 的后代。
    expect(view.find('[data-path="official.ipType"]').exists()).toBe(true)
    expect(advanced.find('[data-path="official.ipType"]').exists()).toBe(false)
    expect(view.find('[data-path="official.port"]').exists()).toBe(true)
    expect(advanced.find('[data-path="official.port"]').exists()).toBe(false)

    await view.find('[data-path="official.threads"] input').setValue('')
    await view.get('.official__start').trigger('click')
    await flushPromises()
    expect(advanced.attributes('open')).toBeDefined()

    // 用户手动收起后，同一错误状态下不应被强制重开。
    ;(advanced.element as HTMLDetailsElement).open = false
    await advanced.trigger('toggle')
    expect(advanced.attributes('open')).toBeUndefined()

    // 再次提交产生新的 errors 引用，错误仍在 → 应重新展开。
    await view.get('.official__start').trigger('click')
    await flushPromises()
    expect(advanced.attributes('open')).toBeDefined()
  })

  it('未连接时禁用开始、隐藏测试/停止并显示提示', async () => {
    const { view } = mountPage('closed')
    await flushPromises()
    expect(view.text()).toContain('未连接')
    expect(view.get('.official__start').attributes('disabled')).toBeDefined()
    expect(view.find('.official__test-all').exists()).toBe(false)
    expect(view.find('.official__test-selected').exists()).toBe(false)
    expect(view.find('.official__stop').exists()).toBe(false)
  })

  it('按阶段隐藏按钮：测试需扫描结果、测试选中需勾选、停止需运行、结果操作仅官方结果', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    await flushPromises()

    // 无结果：仅开始常驻，测试/停止/清空/结果操作均隐藏。
    expect(view.find('.official__test-all').exists()).toBe(false)
    expect(view.find('.official__stop').exists()).toBe(false)
    expect(view.find('.result-dock__fab').exists()).toBe(false)
    expect(view.find('.official__clear').exists()).toBe(false)
    expect(view.find('.official__result-actions').exists()).toBe(false)

    // 仅有精简命中：悬浮按钮出现，展开菜单后清空可见，结果操作（仅官方 scan/test）隐藏。
    results.append('compact', scan('104.16.9.1', ''))
    await flushPromises()
    await openDock(view)
    expect(view.find('.official__clear').exists()).toBe(true)
    expect(view.find('.official__result-actions').exists()).toBe(false)

    // 有扫描结果：测试全部/选中、结果操作随结果出现。
    results.append('officialScan', scan('1.1.1.1', '10ms'))
    await flushPromises()
    expect(view.find('.official__test-all').exists()).toBe(true)
    expect(view.find('.official__test-selected').exists()).toBe(false)
    expect(view.find('.official__result-actions').exists()).toBe(true)

    // 勾选后测试选中出现；运行中停止出现、精简隐藏。
    await expandScan(view)
    await view.findAll('.scan-results input[type="checkbox"]')[0].setValue(true)
    task.applyProgress(snapshot({ running: true, percent: 10 }))
    await flushPromises()
    expect(view.find('.official__test-selected').exists()).toBe(true)
    expect(view.find('.official__stop').exists()).toBe(true)
    expect(view.find('.official__compact').exists()).toBe(false)
  })

  it('详细测试卡片按阶段出现，全部测速完成后隐藏继续测速', async () => {
    const { view } = mountPage()
    const results = useResultsStore()

    // 只有扫描结果、尚未测试：不渲染详细测试空表与测速按钮。
    results.append('officialScan', scan('1.1.1.1', '10ms'))
    await flushPromises()
    expect(view.find('.test-results').exists()).toBe(false)
    expect(view.text()).not.toContain('继续测速')

    // 出现测试行（尚未测速）：卡片与“继续测速”一并出现。
    results.append('officialTest', test('1.1.1.1', '20ms'))
    await flushPromises()
    expect(view.find('.test-results').exists()).toBe(true)
    expect(view.get('.test-results__actions').text()).toContain('继续测速')

    // 全部测速完成后隐藏“继续测速”，但仍保留“一键测速”重新测速。
    results.append('officialSpeed', test('1.1.1.1', '5ms', '2.00MB/s'))
    await flushPromises()
    expect(view.get('.test-results__actions').text()).not.toContain('继续测速')
    expect(view.get('.test-results__actions').text()).toContain('一键测速')
  })

  it('筛选排序应用后按优先级重排详细测试表', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '10ms', '1.00MB/s'))
    results.append('officialTest', test('2.2.2.2', '30ms', '10.00MB/s'))
    await flushPromises()

    /** 读取详细测试表首列 IP 顺序。 */
    const ips = (): string[] =>
      view
        .findAll('.test-results .ui-table__row')
        .map((row) => row.findAll('td')[0]?.findAll('.official-ip')[0]?.text() ?? '')

    // 默认按平均延迟升序：1.1.1.1（10ms）在前。
    expect(ips()).toEqual(['1.1.1.1', '2.2.2.2'])

    await openDock(view)
    await view.get('.official__sort').trigger('click')
    await flushPromises()

    /** 在 teleport 到 body 的弹窗中设置下拉值。 */
    const setSelect = (selector: string, value: string): void => {
      const select = document.body.querySelector<HTMLSelectElement>(selector)
      expect(select).not.toBeNull()
      select!.value = value
      select!.dispatchEvent(new Event('change'))
    }
    setSelect('[data-sort-priority-1]', 'speed')
    setSelect('[data-sort-priority-2]', 'loss')
    setSelect('[data-sort-priority-3]', 'latency')
    document.body.querySelector<HTMLButtonElement>('[data-apply-sort]')!.click()
    await flushPromises()

    // 网速降序：2.2.2.2（10MB/s）在前。
    expect(ips()).toEqual(['2.2.2.2', '1.1.1.1'])
    expect(results.officialSortPriorities).toEqual(['speed', 'loss', 'latency'])
  })

  it('测试全部发送去重 IP，测试选中发送勾选 IP', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('officialScan', scan('1.1.1.1', '30ms'))
    results.append('officialScan', scan('2.2.2.2', '10ms'))
    results.append('officialScan', scan('1.1.1.1', '20ms'))
    await flushPromises()

    await view.get('.official__test-all').trigger('click')
    const allFrames = fake.sent.filter((item) => item.type === 'official/test')
    const all = allFrames[allFrames.length - 1]
    expect((all.data as { ips: string[] }).ips).toEqual(['2.2.2.2', '1.1.1.1'])

    // 首个请求的 pending 由任务快照复位后，才允许发起第二次测试。
    task.applyProgress(snapshot({ running: false }))
    await flushPromises()
    await expandScan(view)
    await view.findAll('.scan-results input[type="checkbox"]')[0].setValue(true)
    await view.get('.official__test-selected').trigger('click')
    const selectedFrames = fake.sent.filter((item) => item.type === 'official/test')
    const selected = selectedFrames[selectedFrames.length - 1]
    expect((selected.data as { ips: string[] }).ips).toEqual(['2.2.2.2'])
  })

  it('数据中心汇总按 DC 聚合，并可对单个 DC 测试/测速', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('officialScan', scan('1.1.1.1', '20ms', 'HKG'))
    results.append('officialScan', scan('2.2.2.2', '30ms', 'hkg'))
    results.append('officialScan', scan('3.3.3.3', '50ms', 'SJC', 'San Jose'))
    await flushPromises()

    const summary = view.get('[data-testid="dc-summary"]')
    expect(summary.findAll('tbody tr')).toHaveLength(2)

    // HKG 行：最低延迟 20ms、唯一 IP 数 2；SJC 行：1 个 IP、50ms。
    const hkg = () => view.get('[data-dc="HKG"]')
    const sjc = () => view.get('[data-dc="SJC"]')
    expect(hkg().findAll('td')[3].text()).toBe('20ms')
    expect(hkg().findAll('td')[4].text()).toBe('2')
    expect(sjc().findAll('td')[3].text()).toBe('50ms')
    expect(sjc().findAll('td')[4].text()).toBe('1')

    // 尚无测试结果时每行只显示“测试”，不渲染“测速”。
    expect(hkg().find('.dc-summary__test').exists()).toBe(true)
    expect(hkg().find('.dc-summary__speed').exists()).toBe(false)
    expect(sjc().find('.dc-summary__test').exists()).toBe(true)
    expect(sjc().find('.dc-summary__speed').exists()).toBe(false)

    await hkg().get('.dc-summary__test').trigger('click')
    const testFrames = fake.sent.filter((item) => item.type === 'official/test')
    const payload = testFrames[testFrames.length - 1].data as {
      ips: string[]
      config: { official: { dc: string } }
    }
    expect(payload.ips).toEqual(['1.1.1.1', '2.2.2.2'])
    expect(payload.config.official.dc).toBe('')

    // 任务快照复位 pending 后注入 HKG 测试结果。
    task.applyProgress(snapshot({ running: false }))
    results.append('officialTest', test('1.1.1.1', '18ms'))
    results.append('officialTest', test('2.2.2.2', '28ms'))
    await flushPromises()

    // HKG 已有测试结果→只显示“测速”；SJC 仍未测试→保持“测试”按钮。
    expect(hkg().find('.dc-summary__test').exists()).toBe(false)
    expect(hkg().get('.dc-summary__speed').attributes('disabled')).toBeUndefined()
    expect(sjc().find('.dc-summary__speed').exists()).toBe(false)
    expect(sjc().find('.dc-summary__test').exists()).toBe(true)

    await hkg().get('.dc-summary__speed').trigger('click')
    const batchFrames = fake.sent.filter((item) => item.type === 'speed/batch')
    const batch = batchFrames[batchFrames.length - 1].data as {
      targets: Array<{ ip: string; port: number }>
      mode?: string
    }
    expect(batch.targets).toEqual([
      { ip: '1.1.1.1', port: 443 },
      { ip: '2.2.2.2', port: 443 },
    ])
    expect(batch.mode).toBe('official')
  })

  it('非法端口阻止发送并聚焦首个错误，修正后可发送', async () => {
    const { view, fake, config } = mountPage()
    await flushPromises()
    document.body.appendChild(view.element)

    const bad = fullConfig()
    bad.official.port = 1234
    config.applyConfig(bad)
    await flushPromises()
    await view.get('.official__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'official/start')).toBe(false)
    expect(view.text()).toContain(
      '官方端口仅支持 443、2053、2083、2087、2096、8443、80、8080、8880、2052、2082、2086、2095，实际为 1234',
    )
    expect(
      view.find('[data-path="official.port"] select').attributes('aria-invalid'),
    ).toBe('true')
    expect(document.activeElement).toBe(
      view.find('[data-path="official.port"] select').element,
    )

    await view.find('[data-path="official.port"] select').setValue('8443')
    await view.get('.official__start').trigger('click')
    expect(fake.sent.filter((item) => item.type === 'official/start')).toHaveLength(1)
  })

  it('连点开始只发送一帧', async () => {
    const { view, fake } = mountPage()
    await flushPromises()

    const start = view.get('.official__start')
    await start.trigger('click')
    await start.trigger('click')
    expect(fake.sent.filter((item) => item.type === 'official/start')).toHaveLength(1)
  })

  it('config/get 失败显示 role=alert，重试成功后清除', async () => {
    const { view, fake, config } = mountPage('open', { preload: false, failConfig: true })
    await flushPromises()
    expect(view.get('.official__banner--error').attributes('role')).toBe('alert')
    expect(view.text()).toContain('配置操作失败')

    fake.state.failConfig = false
    await view.get('.official__retry-config').trigger('click')
    await flushPromises()
    expect(config.loaded).toBe(true)
    expect(view.find('.official__banner--error').exists()).toBe(false)
  })

  it('发送失败显示错误 toast 且 pending 复位后可再次操作', async () => {
    const { view, fake } = mountPage()
    const toast = useToastStore()
    await flushPromises()

    fake.state.failSend = true
    await view.get('.official__start').trigger('click')
    await flushPromises()
    expect(fake.sent.some((item) => item.type === 'official/start')).toBe(false)
    expect(
      toast.items.some((item) => item.tone === 'error' && item.message.includes('发送失败')),
    ).toBe(true)
    expect(view.get('.official__start').attributes('disabled')).toBeUndefined()

    fake.state.failSend = false
    await view.get('.official__start').trigger('click')
    expect(fake.sent.filter((item) => item.type === 'official/start')).toHaveLength(1)
  })

  it('pending 超时 10s 后复位并提示可重试', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const { view, fake } = mountPage()
      const toast = useToastStore()
      await flushPromises()

      await view.get('.official__start').trigger('click')
      await flushPromises()
      expect(view.get('.official__start').attributes('disabled')).toBeDefined()

      vi.advanceTimersByTime(10_000)
      await flushPromises()
      expect(
        toast.items.some((item) => item.tone === 'info' && item.message.includes('请求超时')),
      ).toBe(true)
      expect(view.get('.official__start').attributes('disabled')).toBeUndefined()

      await view.get('.official__start').trigger('click')
      expect(fake.sent.filter((item) => item.type === 'official/start')).toHaveLength(2)
    } finally {
      vi.useRealTimers()
    }
  })

  it('已编辑后 config 到达不覆盖；“载入当前设置”强制同步；“恢复默认”后不被覆盖', async () => {
    const { view, config } = mountPage()
    const portSelect = () =>
      view.find('[data-path="official.port"] select').element as HTMLSelectElement
    await flushPromises()

    await view.find('[data-path="official.port"] select').setValue('8443')
    await flushPromises()
    expect(portSelect().value).toBe('8443')

    // 用户已编辑：新配置到达不应覆盖草稿。
    const first = fullConfig()
    first.official.port = 2053
    config.applyConfig(first)
    await flushPromises()
    expect(portSelect().value).toBe('8443')

    // 载入当前设置强制同步到配置值。
    await view.get('.official-controls__load').trigger('click')
    await flushPromises()
    expect(portSelect().value).toBe('2053')

    // 恢复默认后标记为已编辑，后续配置不再覆盖。
    await view.get('.official-controls__defaults').trigger('click')
    await flushPromises()
    expect(portSelect().value).toBe('443')

    const third = fullConfig()
    third.official.port = 8080
    config.applyConfig(third)
    await flushPromises()
    expect(portSelect().value).toBe('443')
  })

  it('speed 任务显示测速进度且不算其他任务', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    task.applyProgress(snapshot({ mode: 'official', running: true, percent: 10 }))
    await flushPromises()
    // 官方扫描运行时“开始扫描”按钮应处于 loading。
    expect(view.get('.official__start').attributes('aria-busy')).toBe('true')

    task.applyProgress(snapshot({ mode: 'speed', running: true, phase: '测速中', percent: 20 }))
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('官方测速进度')
    expect(view.text()).not.toContain('其他任务运行中')
    // 归属官方的测速任务只展示进度条，开始按钮不应 loading。
    expect(view.get('.official__start').attributes('aria-busy')).toBe('false')

    // 归属非标的 speed 任务不应在官方页展示官方进度，且视为其他任务。
    results.setSpeedOwner('nsb')
    task.applyProgress(snapshot({ mode: 'speed', running: true, phase: '测速中', percent: 30 }))
    await flushPromises()
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
    expect(view.text()).toContain('其他任务运行中')

    results.setSpeedOwner('official')
    task.applyProgress(snapshot({ mode: 'nsb', running: true }))
    await flushPromises()
    expect(view.text()).toContain('其他任务运行中')
  })

  it('进行中测速进度与结束规则同源：合法 section 优先、缺失回退 speedOwner、null 归官方', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    await flushPromises()

    // 缺 params.section 且 speedOwner=null：默认归官方展示并记录。
    expect(results.speedOwner).toBeNull()
    task.applyProgress(
      snapshot({ mode: 'speed', running: true, phase: '测速中', percent: 20 }),
    )
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('官方测速进度')
    expect(progress.officialSpeed?.percent).toBe(20)

    // 非法 section 且 speedOwner=null：同样默认官方。
    task.applyProgress(
      snapshot({
        mode: 'speed',
        running: true,
        phase: '测速中',
        percent: 25,
        params: { section: 'invalid', kind: 'all' },
      }),
    )
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('官方测速进度')
    expect(progress.officialSpeed?.percent).toBe(25)

    // 快照 section=official 与 speedOwner=nsb 冲突时以 section 为准，归官方并记录。
    results.setSpeedOwner('nsb')
    task.applyProgress(
      snapshot({
        mode: 'speed',
        running: true,
        phase: '测速中',
        percent: 35,
        params: { section: 'official', kind: 'all' },
      }),
    )
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('官方测速进度')
    expect(progress.officialSpeed?.percent).toBe(35)

    // 快照 section=nsb 覆盖 speedOwner=official：官方不展示、不误记录，并提示其他任务。
    results.setSpeedOwner('official')
    task.applyProgress(
      snapshot({
        mode: 'speed',
        running: true,
        phase: '测速中',
        percent: 45,
        params: { section: 'nsb', kind: 'all' },
      }),
    )
    await flushPromises()
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
    expect(view.text()).toContain('其他任务运行中')
    expect(progress.officialSpeed?.percent).toBe(35)

    // 缺失 section 且 speedOwner=nsb：回退非标，不覆盖官方保留统计。
    results.setSpeedOwner('nsb')
    task.applyProgress(
      snapshot({ mode: 'speed', running: true, phase: '测速中', percent: 55 }),
    )
    await flushPromises()
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
    expect(view.text()).toContain('其他任务运行中')
    expect(progress.officialSpeed?.percent).toBe(35)
  })

  it('归属非标的 speed 结束不在官方页提示官方测速完成', async () => {
    mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const toast = useToastStore()

    results.setSpeedOwner('nsb')
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({ mode: 'speed', running: false, startedAt: 'nsb-speed' }),
    })
    await flushPromises()
    expect(toast.items.some((item) => item.message.includes('官方测速完成'))).toBe(false)

    results.setSpeedOwner('official')
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'speed',
        running: false,
        speedQualified: 2,
        startedAt: 'official-speed',
      }),
    })
    await flushPromises()
    expect(toast.items.some((item) => item.message.includes('官方测速完成'))).toBe(true)
  })

  it('地址库精简结束按 compact 文案提示（完成/停止/异常）', async () => {
    mountPage()
    const task = useTaskStore()
    const toast = useToastStore()

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({ mode: 'compact', running: false, startedAt: 'compact-1' }),
    })
    await flushPromises()
    expect(toast.items.some((item) => item.message === '地址库精简完成')).toBe(true)

    // 零命中完成：info 文案提示保留原库，不误报成功。
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'compact',
        running: false,
        resultCount: 0,
        startedAt: 'compact-empty',
      }),
    })
    await flushPromises()
    expect(
      toast.items.some(
        (item) =>
          item.tone === 'info' &&
          item.message === '未发现可保留的 IPv4 子网，已保留原始地址库',
      ),
    ).toBe(true)

    task.applyEnded({
      outcome: 'stopped',
      snapshot: snapshot({ mode: 'compact', running: false, startedAt: 'compact-2' }),
    })
    await flushPromises()
    expect(toast.items.some((item) => item.message === '地址库精简已停止')).toBe(true)

    task.applyEnded({
      outcome: 'panic',
      error: 'boom',
      snapshot: snapshot({ mode: 'compact', running: false, startedAt: 'compact-3' }),
    })
    await flushPromises()
    expect(toast.items.some((item) => item.message.includes('任务异常'))).toBe(true)
  })

  it('地址库精简源加载失败（phase=精简失败, resultCount=0）弹 error，不误报零命中/成功', async () => {
    mountPage()
    const task = useTaskStore()
    const toast = useToastStore()

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'compact',
        running: false,
        phase: '精简失败',
        resultCount: 0,
        startedAt: 'compact-source-fail',
      }),
    })
    await flushPromises()

    expect(
      toast.items.some(
        (item) => item.tone === 'error' && item.message === '地址库精简失败，请查看服务端日志',
      ),
    ).toBe(true)
    // 源失败不得误报零命中的 info 或成功的 success。
    expect(
      toast.items.some((item) => item.message === '未发现可保留的 IPv4 子网，已保留原始地址库'),
    ).toBe(false)
    expect(toast.items.some((item) => item.message === '地址库精简完成')).toBe(false)
  })

  it('地址库精简写盘失败（phase=精简失败, resultCount=5）弹 error，不误报成功', async () => {
    mountPage()
    const task = useTaskStore()
    const toast = useToastStore()

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'compact',
        running: false,
        phase: '精简失败',
        resultCount: 5,
        startedAt: 'compact-write-fail',
      }),
    })
    await flushPromises()

    expect(
      toast.items.some(
        (item) => item.tone === 'error' && item.message === '地址库精简失败，请查看服务端日志',
      ),
    ).toBe(true)
    expect(toast.items.some((item) => item.message === '地址库精简完成')).toBe(false)
    expect(
      toast.items.some((item) => item.message === '未发现可保留的 IPv4 子网，已保留原始地址库'),
    ).toBe(false)
  })

  it('单行测速请求带 mode: official', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '20ms'))
    await flushPromises()

    await view.get('.test-results__speed-btn').trigger('click')
    const frame = fake.sent.find((item) => item.type === 'speed/start')
    expect((frame!.data as { mode?: string }).mode).toBe('official')
  })

  it('一键测速请求带 mode: official', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '20ms'))
    await flushPromises()

    // 测速操作独占一行，不再作为过滤工具栏的子节点。
    expect(view.find('.test-results__toolbar .test-results__actions').exists()).toBe(false)
    expect(view.get('.test-results__actions').text()).toContain('一键测速')

    await view.get('.test-results__actions .ui-button').trigger('click')
    const frame = fake.sent.find((item) => item.type === 'speed/batch')
    expect((frame!.data as { mode?: string }).mode).toBe('official')
  })

  it('进入页面清理上一页遗留的配置错误', async () => {
    const { view, config } = mountPage('open', { staleError: '上一页保存失败' })
    await flushPromises()
    expect(config.lastError).toBeNull()
    expect(view.find('.official__banner--error').exists()).toBe(false)
  })

  it('停止发送 task/stop，清空结果后回到空态', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    task.applyProgress(snapshot({ running: true, percent: 10 }))
    results.append('officialScan', scan('1.1.1.1', '10ms'))
    await flushPromises()

    await view.get('.official__stop').trigger('click')
    expect(fake.sent.some((item) => item.type === 'task/stop')).toBe(true)

    task.applyEnded({ outcome: 'stopped', snapshot: snapshot() })
    await flushPromises()
    await openDock(view)
    await view.get('.official__clear').trigger('click')
    expect(results.officialScan).toHaveLength(0)
    expect(view.text()).toContain('尚无官方结果')
    expect(view.find('[role="progressbar"]').exists()).toBe(false)
  })

  it('渲染进度、扫描结果与合并后的测速状态', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    task.applyProgress(snapshot({ percent: 42, phase: '测试中' }))
    results.append('officialScan', scan('1.1.1.1', '10ms'))
    results.append('officialTest', test('1.1.1.1', '20ms'))
    results.append('officialSpeed', test('1.1.1.1', '5ms', '2.00MB/s'))
    await flushPromises()

    const bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-valuenow')).toBe('42')
    expect(bar.attributes('aria-valuetext')).toContain('测试中')
    expect(view.text()).toContain('2.00MB/s')
    expect(view.text()).toContain('合格')
  })

  it('结果操作按钮仅在已有结果时出现，打开后以官方测试为默认来源', async () => {
    const { view } = mountPage()
    await flushPromises()
    expect(view.find('.result-dock__fab').exists()).toBe(false)
    expect(view.find('.official__result-actions').exists()).toBe(false)

    useResultsStore().append('officialTest', test('1.1.1.1', '10ms', '5.00MB/s'))
    await flushPromises()
    await openDock(view)
    await view.get('.official__result-actions').trigger('click')
    await flushPromises()

    const dialog = document.body.querySelector('[role="dialog"]')
    expect(dialog).not.toBeNull()
    expect(dialog?.getAttribute('aria-label')).toBe('结果操作')
    expect(dialog?.textContent).toContain('下载结果')
    const source = dialog?.querySelector('.result-export__config select') as HTMLSelectElement
    expect(source.value).toBe('officialTest')
    expect(dialog?.textContent).toContain('1.1.1.1:443#HKG')
  })

  it('筛选排序按钮仅在存在详细测试行时出现', async () => {
    const { view } = mountPage()
    await flushPromises()
    // 仅有扫描结果：结果操作可用，但无详细测试行时不应出现“筛选排序”。
    useResultsStore().append('officialScan', scan('1.1.1.1', '10ms'))
    await flushPromises()
    await openDock(view)
    expect(view.find('.official__result-actions').exists()).toBe(true)
    expect(view.find('.official__sort').exists()).toBe(false)

    // 追加详细测试行后出现。
    useResultsStore().append('officialTest', test('1.1.1.1', '10ms', '5.00MB/s'))
    await flushPromises()
    expect(view.find('.official__sort').exists()).toBe(true)
  })

  it('精简地址库按钮仅在已连接且无任务运行时出现', async () => {
    const disconnected = mountPage('closed')
    await flushPromises()
    expect(disconnected.view.find('.official__compact').exists()).toBe(false)
    wrapper?.unmount()
    wrapper = null

    const { view } = mountPage()
    await flushPromises()
    expect(view.get('.official__compact').attributes('disabled')).toBeUndefined()
    useTaskStore().applyProgress(snapshot({ mode: 'official', running: true }))
    await flushPromises()
    expect(view.find('.official__compact').exists()).toBe(false)
  })

  it('点击精简地址库发送 compact/start 并清空旧命中', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    results.append('compact', scan('9.9.9.9', ''))
    await flushPromises()

    await view.get('.official__compact').trigger('click')

    expect(fake.sent.some((item) => item.type === 'compact/start')).toBe(true)
    expect(results.compact).toHaveLength(0)
  })

  it('compact 任务展示地址库精简进度且不算其他任务', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    task.applyProgress(
      snapshot({
        mode: 'compact',
        running: true,
        phase: '精简第 1 轮',
        current: 1,
        total: 2,
        percent: 50,
        resultCount: 1,
      }),
    )
    await flushPromises()

    const bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-label')).toBe('地址库精简进度')
    expect(bar.attributes('aria-valuetext')).toContain('已命中 1 个子网')
    expect(view.text()).not.toContain('其他任务运行中')
  })

  it('仅有 compact 命中时展示独立卡片，不渲染官方扫描/测试卡片', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('compact', { ...scan('1.1.1.1', ''), port: 80 })
    await flushPromises()

    expect(view.text()).toContain('地址库精简命中')
    expect(view.get('.compact-results').text()).toContain('1.1.1.1')
    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.find('.test-results').exists()).toBe(false)
  })

  it('仅 compact 命中时清空结果可清空命中并回到空态', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('compact', scan('1.1.1.1', ''))
    await flushPromises()
    await openDock(view)

    const clear = view.get('.official__clear')
    expect(clear.attributes('disabled')).toBeUndefined()
    await clear.trigger('click')
    await flushPromises()

    expect(results.compact).toHaveLength(0)
    expect(view.text()).toContain('尚无官方结果')
  })

  it('详细测试按 DC 下拉筛选，扫描表与 DC 汇总不受影响', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('officialScan', scan('1.1.1.1', '10ms', 'HKG'))
    results.append('officialScan', scan('2.2.2.2', '20ms', 'NRT', 'Tokyo'))
    results.append('officialScan', scan('3.3.3.3', '30ms', 'SJC', 'San Jose'))
    results.append('officialTest', test('1.1.1.1', '15ms', '', 'HKG'))
    results.append('officialTest', test('2.2.2.2', '25ms', '', 'NRT'))
    results.append('officialTest', test('3.3.3.3', '35ms', '', 'SJC'))
    await flushPromises()
    await expandScan(view)

    const dcFilter = () => view.get('.test-results__dc-filter select')
    expect((dcFilter().element as HTMLSelectElement).value).toBe('all')
    expect(view.findAll('.test-results tbody tr')).toHaveLength(3)
    expect(view.findAll('.scan-results tbody tr')).toHaveLength(3)
    expect(view.findAll('[data-testid="dc-summary"] tbody tr')).toHaveLength(3)

    await dcFilter().setValue('NRT')
    await flushPromises()
    expect(view.findAll('.test-results tbody tr')).toHaveLength(1)
    expect(view.get('.test-results tbody tr').text()).toContain('2.2.2.2')
    // 扫描表与 DC 卡片不随测试表 DC 筛选变化。
    expect(view.findAll('.scan-results tbody tr')).toHaveLength(3)
    expect(view.findAll('[data-testid="dc-summary"] tbody tr')).toHaveLength(3)

    await dcFilter().setValue('all')
    await flushPromises()
    expect(view.findAll('.test-results tbody tr')).toHaveLength(3)
  })

  it('筛选 DC 后一键测速只发送该 DC 目标，继续测速按该 DC 未测行展示', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '10ms', '', 'HKG'))
    results.append('officialTest', test('2.2.2.2', '20ms', '5.00MB/s', 'NRT'))
    await flushPromises()

    const dcFilter = () => view.get('.test-results__dc-filter select')
    const actions = () => view.get('.test-results__actions').text()
    // 全部范围：HKG 仍有未测行 → “继续测速”可见。
    expect(actions()).toContain('继续测速')

    // NRT 全部已测 → “继续测速”隐藏。
    await dcFilter().setValue('NRT')
    await flushPromises()
    expect(actions()).not.toContain('继续测速')

    // 回到 HKG（仍有未测行）→ “继续测速”恢复；一键测速只发 HKG。
    await dcFilter().setValue('HKG')
    await flushPromises()
    expect(actions()).toContain('继续测速')

    await view.get('.test-results__actions .ui-button').trigger('click')
    const frames = fake.sent.filter((item) => item.type === 'speed/batch')
    const batch = frames[frames.length - 1].data as {
      targets: Array<{ ip: string; port: number }>
    }
    expect(batch.targets).toEqual([{ ip: '1.1.1.1', port: 443 }])
  })

  it('清空测试结果后 DC 筛选回到全部', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '10ms', '', 'HKG'))
    results.append('officialTest', test('2.2.2.2', '20ms', '', 'NRT'))
    await flushPromises()

    await view.get('.test-results__dc-filter select').setValue('NRT')
    await flushPromises()
    expect(view.findAll('.test-results tbody tr')).toHaveLength(1)

    results.clear('officialTest')
    await flushPromises()
    // 清空后重新产生多 DC 测试行，筛选应已回退全部。
    results.append('officialTest', test('1.1.1.1', '10ms', '', 'HKG'))
    results.append('officialTest', test('2.2.2.2', '20ms', '', 'NRT'))
    await flushPromises()

    expect(
      (view.get('.test-results__dc-filter select').element as HTMLSelectElement).value,
    ).toBe('all')
    expect(view.findAll('.test-results tbody tr')).toHaveLength(2)
  })

  it('空 DC 归一化展示为“未知”，按空值筛选只显示空 DC 行', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('9.9.9.9', '30ms', '', ''))
    results.append('officialTest', test('1.1.1.1', '10ms', '', 'HKG'))
    await flushPromises()

    const select = view.get('.test-results__dc-filter select')
    const options = Array.from((select.element as HTMLSelectElement).options).map((option) => ({
      value: option.value,
      label: option.text,
    }))
    // 空 DC 归一化为空键，选项值与展示文案与筛选键一致。
    expect(options).toContainEqual({ value: '', label: '未知' })

    await select.setValue('')
    await flushPromises()
    expect(view.findAll('.test-results tbody tr')).toHaveLength(1)
    expect(view.get('.test-results tbody tr').text()).toContain('9.9.9.9')
  })

  it('DC 选项来自全部测试行，合格过滤与 DC 筛选同时约束展示', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '10ms', '5.00MB/s', 'HKG'))
    results.append('officialTest', test('2.2.2.2', '20ms', '0.00MB/s', 'HKG'))
    results.append('officialTest', test('3.3.3.3', '30ms', '5.00MB/s', 'NRT'))
    await flushPromises()

    await view.get('.test-results__dc-filter select').setValue('HKG')
    await flushPromises()
    expect(view.findAll('.test-results tbody tr')).toHaveLength(2)

    await view.get('.test-results__filter:not(.test-results__dc-filter) select').setValue('qualified')
    await flushPromises()
    // 合格过滤不改变选项来源：所选 DC 即使部分行被过滤掉，选项仍保留。
    const dcSelect = view.get('.test-results__dc-filter select').element as HTMLSelectElement
    expect(Array.from(dcSelect.options).some((option) => option.value === 'HKG')).toBe(true)
    expect(view.findAll('.test-results tbody tr')).toHaveLength(1)
    expect(view.get('.test-results tbody tr').text()).toContain('1.1.1.1')

    await view.get('.test-results__filter:not(.test-results__dc-filter) select').setValue('unqualified')
    await flushPromises()
    // 展示行同时受合格与 DC 约束：只保留 HKG 的不合格行，NRT 行不出现。
    expect(view.findAll('.test-results tbody tr')).toHaveLength(1)
    expect(view.get('.test-results tbody tr').text()).toContain('2.2.2.2')
  })

  it('继续测速只发送所选 DC 内未测速行', async () => {
    const { view, fake } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '10ms', '5.00MB/s', 'HKG'))
    results.append('officialTest', test('2.2.2.2', '20ms', '', 'HKG'))
    results.append('officialTest', test('3.3.3.3', '30ms', '', 'NRT'))
    await flushPromises()

    await view.get('.test-results__dc-filter select').setValue('HKG')
    await flushPromises()

    const continueButton = view
      .findAll('.test-results__actions .ui-button')
      .find((button) => button.text().includes('继续测速'))
    expect(continueButton).toBeTruthy()
    await continueButton!.trigger('click')

    const frames = fake.sent.filter((item) => item.type === 'speed/batch')
    const batch = frames[frames.length - 1].data as {
      targets: Array<{ ip: string; port: number }>
    }
    // 仅发送 HKG 内尚未测速的行，已测行与其它 DC 均不参与。
    expect(batch.targets).toEqual([{ ip: '2.2.2.2', port: 443 }])
  })

  it('扫描结果默认收起，详细测试结束保持收起，可手动展开且清空后新结果仍默认收起', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('officialScan', scan('1.1.1.1', '10ms', 'HKG'))
    results.append('officialScan', scan('2.2.2.2', '20ms', 'NRT', 'Tokyo'))
    results.append('officialTest', test('1.1.1.1', '15ms', '', 'HKG'))
    results.append('officialTest', test('2.2.2.2', '25ms', '', 'NRT'))
    await flushPromises()

    // 默认收起：无扫描表，仅显示“已收起 N 条”占位。
    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.get('.official__scan-collapsed').text()).toContain('已收起 2 条扫描结果')
    expect(view.get('.official__scan-toggle').attributes('aria-expanded')).toBe('false')
    expect(view.get('.official__scan-toggle').text()).toContain('展开')

    // 手动展开后可见。
    await view.get('.official__scan-toggle').trigger('click')
    expect(view.find('.scan-results').exists()).toBe(true)
    expect(view.get('.official__scan-toggle').text()).toContain('收起')

    // 切换 DC 不改变展开状态。
    await view.get('.test-results__dc-filter select').setValue('NRT')
    await flushPromises()
    expect(view.find('.scan-results').exists()).toBe(true)

    // 用户展开时，非详细测试（如扫描）结束不强制收起。
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'official',
        label: '官方优选扫描',
        running: false,
        startedAt: 'scan-1',
      }),
    })
    await flushPromises()
    expect(view.find('.scan-results').exists()).toBe(true)

    // 详细测试结束 → 强制收起。
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'official',
        label: '官方详细测试',
        running: false,
        startedAt: 'detail-1',
      }),
    })
    await flushPromises()
    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.get('.official__scan-toggle').attributes('aria-expanded')).toBe('false')

    // 展开后清空并重新扫描：新结果仍默认收起。
    await view.get('.official__scan-toggle').trigger('click')
    expect(view.find('.scan-results').exists()).toBe(true)
    results.clear('officialScan')
    await flushPromises()
    results.append('officialScan', scan('3.3.3.3', '30ms', 'SJC', 'San Jose'))
    await flushPromises()
    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.get('.official__scan-toggle').attributes('aria-expanded')).toBe('false')
    expect(view.get('.official__scan-collapsed').text()).toContain('已收起 1 条扫描结果')
  })

  it('无扫描结果时不渲染扫描结果卡片', async () => {
    const { view } = mountPage()
    useResultsStore().append('officialTest', test('1.1.1.1', '10ms'))
    await flushPromises()

    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.find('.official__scan-toggle').exists()).toBe(false)
    expect(view.find('.test-results').exists()).toBe(true)
  })

  it('测试运行中清空后结束不误收起，新扫描结果仍默认收起', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    await flushPromises()

    // 模拟测试运行中已清空扫描结果：结束时结果为空。
    results.clear('officialScan')
    await flushPromises()
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'official',
        label: '官方详细测试',
        running: false,
        startedAt: 'detail-cleared',
      }),
    })
    await flushPromises()

    // 无扫描结果时不应强制收起（无卡片）。
    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.find('.official__scan-collapsed').exists()).toBe(false)

    // 随后产生新扫描结果：按新语义默认收起。
    results.append('officialScan', scan('1.1.1.1', '10ms', 'HKG'))
    await flushPromises()
    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.get('.official__scan-toggle').attributes('aria-expanded')).toBe('false')
    expect(view.get('.official__scan-collapsed').text()).toContain('已收起 1 条扫描结果')
  })

  it('同一 tick 内清空后立即追加扫描结果，长度归零复位即时生效', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('officialScan', scan('1.1.1.1', '10ms', 'HKG'))
    results.append('officialScan', scan('2.2.2.2', '20ms', 'NRT', 'Tokyo'))
    await flushPromises()

    // 默认收起；先手动展开，验证清空后会复位为默认收起。
    await expandScan(view)
    expect(view.find('.scan-results').exists()).toBe(true)

    // 同一同步 tick 内清空并立刻追加（中间不 await），
    // 用于钉住 `flush: 'sync'`：若改为批处理会错过长度归零而保留展开状态。
    results.clear('officialScan')
    results.append('officialScan', scan('3.3.3.3', '30ms', 'SJC', 'San Jose'))
    await flushPromises()
    expect(view.find('.scan-results').exists()).toBe(false)
    expect(view.get('.official__scan-toggle').attributes('aria-expanded')).toBe('false')
    expect(view.get('.official__scan-collapsed').text()).toContain('已收起 1 条扫描结果')
  })

  it('收起占位显示已选数量', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('officialScan', scan('1.1.1.1', '10ms', 'HKG'))
    results.append('officialScan', scan('2.2.2.2', '20ms', 'NRT', 'Tokyo'))
    await flushPromises()

    // 展开后勾选前两行扫描结果。
    await expandScan(view)
    const checkboxes = view.findAll('.scan-results input[type="checkbox"]')
    expect(checkboxes.length).toBe(2)
    await checkboxes[0].setValue(true)
    await checkboxes[1].setValue(true)

    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'official',
        label: '官方详细测试',
        running: false,
        startedAt: 'detail-selected',
      }),
    })
    await flushPromises()

    const collapsed = view.get('.official__scan-collapsed').text()
    expect(collapsed).toContain('已收起 2 条扫描结果')
    expect(collapsed).toContain('已选 2 个 IP')
  })

  it('未勾选任何扫描行时收起占位不含已选数量', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    results.append('officialScan', scan('1.1.1.1', '10ms', 'HKG'))
    results.append('officialScan', scan('2.2.2.2', '20ms', 'NRT', 'Tokyo'))
    await flushPromises()

    // 不勾选任何行，直接触发详细测试结束收起。
    task.applyEnded({
      outcome: 'complete',
      snapshot: snapshot({
        mode: 'official',
        label: '官方详细测试',
        running: false,
        startedAt: 'detail-no-selected',
      }),
    })
    await flushPromises()

    const collapsed = view.get('.official__scan-collapsed').text()
    expect(collapsed).toContain('已收起 2 条扫描结果')
    expect(collapsed).not.toContain('已选')
  })

  it('上次结果按钮常驻，未连接时禁用', async () => {
    const { view } = mountPage('closed')
    await flushPromises()

    expect(view.find('.official__last-result').exists()).toBe(true)
    expect(view.get('.official__last-result').attributes('disabled')).toBeDefined()
  })

  it('上次结果按钮在任务运行中禁用', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    await flushPromises()

    expect(view.get('.official__last-result').attributes('disabled')).toBeUndefined()
    task.applyProgress(snapshot({ running: true }))
    await flushPromises()
    expect(view.get('.official__last-result').attributes('disabled')).toBeDefined()
  })

  it('点击上次结果无结果时提示且不打开弹窗', async () => {
    const { view } = mountPage()
    const toast = useToastStore()
    await flushPromises()

    await view.get('.official__last-result').trigger('click')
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
      mode: 'official',
      available: true,
      scanMode: 'httping',
      testMode: 'tcping',
      scans: [scan('5.5.5.5', '30ms')],
      tests: [],
      scanCsv: {
        headers: ['IP地址'],
        rows: [['5.5.5.5']],
        file: 'last-scan.csv',
        status: 'success',
        message: '完成',
        qualifiedCount: 0,
      },
    }

    await view.get('.official__last-result').trigger('click')
    await flushPromises()
    expect(document.body.querySelector('.last-result')).not.toBeNull()
    expect(document.body.textContent).toContain('last-scan.csv')

    const restore = document.body.querySelector<HTMLButtonElement>('.last-result__restore')
    expect(restore).not.toBeNull()
    restore!.click()
    await flushPromises()

    expect(results.officialScan.map((item) => item.ip)).toEqual(['5.5.5.5'])
    expect(results.officialScanMode).toBe('httping')
    expect(results.officialTestMode).toBe('tcping')
    expect(view.find('.result-dock__fab').exists()).toBe(true)
    expect(toast.items.some((item) => item.message.includes('已恢复上次结果'))).toBe(true)
  })

  it('详细测试行按合格状态挂蒙版，IP 复制为 ip:port 且仅渲染 ⓘ', async () => {
    const { view } = mountPage()
    const results = useResultsStore()
    results.append('officialTest', test('1.1.1.1', '20ms', '5.00MB/s'))
    results.append('officialTest', test('2.2.2.2', '30ms', '0.05MB/s'))
    await flushPromises()

    const rows = view.findAll('.test-results tbody tr')
    expect(rows[0].classes()).toContain('row-qualified')
    expect(rows[1].classes()).toContain('row-unqualified')

    const firstIp = view.get('.test-results .official-ip')
    expect(firstIp.attributes('title')).toBe('复制 1.1.1.1:443')
    expect(view.findAll('.test-results .ip-detail-link')).toHaveLength(2)
    expect(view.find('.test-results .ip-origin-marker').exists()).toBe(false)
  })

  it('官方一键测速全部失败后仅清空详细测试与测速，保留扫描/精简与 CSV 元数据并展示持久提示条', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    await flushPromises()

    results.append('officialScan', scan('1.1.1.1', '10ms'))
    results.append('officialTest', test('2.2.2.2', '10ms', '5.00MB/s'))
    results.append('officialSpeed', test('2.2.2.2', '10ms'))
    results.append('compact', scan('9.9.9.9', '5ms'))
    results.setOfficialScanMode('httping')
    results.setOfficialTestMode('httping')
    results.setSortPriorities('official', ['speed'])
    results.setCsvHeader({ headers: ['IP地址'], rows: [], file: 'x-test.csv' })
    results.setCsv({
      headers: ['IP地址'],
      rows: [['2.2.2.2']],
      file: 'x-test.csv',
      status: 'success',
      message: '完成',
      qualifiedCount: 1,
    })
    results.setSpeedOwner('official')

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
        startedAt: 'official-fail-phase',
      }),
    })
    await flushPromises()

    expect(results.officialTest).toEqual([])
    expect(results.officialSpeed).toEqual([])
    expect(results.officialScan.map((item) => item.ip)).toEqual(['1.1.1.1'])
    expect(results.compact.map((item) => item.ip)).toEqual(['9.9.9.9'])
    expect(results.officialScanMode).toBe('httping')
    expect(results.officialTestMode).toBe('httping')
    expect(results.officialSortPriorities).toEqual(['speed'])
    expect(results.lastCsvHeader?.file).toBe('x-test.csv')
    expect(results.lastCsv?.file).toBe('x-test.csv')
    expect(progress.speedCleared).toEqual({ official: true, nsb: false })
    // 详细测试表已清空（不再渲染），扫描结果与提示条仍保留。
    expect(view.find('.test-results').exists()).toBe(false)
    expect(view.find('.official__scan-collapsed').exists()).toBe(true)
    const banner = view.get('.official__speed-notice')
    expect(banner.attributes('role')).toBe('status')
    expect(banner.text()).toContain(SPEED_CLEARED_BANNER_TEXT)
    expect(
      toast.items.filter(
        (item) => item.tone === 'error' && item.message === SPEED_CLEARED_TOAST_TEXT,
      ),
    ).toHaveLength(1)
    expect(
      toast.items.some(
        (item) => item.message.includes('官方测速完成') || item.message.includes('官方任务完成'),
      ),
    ).toBe(false)

    await banner.get('.ui-notice-banner__close').trigger('click')
    await flushPromises()
    expect(progress.speedCleared.official).toBe(false)
    expect(view.find('.official__speed-notice').exists()).toBe(false)
  })

  it('关闭测速结束清空提示条后焦点落到结果区而非 body', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    await flushPromises()
    document.body.appendChild(view.element)

    results.append('officialTest', test('2.2.2.2', '10ms'))
    results.setSpeedOwner('official')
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
        startedAt: 'official-focus',
      }),
    })
    await flushPromises()

    const close = view.get('.official__speed-notice .ui-notice-banner__close')
    const closeButton = close.element as HTMLButtonElement
    closeButton.focus()
    await close.trigger('click')
    await flushPromises()

    expect(view.find('.official__speed-notice').exists()).toBe(false)
    const region = view.get('.official__results').element
    expect(document.activeElement).toBe(region)
    expect(document.activeElement).not.toBe(document.body)
    expect(region.getAttribute('role')).toBe('region')
    expect(region.getAttribute('aria-label')).toBe('官方结果区域')
  })

  it('一键测速全部失败时清空并提示；用户停止不清空也不提示', async () => {
    const first = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    const toast = useToastStore()
    await flushPromises()

    results.append('officialTest', test('2.2.2.2', '10ms'))
    results.setSpeedOwner('official')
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
        startedAt: 'official-zero',
      }),
    })
    await flushPromises()
    expect(results.officialTest).toEqual([])
    expect(progress.speedCleared.official).toBe(true)
    expect(first.view.find('.official__speed-notice').exists()).toBe(true)
    expect(progress.speedCleared.official).toBe(true)
    wrapper?.unmount()
    wrapper = null
    resetPinia()

    const second = mountPage()
    const task2 = useTaskStore()
    const results2 = useResultsStore()
    const progress2 = useProgressStore()
    const toast2 = useToastStore()
    await flushPromises()
    results2.append('officialTest', test('2.2.2.2', '10ms'))
    results2.append('officialSpeed', test('2.2.2.2', '10ms'))
    results2.setCsvHeader({ headers: ['IP地址'], rows: [], file: 'keep.csv' })
    results2.setSpeedOwner('official')

    task2.applyEnded({
      outcome: 'stopped',
      snapshot: snapshot({
        mode: 'speed',
        label: '测速',
        phase: '测速失败',
        running: false,
        speedQualified: 0,
        startedAt: 'official-stop',
      }),
    })
    await flushPromises()

    expect(results2.officialTest).toHaveLength(1)
    expect(results2.officialSpeed).toHaveLength(1)
    expect(results2.lastCsvHeader?.file).toBe('keep.csv')
    expect(progress2.speedCleared.official).toBe(false)
    expect(second.view.find('.official__speed-notice').exists()).toBe(false)
    expect(toast2.items.some((item) => item.message === '任务已停止')).toBe(true)
    expect(toast2.items.some((item) => item.message === SPEED_CLEARED_TOAST_TEXT)).toBe(false)
    expect(
      toast.items.some((item) => item.message.includes('官方测速完成')),
    ).toBe(false)
  })

  it('恢复上次结果、清空结果与开始新任务会清除测速结束清空提示条', async () => {
    const { view, fake } = mountPage()
    const task = useTaskStore()
    const results = useResultsStore()
    const progress = useProgressStore()
    await flushPromises()

    const fail = (startedAt: string): void => {
      results.setSpeedOwner('official')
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
          startedAt,
        }),
      })
    }
    results.append('officialScan', scan('1.1.1.1', '10ms'))
    results.append('officialTest', test('2.2.2.2', '10ms'))
    // 模拟旧会话残留的测试/测速叠加，恢复后必须被替换而不是沿用。
    progress.recordOfficialTest(
      snapshot({ label: '官方详细测试', mode: 'official', testCount: 9, startedAt: 'old-t' }),
    )
    progress.recordOfficialSpeed(
      snapshot({ mode: 'speed', speedTotal: 5, startedAt: 'old-speed' }),
    )
    fail('official-fail-restore')
    await flushPromises()
    expect(progress.speedCleared.official).toBe(true)

    fake.state.lastResult = {
      mode: 'official',
      available: true,
      scanMode: 'httping',
      testMode: 'httping',
      scans: [scan('5.5.5.5', '30ms')],
      tests: [test('5.5.5.5', '30ms')],
      testCsv: {
        headers: ['IP地址'],
        rows: [['5.5.5.5']],
        file: 'last-official-test.csv',
        status: 'success',
        message: '完成',
        qualifiedCount: 1,
      },
    }
    await view.get('.official__last-result').trigger('click')
    await flushPromises()
    const restore = document.body.querySelector<HTMLButtonElement>('.last-result__restore')
    expect(restore).not.toBeNull()
    restore!.click()
    await flushPromises()
    expect(progress.speedCleared.official).toBe(false)
    expect(view.find('.official__speed-notice').exists()).toBe(false)
    // 恢复后按恢复行重建非零扫描/测试基线，旧测试/测速叠加清除。
    expect(progress.officialSpeed).toBeNull()
    expect(progress.officialScan).toMatchObject({
      scanTotal: 1,
      scanSuccess: 1,
      resultCount: 1,
      startedAt: 'restored-last-result',
    })
    expect(progress.officialTestCount).toBe(1)

    // 恢复后立即测速：进度卡片沿用恢复后的非零扫描/测试基线。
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
        startedAt: 'restore-official-speed',
      }),
    )
    await flushPromises()
    expect(view.get('[role="progressbar"]').attributes('aria-label')).toBe('官方测速进度')
    expect(
      view.findAll('.official-progress__stats dd').map((item) => item.text()),
    ).toEqual(['1/1', '0', '1', '0/0', '0', '1'])

    results.append('officialScan', scan('6.6.6.6', '20ms'))
    results.append('officialTest', test('6.6.6.6', '20ms'))
    fail('official-fail-clear')
    await flushPromises()
    expect(view.find('.official__speed-notice').exists()).toBe(true)
    await openDock(view)
    await view.get('.official__clear').trigger('click')
    await flushPromises()
    expect(progress.speedCleared.official).toBe(false)
    expect(view.find('.official__speed-notice').exists()).toBe(false)

    results.append('officialScan', scan('7.7.7.7', '20ms'))
    fail('official-fail-start')
    await flushPromises()
    expect(view.find('.official__speed-notice').exists()).toBe(true)
    await view.get('.official__start').trigger('click')
    await flushPromises()
    expect(progress.speedCleared.official).toBe(false)
    expect(view.find('.official__speed-notice').exists()).toBe(false)
  })

  it('官方扫描基准在详细测试与测速卡片中保留，并叠加测试/测速统计', async () => {
    const { view } = mountPage()
    const task = useTaskStore()
    await flushPromises()

    task.applyProgress(
      snapshot({
        label: '官方优选扫描',
        mode: 'official',
        phase: '扫描完成',
        current: 10,
        total: 10,
        percent: 100,
        resultCount: 6,
        scanTotal: 10,
        scanSuccess: 8,
        scanFailed: 2,
        dcCount: 2,
        dcInfo: 'HKG/SJC',
        running: false,
        startedAt: 'official-scan-a',
      }),
    )
    await flushPromises()
    task.applyProgress(
      snapshot({
        label: '官方详细测试',
        mode: 'official',
        phase: '测试中',
        current: 3,
        total: 3,
        percent: 60,
        resultCount: 3,
        scanTotal: 3,
        scanSuccess: 3,
        scanFailed: 0,
        testCount: 3,
        dcCount: 0,
        dcInfo: undefined,
        running: true,
        startedAt: 'official-test-a',
        updatedAt: 'u-test',
      }),
    )
    await flushPromises()

    let bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-label')).toBe('官方任务进度')
    expect(bar.attributes('aria-valuetext')).toBe(
      '测试中 60%：扫描 8/10，测试 3，测速 0',
    )
    expect(view.findAll('.official-progress__stats dd').map((item) => item.text())).toEqual([
      '8/10',
      '2',
      '3',
      '0/0',
      '0',
      'HKG/SJC（2）',
    ])

    task.applyProgress(
      snapshot({
        label: '测速',
        mode: 'speed',
        phase: '测速中',
        current: 1,
        total: 2,
        percent: 50,
        resultCount: 0,
        scanTotal: 0,
        scanSuccess: 0,
        scanFailed: 0,
        speedTotal: 2,
        speedSuccess: 1,
        speedFailed: 0,
        speedQualified: 1,
        testCount: 0,
        dcCount: 0,
        dcInfo: undefined,
        running: true,
        startedAt: 'official-speed-a',
        updatedAt: 'u-speed',
      }),
    )
    await flushPromises()

    bar = view.get('[role="progressbar"]')
    expect(bar.attributes('aria-label')).toBe('官方测速进度')
    expect(bar.attributes('aria-valuetext')).toBe('测速中 50%：测速成功 1/2')
    expect(view.findAll('.official-progress__stats dd').map((item) => item.text())).toEqual([
      '8/10',
      '2',
      '3',
      '1/0',
      '1',
      'HKG/SJC（2）',
    ])
  })

})
