import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import ResultExportModal from './ResultExportModal.vue'
import { useConfigStore } from '../../stores/config'
import { useConnectionStore } from '../../stores/connection'
import { useResultsStore } from '../../stores/results'
import { useToastStore } from '../../stores/toast'
import type { WsClient } from '../../lib/ws/client'
import type { ConfigFile, NSBResult, RemoteResultPayload, ScanResult, TestResult } from '../../lib/ws/protocol'

/** 最小配置夹具（覆盖导出与上传所需字段）。 */
function config(): ConfigFile {
  return {
    schema: 2,
    mode: 'official',
    cli: false,
    scan: { mode: 'tcping' },
    official: { speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 } },
    nsb: { speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 } },
    output: {
      export: {
        file: 'results',
        format: 'txt',
        fields: 'compact',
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
        repo: 'owner/repo',
        branch: 'main',
        path: 'results/ip.txt',
        message: 'update',
        token: '',
        tokenFile: '',
        upload: '/data/upload.txt',
      },
      edgeTunnel: { enabled: false, host: '', password: '', mode: 'overwrite' },
    },
  } as unknown as ConfigFile
}

/** 记录上行帧并回放配置的假客户端。 */
function fakeClient(status: 'open' | 'closed' = 'open') {
  const sent: Array<{ type: string; data: unknown }> = []
  const state = { failSend: false }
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
    request: vi.fn(async () => ({ config: config() })),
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

/** 官方测试夹具。 */
function test(part: Partial<TestResult> = {}): TestResult {
  return {
    ip: '1.1.1.1',
    port: 443,
    dc: 'SJC',
    dcCountry: 'US',
    region: 'CA',
    city: 'SJ',
    minLatency: '10ms',
    maxLatency: '10ms',
    avgLatency: '10ms',
    lossRate: 0,
    speed: '5.00MB/s',
    ...part,
  }
}

/** 非标结果夹具。 */
function nsb(part: Partial<NSBResult> = {}): NSBResult {
  return { ip: '1.1.1.1', port: '443', latency: '10ms', dc: 'SJC', loc: 'LAX', ...part }
}

/** 官方扫描结果夹具。 */
function scan(part: Partial<ScanResult> = {}): ScanResult {
  return {
    ip: '1.1.1.1',
    port: 443,
    dc: 'SJC',
    dcCountry: 'US',
    region: 'CA',
    city: 'SJ',
    latencyStr: '10ms',
    ...part,
  }
}

/** 在根容器内查找元素。 */
function q<T extends Element = HTMLElement>(selector: string): T | null {
  return document.body.querySelector<T>(selector)
}

/** 模拟输入框输入（原生 input 事件）。 */
function typeInto(selector: string, value: string): void {
  const input = q<HTMLInputElement>(`${selector} input`)
  if (!input) {
    throw new Error(`找不到输入框: ${selector}`)
  }
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
}

/** 模拟下拉选择。 */
function choose(selector: string, value: string): void {
  const select = q<HTMLSelectElement>(`${selector} select`)
  if (!select) {
    throw new Error(`找不到下拉框: ${selector}`)
  }
  select.value = value
  select.dispatchEvent(new Event('change', { bubbles: true }))
}

let pinia: Pinia
let wrapper: VueWrapper | null = null
let linkClick: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  pinia = createPinia()
  setActivePinia(pinia)
  ;(URL as unknown as { createObjectURL: unknown }).createObjectURL = vi.fn(() => 'blob:mock')
  ;(URL as unknown as { revokeObjectURL: unknown }).revokeObjectURL = vi.fn()
  linkClick = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
  linkClick.mockRestore()
})

/** 挂载弹窗并回填配置与假客户端。 */
function mountModal(defaultSource: 'officialTest' | 'nsb' | 'officialScan' = 'nsb') {
  const fake = fakeClient()
  useConnectionStore().setClient(fake.client)
  useConfigStore().applyConfig(config())
  wrapper = mount(ResultExportModal, {
    props: { open: true, defaultSource },
    global: { plugins: [pinia] },
    attachTo: document.body,
  })
  return fake
}

describe('ResultExportModal', () => {
  it('打开后渲染对话框、预览与来源切换', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    results.append('nsb', nsb())
    mountModal('nsb')
    await flushPromises()

    expect(q('[role="dialog"]')?.getAttribute('aria-label')).toBe('结果操作')
    const source = q<HTMLSelectElement>('[data-testid="export-source"] select')!
    expect(source.value).toBe('nsb')
    expect(q('.result-export__preview')?.textContent).toContain('1.1.1.1:443')

    choose('[data-testid="export-source"]', 'officialTest')
    choose('[data-result-key="format"]', 'csv')
    await flushPromises()
    expect(source.value).toBe('officialTest')
    expect(q('.result-export__preview')?.textContent).toContain('5.00MB/s')
  })

  it('导出与上传表单每个字段都渲染 hint', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    mountModal('nsb')
    await flushPromises()

    const dialog = q('[role="dialog"]')
    expect(dialog).not.toBeNull()
    const fields = Array.from(
      dialog!.querySelectorAll('.ui-input, .ui-select, .ui-switch'),
    )
    expect(fields.length).toBeGreaterThan(10)
    for (const field of fields) {
      const hint = field.querySelector(
        '.ui-input__message, .ui-select__message, .ui-switch__hint',
      )
      expect(hint, `字段缺少 hint: ${field.outerHTML}`).not.toBeNull()
      expect(hint!.textContent?.trim().length ?? 0).toBeGreaterThan(0)
    }
  })

  it('行号非法时阻止下载并聚焦首个错误字段', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    mountModal()
    await flushPromises()

    typeInto('[data-result-key="startRow"]', '0')
    await flushPromises()
    q('.result-export__download')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    expect(q('.result-export__error-summary')).not.toBeNull()
    expect(linkClick).not.toHaveBeenCalled()
    expect(document.activeElement).toBe(q('[data-result-key="startRow"] input'))
  })

  it('下载本地结果并添加 BOM', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    mountModal()
    await flushPromises()

    q('.result-export__download')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    expect(URL.createObjectURL).toHaveBeenCalledTimes(1)
    expect(linkClick).toHaveBeenCalledTimes(1)
    expect(useToastStore().items.some((item) => item.tone === 'success')).toBe(true)
  })

  it('上传 GitHub 发送 output 配置并携带 token，防双击', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    const fake = mountModal('officialTest')
    await flushPromises()

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'next')
    typeInto('[data-upload-key="path"]', 'out.txt')
    typeInto('[data-upload-key="token"]', 'secret-token')
    await flushPromises()

    const button = q('.result-export__github-submit')!
    button.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    button.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    const frames = fake.sent.filter((frame) => frame.type === 'remote/github')
    expect(frames).toHaveLength(1)
    const payload = frames[0].data as {
      config: { output: Record<string, unknown> }
      content: string
    }
    expect(Object.keys(payload).sort()).toEqual(['config', 'content'])
    expect(Object.keys(payload.config)).toEqual(['output'])
    expect(Object.keys(payload.config.output).sort()).toEqual(['edgeTunnel', 'export', 'github'])
    const output = payload.config.output as {
      export: { format: string }
      github: { repo: string; token: string }
    }
    expect(output.export.format).toBe('txt')
    expect(output.github.repo).toBe('me/repo')
    expect(output.github.token).toBe('secret-token')
    // 上传正文由前端按弹窗设置生成（官方测试来源、TXT compact、默认含 ip:port）。
    expect(payload.content).toContain('1.1.1.1:443')

    results.setRemote({ target: 'github', success: true, message: 'ok', url: 'https://example.com/x' })
    await flushPromises()
    expect(q('.result-export__github')?.textContent).toContain('上传成功')
    expect(q('.result-export__github-submit')?.hasAttribute('disabled')).toBe(false)
  })

  it('上传 EdgeTunnel 发送密码，失败显示 role=alert', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    const fake = mountModal('officialTest')
    await flushPromises()

    typeInto('[data-upload-key="edgeHost"]', 'https://edge.example')
    typeInto('[data-upload-key="edgePassword"]', 'edge-secret-pw')
    await flushPromises()
    q('.result-export__edge-submit')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    const frame = fake.sent.find((item) => item.type === 'remote/edgetunnel')
    expect(frame).toBeTruthy()
    const output = (frame!.data as { config: { output: { edgeTunnel: { password: string } } } })
      .config.output
    expect(output.edgeTunnel.password).toBe('edge-secret-pw')

    // 密码只进入上行帧，不得出现在可见文本/toast/console（输入框自身 value 除外）。
    expect(document.body.textContent ?? '').not.toContain('edge-secret-pw')
    expect(useToastStore().items.map((item) => item.message).join(' ')).not.toContain(
      'edge-secret-pw',
    )

    const failure: RemoteResultPayload = {
      target: 'edgetunnel',
      success: false,
      message: '网络错误',
    }
    results.setRemote(failure)
    await flushPromises()
    expect(q('.result-export__edge [role="alert"]')?.textContent).toContain('网络错误')
  })

  it('token 不出现在 DOM/toast/console', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    mountModal('officialTest')
    await flushPromises()
    const logs: string[] = []
    const errorSpy = vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
      logs.push(args.map((arg) => String(arg)).join(' '))
    })

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'next')
    typeInto('[data-upload-key="path"]', 'out.txt')
    typeInto('[data-upload-key="token"]', 'secret-token')
    await flushPromises()
    q('.result-export__github-submit')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    expect(document.body.textContent ?? '').not.toContain('secret-token')
    expect(useToastStore().items.map((item) => item.message).join(' ')).not.toContain(
      'secret-token',
    )
    expect(logs.join(' ')).not.toContain('secret-token')
    errorSpy.mockRestore()
  })

  it('弹窗编辑表单不写回已保存配置', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    const store = useConfigStore()
    mountModal('nsb')
    await flushPromises()
    const before = JSON.parse(JSON.stringify(store.config)) as ConfigFile

    choose('[data-result-key="format"]', 'csv')
    const fileInput = q<HTMLInputElement>('input[placeholder="cfdata-results"]')
    expect(fileInput).not.toBeNull()
    fileInput!.value = 'edited'
    fileInput!.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    expect(store.config).toEqual(before)
  })

  it('筛选后的字段解析与预览一致（不再勾选被筛掉的列）', async () => {
    const results = useResultsStore()
    results.append('officialTest', test({ ip: '1.1.1.1', speed: '5.00MB/s' }))
    results.append('officialTest', test({ ip: '2001:db8::1', speed: '' }))
    mountModal('officialTest')
    await flushPromises()

    choose('[data-result-key="ipType"]', 'ipv6')
    choose('[data-result-key="format"]', 'csv')
    await flushPromises()

    const speedField = Array.from(document.body.querySelectorAll<HTMLLabelElement>('.result-export__field'))
      .find((label) => label.textContent?.includes('下载速度'))
    expect(speedField?.querySelector('input')?.checked).toBe(false)
    expect(q('.result-export__preview')?.textContent).not.toContain('下载速度')
  })

  it('官方扫描来源隐藏丢包/网速过滤，仅保留延迟过滤', async () => {
    const results = useResultsStore()
    results.append('officialScan', scan())
    mountModal('officialScan')
    await flushPromises()

    choose('[data-testid="export-source"]', 'officialScan')
    await flushPromises()
    expect(q('[data-result-key="latencyMax"]')).not.toBeNull()
    expect(q('[data-result-key="lossMax"]')).toBeNull()
    expect(q('[data-result-key="speedMin"]')).toBeNull()
  })

  it('官方扫描来源上传时清空表单残留的丢包/网速过滤阈值', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    results.append('officialScan', scan())
    const fake = mountModal('officialTest')
    await flushPromises()

    // 先在官方测试来源设置丢包/网速阈值，再切到官方扫描；表单会保留旧值。
    typeInto('[data-result-key="lossMax"]', '5')
    typeInto('[data-result-key="speedMin"]', '2')
    choose('[data-testid="export-source"]', 'officialScan')
    await flushPromises()

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'main')
    typeInto('[data-upload-key="path"]', 'x.txt')
    typeInto('[data-upload-key="token"]', 't')
    await flushPromises()
    q('.result-export__github-submit')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    const frame = fake.sent.find((item) => item.type === 'remote/github')
    const payload = frame!.data as {
      config: { output: { export: { lossMax: number | null; speedMin: number | null } } }
    }
    expect(payload.config.output.export.lossMax).toBeNull()
    expect(payload.config.output.export.speedMin).toBeNull()
  })

  it('数值过滤实时影响预览，并把过滤后的内容作为上传正文', async () => {
    const results = useResultsStore()
    results.append('officialTest', test({ ip: '1.1.1.1', avgLatency: '10ms', speed: '' }))
    results.append('officialTest', test({ ip: '2.2.2.2', avgLatency: '40ms', speed: '' }))
    const fake = mountModal('officialTest')
    await flushPromises()

    typeInto('[data-result-key="latencyMax"]', '20')
    await flushPromises()
    expect(q('.result-export__preview')?.textContent).toContain('1.1.1.1')
    expect(q('.result-export__preview')?.textContent).not.toContain('2.2.2.2')

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'main')
    typeInto('[data-upload-key="path"]', 'x.txt')
    typeInto('[data-upload-key="token"]', 't')
    await flushPromises()
    q('.result-export__github-submit')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    const frame = fake.sent.find((item) => item.type === 'remote/github')
    const payload = frame!.data as { content: string; config: { output: { export: { latencyMax: number | null } } } }
    expect(payload.config.output.export.latencyMax).toBe(20)
    expect(payload.content).toContain('1.1.1.1')
    expect(payload.content).not.toContain('2.2.2.2')
  })

  it('筛选后无匹配行时禁用上传并提示无匹配行', async () => {
    const results = useResultsStore()
    results.append('officialTest', test({ ip: '1.1.1.1', avgLatency: '40ms', speed: '' }))
    mountModal('officialTest')
    await flushPromises()

    typeInto('[data-result-key="latencyMax"]', '10')
    await flushPromises()

    expect(q('.result-export__preview')?.textContent).toContain('（无可用行）')
    expect(document.body.textContent).toContain('无匹配行')
    const submit = q<HTMLButtonElement>('.result-export__github-submit')
    expect(submit?.disabled).toBe(true)
  })

  it('上传后断线复位 pending 并提示重试', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    mountModal('officialTest')
    await flushPromises()

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'main')
    typeInto('[data-upload-key="path"]', 'x.txt')
    typeInto('[data-upload-key="token"]', 't')
    await flushPromises()
    q('.result-export__github-submit')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    useConnectionStore().status = 'closed'
    await flushPromises()

    expect(q('.result-export__upload-error')?.textContent).toContain('连接已断开')
    expect(useToastStore().items.some((item) => item.message.includes('连接已断开'))).toBe(true)
  })

  it('上传约 130s 无回包复位 loading 并提示超时', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    mountModal('officialTest')
    await flushPromises()

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'main')
    typeInto('[data-upload-key="path"]', 'x.txt')
    typeInto('[data-upload-key="token"]', 't')
    await flushPromises()

    const original = globalThis.setTimeout
    let timeoutHandler: (() => void) | null = null
    const spy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((
      handler: TimerHandler,
      timeout?: number,
      ...args: unknown[]
    ) => {
      if (timeout === 130_000) {
        timeoutHandler = handler as () => void
        return 1 as unknown as ReturnType<typeof setTimeout>
      }
      return original(handler, timeout, ...args) as ReturnType<typeof setTimeout>
    }) as typeof setTimeout)

    q('.result-export__github-submit')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()
    expect(timeoutHandler).not.toBeNull()
    timeoutHandler!()
    await flushPromises()
    spy.mockRestore()

    expect(q('.result-export__upload-error')?.textContent).toContain('上传超时')
    expect(useToastStore().items.some((item) => item.message.includes('上传超时'))).toBe(true)
  })

  it('卸载后清理上传超时定时器，不再提示超时或改写状态', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    mountModal('officialTest')
    await flushPromises()

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'main')
    typeInto('[data-upload-key="path"]', 'x.txt')
    typeInto('[data-upload-key="token"]', 't')
    await flushPromises()

    const originalSetTimeout = globalThis.setTimeout
    const originalClearTimeout = globalThis.clearTimeout
    const active = new Map<number, () => void>()
    let nextId = 1
    const setSpy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((
      handler: TimerHandler,
      timeout?: number,
      ...args: unknown[]
    ) => {
      if (timeout === 130_000) {
        const id = nextId++
        active.set(id, handler as () => void)
        return id as unknown as ReturnType<typeof setTimeout>
      }
      return originalSetTimeout(handler, timeout, ...args) as ReturnType<typeof setTimeout>
    }) as typeof setTimeout)
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout').mockImplementation(((
      id?: ReturnType<typeof setTimeout>
    ) => {
      active.delete(id as unknown as number)
      if (id !== undefined) {
        originalClearTimeout(id)
      }
    }) as typeof clearTimeout)

    try {
      q('.result-export__github-submit')!.dispatchEvent(
        new MouseEvent('click', { bubbles: true }),
      )
      await flushPromises()
      expect(active.size).toBe(1)

      const toastCount = useToastStore().items.length
      wrapper?.unmount()
      wrapper = null
      await flushPromises()
      // 卸载应清除约 130s 定时器，模拟快进时无 handler 可触发。
      expect(active.size).toBe(0)

      for (const handler of Array.from(active.values())) {
        handler()
      }
      await flushPromises()
      expect(useToastStore().items.length).toBe(toastCount)
      expect(useToastStore().items.some((item) => item.message.includes('上传超时'))).toBe(false)
    } finally {
      setSpy.mockRestore()
      clearSpy.mockRestore()
    }
  })

  it('发送失败时提示且不复位按钮', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    const fake = mountModal('officialTest')
    fake.state.failSend = true
    await flushPromises()

    typeInto('[data-upload-key="repo"]', 'me/repo')
    typeInto('[data-upload-key="branch"]', 'main')
    typeInto('[data-upload-key="path"]', 'x.txt')
    typeInto('[data-upload-key="token"]', 't')
    await flushPromises()
    q('.result-export__github-submit')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    expect(q('.result-export__upload-error')?.textContent).toContain('发送失败')
    expect(fake.sent).toHaveLength(0)
    expect(q('.result-export__github-submit')?.hasAttribute('disabled')).toBe(false)
  })

  it('下载后端最近结果 CSV', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    results.setCsv({
      headers: ['IP地址', '端口号'],
      rows: [['1.1.1.1', '443']],
      file: 'nsb.csv',
      status: 'success',
      message: '已生成',
      qualifiedCount: 1,
    })
    mountModal('nsb')
    await flushPromises()

    expect(q('.result-export__csv .ui-badge--success')).not.toBeNull()
    q('.result-export__csv-download')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1)
    expect(linkClick).toHaveBeenCalledTimes(1)
  })

  it('官方来源同样展示后端最近结果 CSV 面板', async () => {
    const results = useResultsStore()
    results.append('officialTest', test())
    results.setCsv({
      headers: ['IP地址', '端口号'],
      rows: [['1.1.1.1', '443']],
      file: 'official.csv',
      status: 'success',
      message: '已保存',
      qualifiedCount: 1,
    })
    mountModal('officialTest')
    await flushPromises()

    const panel = q('.result-export__csv')
    expect(panel).not.toBeNull()
    expect(panel?.textContent).toContain('后端最近结果 CSV')
    expect(panel?.textContent).toContain('official.csv')
  })

  it('写入失败（file 为空）时禁用下载并提示未落盘', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    results.setCsv({
      headers: ['IP地址'],
      rows: [],
      file: '',
      status: 'failed',
      message: '结果 CSV 写入失败',
      qualifiedCount: 0,
    })
    mountModal('nsb')
    await flushPromises()

    const button = q('.result-export__csv-download') as HTMLButtonElement
    expect(button.disabled).toBe(true)
    const panel = q('.result-export__csv')
    expect(panel?.textContent).toContain('本次结果未落盘，暂无可下载的后端 CSV')
  })

  it('CSV 状态徽标本地化：失败/部分完成/未知回退与原始值提示', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    results.setCsv({
      headers: ['IP地址'],
      rows: [['1.1.1.1']],
      file: 'nsb.csv',
      status: 'failed',
      message: '生成失败',
      qualifiedCount: 0,
    })
    mountModal('nsb')
    await flushPromises()

    const failedBadge = q('.result-export__csv .ui-badge')
    expect(failedBadge?.textContent?.trim()).toBe('失败')
    expect(failedBadge?.classList.contains('ui-badge--danger')).toBe(true)
    expect(failedBadge?.getAttribute('title')).toBe('failed')

    results.setCsv({
      headers: ['IP地址'],
      rows: [['1.1.1.1']],
      file: 'nsb.csv',
      status: 'partial',
      message: '部分达标',
      qualifiedCount: 1,
    })
    await flushPromises()

    const partialBadge = q('.result-export__csv .ui-badge')
    expect(partialBadge?.textContent?.trim()).toBe('部分完成')
    expect(partialBadge?.classList.contains('ui-badge--warning')).toBe(true)
    expect(partialBadge?.getAttribute('title')).toBe('partial')

    results.setCsv({
      headers: ['IP地址'],
      rows: [['1.1.1.1']],
      file: 'nsb.csv',
      status: 'weird',
      message: '完成',
      qualifiedCount: 1,
    })
    await flushPromises()

    const unknownBadge = q('.result-export__csv .ui-badge')
    expect(unknownBadge?.textContent?.trim()).toBe('完成')
    expect(unknownBadge?.classList.contains('ui-badge--neutral')).toBe(true)
    expect(unknownBadge?.getAttribute('title')).toBe('weird')
  })

  it('后端 CSV 行结构异常时提示且不抛异常', async () => {
    const results = useResultsStore()
    results.append('nsb', nsb())
    results.setCsv({
      headers: ['IP地址'],
      rows: null as unknown as string[][],
      file: 'nsb.csv',
      status: 'success',
      message: '已生成',
      qualifiedCount: 1,
    })
    mountModal('nsb')
    await flushPromises()

    q('.result-export__csv-download')!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()

    expect(URL.createObjectURL).not.toHaveBeenCalled()
    expect(useToastStore().items.some((item) => item.message.includes('CSV 数据不完整'))).toBe(
      true,
    )
  })
})
