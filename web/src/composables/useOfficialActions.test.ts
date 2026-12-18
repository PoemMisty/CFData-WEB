import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import {
  DEFAULT_OFFICIAL_FORM,
  validateOfficialForm,
  type OfficialForm,
} from '../lib/official'
import type { ConfigFile, ScanResult } from '../lib/ws/protocol'
import { useConfigStore } from '../stores/config'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useOfficialActions } from './useOfficialActions'
import type { OfficialAction } from './useOfficialPending'

/** 最小配置夹具（官方页覆盖只需 scan 与 official）。 */
function config(): ConfigFile {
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
  } as unknown as ConfigFile
}

/** 扫描结果夹具；dc 缺省为空。 */
function scan(ip: string, dc = ''): ScanResult {
  return { ip, port: 443, dc, dcCountry: '', region: '', city: '', latencyStr: '10ms' }
}

/** 构造官方动作依赖；表单使用 httping 且发送成功。 */
function setup(
  initialScans: ScanResult[] = [scan('1.1.1.1')],
  options: {
    sendOk?: boolean
    canCompact?: boolean
    guard?: (proceed: () => void, cancel?: () => void) => void
  } = {},
) {
  const form = ref<OfficialForm>({ ...DEFAULT_OFFICIAL_FORM, scanMode: 'httping' })
  const selectedIps = ref<string[]>([])
  const pending = ref<OfficialAction | null>(null)
  const scanResults = ref<ScanResult[]>(initialScans)
  const send = vi.fn<(type: string, data?: unknown) => boolean>(() => options.sendOk ?? true)
  const actions = useOfficialActions({
    form,
    scanResults,
    selectedIps,
    pending,
    canStart: ref(true),
    canTest: ref(true),
    canCompact: ref(options.canCompact ?? true),
    canStop: ref(true),
    validate: () => validateOfficialForm(form.value).value,
    begin: (action) => {
      pending.value = action
    },
    settle: () => {
      pending.value = null
    },
    dismissProgress: vi.fn(),
    send,
    guard: options.guard,
  })
  return { actions, send, pending }
}

beforeEach(() => {
  setActivePinia(createPinia())
  useConfigStore().applyConfig(config())
})

describe('useOfficialActions 扫描方式记录', () => {
  it('扫描成功后记录本次 httping，且不写回 config.scan.mode', () => {
    const { actions, send } = setup()
    actions.startScan()
    const results = useResultsStore()

    expect(send).toHaveBeenCalledWith('official/start', expect.objectContaining({ config: expect.anything() }))
    const payload = send.mock.calls[0]?.[1] as { config: { scan: { mode: string } } }
    expect(payload.config.scan.mode).toBe('httping')
    expect(results.officialScanMode).toBe('httping')
    expect(useConfigStore().config?.scan.mode).toBe('tcping')
  })

  it('testDC 只发送该 DC 的唯一 IP，且覆盖 official.dc 为空', () => {
    const { actions, send } = setup([
      scan('1.1.1.1', 'HKG'),
      scan('2.2.2.2', 'hkg'),
      scan('1.1.1.1', 'HKG'),
      scan('3.3.3.3', 'SJC'),
    ])
    actions.testDC(' hkg ')

    const call = send.mock.calls.find(([type]) => type === 'official/test')
    expect(call).toBeTruthy()
    const payload = call![1] as {
      ips: string[]
      candidates: ScanResult[]
      config: { official: { dc: string } }
    }
    expect(payload.ips).toEqual(['1.1.1.1', '2.2.2.2'])
    // 携带当前扫描行元数据供后端回填 DC；同一 IP 只保留首个扫描行。
    expect(payload.candidates).toEqual([scan('1.1.1.1', 'HKG'), scan('2.2.2.2', 'hkg')])
    expect(payload.config.official.dc).toBe('')
  })

  it('testAll 携带去重后的扫描候选元数据', () => {
    const { actions, send } = setup([
      scan('1.1.1.1', 'HKG'),
      scan('2.2.2.2', 'SJC'),
      scan('1.1.1.1', 'LAX'),
    ])
    actions.testAll()

    const call = send.mock.calls.find(([type]) => type === 'official/test')
    const payload = call![1] as { ips: string[]; candidates: ScanResult[] }
    expect(payload.ips).toEqual(['1.1.1.1', '2.2.2.2'])
    expect(payload.candidates).toEqual([scan('1.1.1.1', 'HKG'), scan('2.2.2.2', 'SJC')])
  })

  it('测试成功后记录本次 httping，清空时清除记录', () => {
    const { actions } = setup()
    actions.testAll()
    const results = useResultsStore()

    expect(results.officialTestMode).toBe('httping')
    actions.clearAll()
    expect(results.officialTestMode).toBeNull()
    expect(results.officialScanMode).toBeNull()
  })
})

describe('useOfficialActions 地址库精简', () => {
  it('发送 compact/start 并清空旧的精简命中', () => {
    const { actions, send, pending } = setup()
    const results = useResultsStore()
    results.append('compact', scan('9.9.9.9'))

    actions.compactAddress()

    expect(send).toHaveBeenCalledWith('compact/start')
    expect(pending.value).toBe('compact')
    expect(results.compact).toEqual([])
  })

  it('不可用时不发送', () => {
    const { actions, send } = setup(undefined, { canCompact: false })
    actions.compactAddress()
    expect(send).not.toHaveBeenCalled()
  })

  it('发送失败时复位 pending 且不清空旧命中', () => {
    const { actions, pending } = setup(undefined, { sendOk: false })
    const results = useResultsStore()
    results.append('compact', scan('9.9.9.9'))

    actions.compactAddress()

    expect(pending.value).toBeNull()
    expect(results.compact).toHaveLength(1)
  })

  it('清空结果同时清空官方结果与精简命中', () => {
    const { actions } = setup()
    const results = useResultsStore()
    results.append('compact', scan('9.9.9.9'))

    actions.clearAll()

    expect(results.compact).toEqual([])
    expect(results.officialScan).toEqual([])
  })
})

describe('useOfficialActions 进度与提示重置', () => {
  it('开始扫描/测试/清空结果会清除官方测速结束清空提示与官方进度保留，不影响非标', () => {
    const { actions } = setup([scan('1.1.1.1'), scan('2.2.2.2')])
    const progress = useProgressStore()
    const results = useResultsStore()
    const snapshot = {
      label: '官方优选扫描',
      mode: 'official',
      phase: '扫描中',
      message: '',
      current: 1,
      total: 2,
      percent: 50,
      resultCount: 0,
      speedCount: 0,
      scanTotal: 2,
      scanSuccess: 1,
      scanFailed: 0,
      speedTotal: 0,
      speedSuccess: 0,
      speedFailed: 0,
      speedQualified: 0,
      testCount: 0,
      dcCount: 0,
      running: true,
      startedAt: 's',
      updatedAt: 'u',
    }

    progress.recordOfficialScan(snapshot)
    progress.recordOfficialTest({ ...snapshot, label: '官方详细测试', testCount: 2 })
    progress.recordOfficialSpeed({ ...snapshot, mode: 'speed' })
    progress.recordNsbScan({ ...snapshot, mode: 'nsb' })
    progress.markSpeedFailure('official')
    progress.markSpeedFailure('nsb')

    actions.testAll()
    expect(progress.speedCleared).toEqual({ official: false, nsb: true })
    // 新测试保留扫描基准，供进度卡片叠加。
    expect(progress.officialScan).not.toBeNull()
    expect(progress.officialTestCount).toBe(2)
    expect(results.officialTest).toEqual([])

    progress.markSpeedFailure('official')
    actions.startScan()
    expect(progress.speedCleared.official).toBe(false)
    expect(progress.officialScan).toBeNull()
    expect(progress.officialTestCount).toBeNull()
    expect(progress.officialSpeed).toBeNull()
    expect(progress.nsbScan).not.toBeNull()
    expect(progress.speedCleared.nsb).toBe(true)

    progress.recordOfficialScan(snapshot)
    progress.recordNsbSpeed({ ...snapshot, mode: 'speed' })
    progress.markSpeedFailure('official')
    results.append('compact', scan('9.9.9.9'))
    actions.clearAll()
    expect(progress.speedCleared.official).toBe(false)
    expect(progress.officialScan).toBeNull()
    expect(progress.officialTestCount).toBeNull()
    expect(progress.officialSpeed).toBeNull()
    expect(progress.nsbSpeed).not.toBeNull()
    expect(progress.speedCleared.nsb).toBe(true)
    expect(results.compact).toEqual([])
  })
})

describe('useOfficialActions 地区守卫', () => {
  it('开始扫描/测试/精简均先经守卫，放行后才发送', () => {
    const guard = vi.fn((proceed: () => void) => proceed())
    const { actions, send } = setup(undefined, { guard })

    actions.startScan()
    actions.testAll()
    actions.compactAddress()

    expect(guard).toHaveBeenCalledTimes(3)
    expect(send).toHaveBeenCalledWith('official/start', expect.anything())
    expect(send).toHaveBeenCalledWith('official/test', expect.anything())
    expect(send).toHaveBeenCalledWith('compact/start')
  })

  it('守卫未放行时不发送任何请求', () => {
    const guard = vi.fn() // 挂起：不调用 proceed
    const { actions, send } = setup(undefined, { guard })

    actions.startScan()
    actions.testAll()
    actions.compactAddress()

    expect(guard).toHaveBeenCalledTimes(3)
    expect(send).not.toHaveBeenCalled()
  })

  it('testDC 先经守卫，放行后才发送 official/test', () => {
    let proceed: (() => void) | null = null
    const guard = vi.fn((next: () => void) => {
      proceed = next
    })
    const { actions, send } = setup([scan('1.1.1.1', 'HKG')], { guard })

    actions.testDC('HKG')
    expect(guard).toHaveBeenCalledTimes(1)
    expect(send).not.toHaveBeenCalled()

    proceed!()
    expect(send).toHaveBeenCalledWith(
      'official/test',
      expect.objectContaining({ ips: ['1.1.1.1'] }),
    )
  })
})
