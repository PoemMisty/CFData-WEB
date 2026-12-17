import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useLastResult } from './useLastResult'
import { useConnectionStore } from '../stores/connection'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useToastStore } from '../stores/toast'
import type { WsClient } from '../lib/ws/client'
import type {
  CSVCompletePayload,
  LastResultPayload,
  ScanResult,
  TestResult,
} from '../lib/ws/protocol'

/** 扫描结果夹具。 */
function scan(ip: string): ScanResult {
  return { ip, port: 443, dc: '', dcCountry: '', region: '', city: '', latencyStr: '' }
}

/** 测试结果夹具。 */
function test(ip: string): TestResult {
  return {
    ip,
    port: 443,
    dc: '',
    dcCountry: '',
    region: '',
    city: '',
    minLatency: '',
    maxLatency: '',
    avgLatency: '',
    lossRate: 0,
    speed: '',
  }
}

/** CSV 完成负载夹具。 */
function csv(file: string): CSVCompletePayload {
  return {
    headers: ['IP地址', '端口号'],
    rows: [['1.1.1.1', '443']],
    file,
    status: 'success',
    message: '完成',
    qualifiedCount: 1,
  }
}

/** 假客户端：可按需返回请求结果或抛错。 */
function fakeClient(options: {
  status?: 'open' | 'closed'
  request?: (type: string, data?: unknown) => Promise<unknown>
} = {}): WsClient {
  const status = options.status ?? 'open'
  const client = {
    status,
    attempt: 0,
    send: vi.fn(() => true),
    request: vi.fn(options.request ?? (async () => ({}))),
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
  return client as unknown as WsClient
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('useLastResult', () => {
  it('未连接时提示且不发请求', async () => {
    const api = useLastResult()
    const toast = useToastStore()

    const result = await api.load('official')

    expect(result).toBeNull()
    expect(api.loading.value).toBe(false)
    expect(toast.items.some((item) => item.message.includes('未连接'))).toBe(true)
  })

  it('无结果时提示暂无上次结果并返回 null', async () => {
    const request = vi.fn(async () => ({ mode: 'official', available: false }))
    useConnectionStore().setClient(fakeClient({ request }))
    const api = useLastResult()
    const toast = useToastStore()

    const result = await api.load('official')

    expect(request).toHaveBeenCalledWith('result/last_query', { mode: 'official' })
    expect(result).toBeNull()
    expect(api.payload.value).toBeNull()
    expect(toast.items.some((item) => item.message.includes('暂无上次结果'))).toBe(true)
  })

  it('请求失败只 toast 不抛出，并记录错误', async () => {
    const request = vi.fn(async () => {
      throw new Error('boom')
    })
    useConnectionStore().setClient(fakeClient({ request }))
    const api = useLastResult()
    const toast = useToastStore()

    await expect(api.load('nsb')).resolves.toBeNull()

    expect(api.error.value).toBe('获取上次结果失败')
    expect(api.loading.value).toBe(false)
    expect(
      toast.items.some((item) => item.tone === 'error' && item.message.includes('获取上次结果失败')),
    ).toBe(true)
  })

  it('成功时保存负载并返回结果', async () => {
    const payload: LastResultPayload = {
      mode: 'nsb',
      available: true,
      nsb: [{ ip: '1.1.1.1', port: '443' }],
    }
    useConnectionStore().setClient(fakeClient({ request: async () => payload }))
    const api = useLastResult()

    const result = await api.load('nsb')

    expect(result).toEqual(payload)
    expect(api.payload.value).toEqual(payload)
    expect(api.error.value).toBeNull()
  })

  it('restore 官方结果写入结果表并优先同步测试 CSV', () => {
    const results = useResultsStore()
    const progress = useProgressStore()
    const api = useLastResult()
    progress.recordOfficialTest({
      label: '官方详细测试',
      mode: 'official',
      phase: '测试中',
      message: '',
      current: 1,
      total: 1,
      percent: 50,
      resultCount: 1,
      speedCount: 0,
      scanTotal: 1,
      scanSuccess: 1,
      scanFailed: 0,
      speedTotal: 0,
      speedSuccess: 0,
      speedFailed: 0,
      speedQualified: 0,
      testCount: 8,
      dcCount: 0,
      running: true,
      startedAt: 'old-task',
      updatedAt: 'old-task',
    })
    progress.recordOfficialSpeed({
      label: '测速',
      mode: 'speed',
      phase: '测速中',
      message: '',
      current: 1,
      total: 2,
      percent: 50,
      resultCount: 0,
      speedCount: 1,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      speedTotal: 2,
      speedSuccess: 1,
      speedFailed: 0,
      speedQualified: 1,
      testCount: 0,
      dcCount: 0,
      running: true,
      startedAt: 'old-speed',
      updatedAt: 'old-speed',
    })
    progress.markSpeedFailure('official')
    const payload: LastResultPayload = {
      mode: 'official',
      available: true,
      scanMode: 'httping',
      testMode: 'tcping',
      scans: [scan('1.1.1.1')],
      tests: [test('2.2.2.2')],
      scanCsv: csv('last-scan.csv'),
      testCsv: csv('last-test.csv'),
    }

    expect(api.restore(payload)).toBe(true)

    expect(results.officialScan.map((item) => item.ip)).toEqual(['1.1.1.1'])
    expect(results.officialTest.map((item) => item.ip)).toEqual(['2.2.2.2'])
    expect(results.officialScanMode).toBe('httping')
    expect(results.officialTestMode).toBe('tcping')
    // 官方优先使用 testCsv，无 testCsv 时回退 scanCsv。
    expect(results.lastCsv?.file).toBe('last-test.csv')
    expect(results.lastCsvHeader?.file).toBe('last-test.csv')
    // 恢复只重建目标页进度：旧测试/测速叠加被替换为恢复行基线，失败提示清除。
    expect(progress.officialScan).toMatchObject({
      scanTotal: 1,
      scanSuccess: 1,
      resultCount: 1,
      startedAt: 'restored-last-result',
    })
    expect(progress.officialTestCount).toBe(1)
    expect(progress.officialSpeed).toBeNull()
    expect(progress.speedCleared).toEqual({ official: false, nsb: false })
  })

  it('restore 官方无 testCsv 时回退 scanCsv', () => {
    const results = useResultsStore()
    const api = useLastResult()
    const payload: LastResultPayload = {
      mode: 'official',
      available: true,
      scans: [scan('1.1.1.1')],
      scanCsv: csv('only-scan.csv'),
    }

    expect(api.restore(payload)).toBe(true)
    expect(results.lastCsv?.file).toBe('only-scan.csv')
  })

  it('restore 非标结果替换 nsb 并清空旧测速/复验进度残余', () => {
    const results = useResultsStore()
    const progress = useProgressStore()
    results.append('nsbSpeed', test('old'))
    results.append('reallink', { ip: 'old', port: '443' })
    progress.recordNsbSpeed({
      label: '测速',
      mode: 'speed',
      phase: '测速完成',
      message: '',
      current: 1,
      total: 1,
      percent: 100,
      resultCount: 0,
      speedCount: 1,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      speedTotal: 1,
      speedSuccess: 1,
      speedFailed: 0,
      speedQualified: 1,
      testCount: 0,
      dcCount: 0,
      running: false,
      startedAt: 'old-speed',
      updatedAt: 'old-speed',
    })
    progress.recordNsbReallink({
      label: '链路复验',
      mode: 'reallink',
      phase: '链路复验完成',
      message: '',
      current: 1,
      total: 1,
      percent: 100,
      resultCount: 1,
      speedCount: 0,
      scanTotal: 0,
      scanSuccess: 1,
      scanFailed: 0,
      speedTotal: 0,
      speedSuccess: 0,
      speedFailed: 0,
      speedQualified: 0,
      testCount: 0,
      dcCount: 0,
      running: false,
      startedAt: 'old-rl',
      updatedAt: 'old-rl',
    })
    progress.setNsbReallinkApplied(true)
    progress.markSpeedFailure('nsb')
    const api = useLastResult()

    expect(
      api.restore({ mode: 'nsb', available: true, nsb: [{ ip: '9.9.9.9', port: '443' }] }),
    ).toBe(true)

    expect(results.nsb.map((item) => item.ip)).toEqual(['9.9.9.9'])
    expect(results.nsbSpeed).toHaveLength(0)
    expect(results.reallink).toHaveLength(0)
    // 旧复验卡片与已应用标记清除，按恢复行重建非标扫描基线并清除失败提示。
    expect(progress.nsbReallink).toBeNull()
    expect(progress.nsbReallinkApplied).toBe(false)
    expect(progress.nsbSpeed).toBeNull()
    expect(progress.nsbScan).toMatchObject({
      scanTotal: 1,
      scanSuccess: 1,
      resultCount: 1,
      startedAt: 'restored-last-result',
    })
    expect(progress.speedCleared).toEqual({ official: false, nsb: false })
  })

  it('available=false 时不恢复并返回 false', () => {
    const results = useResultsStore()
    const api = useLastResult()

    expect(api.restore({ mode: 'official', available: false })).toBe(false)
    expect(results.officialScan).toHaveLength(0)
  })

  it('下载未落盘 CSV 时提示且返回 false', () => {
    const api = useLastResult()
    const toast = useToastStore()

    expect(api.download(csv(''))).toBe(false)
    expect(toast.items.some((item) => item.message.includes('未落盘'))).toBe(true)
  })
})
