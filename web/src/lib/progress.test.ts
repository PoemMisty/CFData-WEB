import { describe, expect, it } from 'vitest'
import type { TaskEndedPayload, TaskSnapshot } from './ws/protocol'
import {
  OFFICIAL_TEST_LABEL,
  buildNsbScanBaseline,
  buildOfficialScanBaseline,
  buildRetainedNsbProgress,
  mergeNsbProgress,
  mergeOfficialProgress,
  resolveSpeedOwner,
  restoredOfficialTestCount,
  SPEED_RATE_LIMITED_TEXT,
  speedAbnormalToast,
  speedAllFailedShouldClear,
  speedEndedAllTestedFailed,
} from './progress'

/** 构造任务快照夹具，默认代表一次已完成的官方扫描。 */
function snapshot(overrides: Partial<TaskSnapshot> = {}): TaskSnapshot {
  return {
    label: '官方优选扫描',
    mode: 'official',
    phase: '扫描完成',
    message: '',
    current: 10,
    total: 10,
    percent: 100,
    resultCount: 6,
    speedCount: 0,
    scanTotal: 10,
    scanSuccess: 8,
    scanFailed: 2,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: 2,
    dcInfo: 'HKG/SJC',
    running: false,
    startedAt: 'scan-1',
    updatedAt: 'update-1',
    ...overrides,
  }
}

/** 构造测速结束负载（默认一键测速 kind=all）。 */
function ended(
  outcome: TaskEndedPayload['outcome'],
  overrides: Partial<TaskSnapshot> = {},
): TaskEndedPayload {
  return {
    outcome,
    snapshot: snapshot({
      mode: 'speed',
      label: '测速',
      phase: '测速完成',
      speedTotal: 3,
      speedSuccess: 0,
      speedFailed: 3,
      speedQualified: 0,
      params: { kind: 'all' },
      ...overrides,
    }),
  }
}

describe('speedAllFailedShouldClear', () => {
  it('用户主动停止、异常与限流结束永不清空，即使一键测速全部失败', () => {
    expect(speedAllFailedShouldClear(ended('stopped'))).toBe(false)
    expect(speedAllFailedShouldClear(ended('panic'))).toBe(false)
    expect(
      speedAllFailedShouldClear({ ...ended('complete'), rateLimited: true }),
    ).toBe(false)
  })

  it('task 级失败（phase=测速失败）不清空', () => {
    expect(
      speedAllFailedShouldClear(ended('complete', { phase: '测速失败' })),
    ).toBe(false)
  })

  it('仅一键测速全部目标实测失败才清空（不以合格数为条件）', () => {
    expect(speedAllFailedShouldClear(ended('complete'))).toBe(true)
    expect(
      speedAllFailedShouldClear(
        ended('complete', { speedTotal: 2, speedFailed: 2, speedQualified: 5 }),
      ),
    ).toBe(true)
    expect(
      speedAllFailedShouldClear(
        ended('complete', { speedTotal: 2, speedFailed: 3 }),
      ),
    ).toBe(true)
  })

  it('任何成功（含未达阈值）、存在未测项或总量为 0 均不清空', () => {
    expect(
      speedAllFailedShouldClear(
        ended('complete', { speedTotal: 3, speedSuccess: 1, speedFailed: 2 }),
      ),
    ).toBe(false)
    expect(
      speedAllFailedShouldClear(
        ended('complete', { speedTotal: 3, speedSuccess: 0, speedFailed: 2 }),
      ),
    ).toBe(false)
    expect(
      speedAllFailedShouldClear(
        ended('complete', { speedTotal: 0, speedSuccess: 0, speedFailed: 0 }),
      ),
    ).toBe(false)
    // 单点成功但未达阈值：speedQualified=0 也不得触发清空。
    expect(
      speedAllFailedShouldClear(
        ended('complete', { speedTotal: 1, speedSuccess: 1, speedFailed: 0, speedQualified: 0 }),
      ),
    ).toBe(false)
  })

  it('单点/继续/数据中心测速与缺失 kind 的一律不清空', () => {
    for (const kind of ['single', 'continue', 'dc']) {
      expect(
        speedAllFailedShouldClear(ended('complete', { params: { kind } })),
      ).toBe(false)
    }
    expect(speedAllFailedShouldClear(ended('complete', { params: undefined }))).toBe(false)
  })
})

describe('speedEndedAllTestedFailed', () => {
  it('识别已完成且全部已测目标失败（不区分 kind），供非清空路径展示错误 toast', () => {
    expect(speedEndedAllTestedFailed(ended('complete', { params: { kind: 'continue' } }))).toBe(true)
    expect(speedEndedAllTestedFailed(ended('complete', { params: { kind: 'dc' } }))).toBe(true)
  })

  it('有成功、无失败或总量为 0 时为 false', () => {
    expect(speedEndedAllTestedFailed(ended('complete', { speedSuccess: 1, speedFailed: 2 }))).toBe(false)
    expect(speedEndedAllTestedFailed(ended('complete', { speedSuccess: 0, speedFailed: 0 }))).toBe(false)
    expect(speedEndedAllTestedFailed(ended('complete', { speedTotal: 0 }))).toBe(false)
  })
})

describe('上次结果恢复基线构建与异常提示', () => {
  it('官方恢复扫描行合成非零扫描基线并按非空去重 DC 计数', () => {
    const baseline = buildOfficialScanBaseline([
      { ip: '1.1.1.1', port: 443, dc: 'hkg', dcCountry: '', region: '', city: '', latencyStr: '10ms' },
      { ip: '2.2.2.2', port: 443, dc: 'HKG', dcCountry: '', region: '', city: '', latencyStr: '20ms' },
      { ip: '3.3.3.3', port: 443, dc: '', dcCountry: '', region: '', city: '', latencyStr: '30ms' },
    ])

    expect(baseline).toMatchObject({
      mode: 'official',
      phase: '扫描完成',
      scanTotal: 3,
      scanSuccess: 3,
      scanFailed: 0,
      resultCount: 3,
      dcCount: 1,
      testCount: 0,
      running: false,
    })
    expect(buildOfficialScanBaseline([])).toBeNull()
  })

  it('官方恢复测试计数仅在存在测试行时返回行数', () => {
    const tests = [
      {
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
        speed: '',
      },
    ]
    expect(restoredOfficialTestCount(tests)).toBe(1)
    expect(restoredOfficialTestCount([])).toBeNull()
  })

  it('非标恢复结果行合成非零扫描基线并按非空 DC 去重', () => {
    const baseline = buildNsbScanBaseline([
      { ip: '1.1.1.1', port: '443', dc: 'SJC' },
      { ip: '2.2.2.2', port: '443', dc: 'sjc' },
      { ip: '3.3.3.3', port: '443' },
    ])

    expect(baseline).toMatchObject({
      mode: 'nsb',
      phase: '扫描完成',
      scanTotal: 3,
      scanSuccess: 3,
      scanFailed: 0,
      resultCount: 3,
      dcCount: 1,
      running: false,
    })
    expect(buildNsbScanBaseline([])).toBeNull()
  })

  it('测速异常 toast 仅保留脱敏错误文本，不宣称清空结果', () => {
    expect(speedAbnormalToast('socks5://user:secret@host:1080 失败')).toBe(
      '任务异常：socks5://****@host:1080 失败',
    )
    expect(speedAbnormalToast()).toBe('任务异常结束')
  })
})

describe('mergeOfficialProgress', () => {
  it('官方详细测试保留扫描基准并更新测试计数，同时叠加最近测速统计', () => {
    const current = snapshot({
      label: OFFICIAL_TEST_LABEL,
      phase: '测试中',
      current: 3,
      total: 3,
      percent: 70,
      scanTotal: 3,
      scanSuccess: 3,
      scanFailed: 0,
      resultCount: 3,
      testCount: 3,
      dcCount: 0,
      dcInfo: undefined,
      speedSuccess: 0,
      speedFailed: 0,
      speedQualified: 0,
    })
    const scan = snapshot()
    const speed = snapshot({
      mode: 'speed',
      label: '测速',
      speedTotal: 4,
      speedSuccess: 3,
      speedFailed: 1,
      speedQualified: 2,
    })

    const merged = mergeOfficialProgress(current, {
      scan,
      testCount: 3,
      speed,
    })

    expect(merged.scanTotal).toBe(10)
    expect(merged.scanSuccess).toBe(8)
    expect(merged.scanFailed).toBe(2)
    expect(merged.resultCount).toBe(6)
    expect(merged.dcCount).toBe(2)
    expect(merged.dcInfo).toBe('HKG/SJC')
    expect(merged.testCount).toBe(3)
    expect(merged.speedSuccess).toBe(3)
    expect(merged.speedFailed).toBe(1)
    expect(merged.speedQualified).toBe(2)
    // 不修改入参，避免后续快照写入污染保留基准。
    expect(current.scanTotal).toBe(3)
    expect(scan.testCount).toBe(0)
  })

  it('官方测速使用当前测速进度并恢复扫描基准与最近测试计数', () => {
    const current = snapshot({
      mode: 'speed',
      label: '测速',
      phase: '测速中',
      current: 2,
      total: 4,
      percent: 50,
      running: true,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      dcCount: 0,
      speedTotal: 4,
      speedSuccess: 2,
      speedFailed: 0,
      speedQualified: 1,
      testCount: 0,
    })
    const scan = snapshot()
    const speed = snapshot({ mode: 'speed', label: '测速' })

    const merged = mergeOfficialProgress(current, {
      scan,
      testCount: 42,
      speed,
    })

    expect(merged.mode).toBe('speed')
    expect(merged.phase).toBe('测速中')
    expect(merged.current).toBe(2)
    expect(merged.total).toBe(4)
    expect(merged.percent).toBe(50)
    expect(merged.scanTotal).toBe(10)
    expect(merged.scanSuccess).toBe(8)
    expect(merged.scanFailed).toBe(2)
    expect(merged.resultCount).toBe(6)
    expect(merged.dcInfo).toBe('HKG/SJC')
    expect(merged.testCount).toBe(42)
    expect(merged.speedSuccess).toBe(2)
    expect(merged.speedTotal).toBe(4)
  })

  it('从未扫描时不伪造扫描基准，保持当前测速统计', () => {
    const current = snapshot({
      mode: 'speed',
      label: '测速',
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      dcCount: 0,
      dcInfo: undefined,
      testCount: 0,
    })

    const merged = mergeOfficialProgress(current, {
      scan: null,
      testCount: null,
      speed: null,
    })

    expect(merged.scanTotal).toBe(0)
    expect(merged.scanSuccess).toBe(0)
    expect(merged.testCount).toBe(0)
  })

  it('compact 快照原样返回，不叠加官方扫描基准', () => {
    const current = snapshot({
      mode: 'compact',
      label: 'IPv4 地址库精简',
      scanTotal: 0,
      resultCount: 9,
    })

    const merged = mergeOfficialProgress(current, {
      scan: snapshot(),
      testCount: 5,
      speed: snapshot({ mode: 'speed' }),
    })

    expect(merged).toBe(current)
  })
})

describe('mergeNsbProgress 与 buildRetainedNsbProgress', () => {
  it('非标测速保留非标扫描基准且使用当前测速统计', () => {
    const scan = snapshot({
      mode: 'nsb',
      label: '非标优选扫描',
      scanTotal: 12,
      scanSuccess: 10,
      scanFailed: 2,
      resultCount: 7,
      dcCount: 3,
      dcInfo: 'HKG',
    })
    const current = snapshot({
      mode: 'speed',
      label: '测速',
      phase: '测速中',
      current: 1,
      total: 2,
      percent: 50,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      dcCount: 0,
      speedTotal: 2,
      speedSuccess: 1,
      speedFailed: 0,
      speedQualified: 1,
    })

    const merged = mergeNsbProgress(current, { scan, speed: current })

    expect(merged.scanTotal).toBe(12)
    expect(merged.scanSuccess).toBe(10)
    expect(merged.scanFailed).toBe(2)
    expect(merged.resultCount).toBe(7)
    expect(merged.dcCount).toBe(3)
    expect(merged.speedSuccess).toBe(1)
    expect(merged.speedTotal).toBe(2)
    expect(merged.current).toBe(1)
  })

  it('链路复验期间无扫描/测速基准时不凭空渲染主线占位卡片', () => {
    expect(buildRetainedNsbProgress({ scan: null, speed: null })).toBeNull()
  })

  it('链路复验结束后按保留测速统计与扫描基准恢复主线卡片', () => {
    const scan = snapshot({
      mode: 'nsb',
      label: '非标优选扫描',
      scanTotal: 12,
      scanSuccess: 10,
      scanFailed: 2,
      resultCount: 7,
    })
    const speed = snapshot({
      mode: 'speed',
      label: '测速',
      phase: '测速完成',
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      speedTotal: 3,
      speedSuccess: 3,
      speedFailed: 0,
      speedQualified: 2,
    })

    const retained = buildRetainedNsbProgress({ scan, speed })

    expect(retained?.mode).toBe('speed')
    expect(retained?.scanTotal).toBe(12)
    expect(retained?.scanSuccess).toBe(10)
    expect(retained?.speedSuccess).toBe(3)
    expect(retained?.speedQualified).toBe(2)
  })

  it('限流提示常量使用 V1 文案', () => {
    expect(SPEED_RATE_LIMITED_TEXT).toBe(
      '检测到触发速率限制，请稍后重试或更换网络环境',
    )
  })
})

describe('resolveSpeedOwner', () => {
  it('合法 params.section 优先于 speedOwner，缺失或非法才回退，仍无则默认官方', () => {
    // 冲突时以合法 section 为准。
    expect(resolveSpeedOwner({ params: { section: 'nsb' } }, 'official')).toBe('nsb')
    expect(resolveSpeedOwner({ params: { section: 'official' } }, 'nsb')).toBe('official')
    // 缺失/非法 section 回退 speedOwner。
    expect(resolveSpeedOwner({ params: {} }, 'nsb')).toBe('nsb')
    expect(resolveSpeedOwner({ params: { section: 'invalid' } }, 'nsb')).toBe('nsb')
    expect(resolveSpeedOwner(null, 'official')).toBe('official')
    // speedOwner=null 且无合法 section 时默认官方。
    expect(resolveSpeedOwner({ params: {} }, null)).toBe('official')
    expect(resolveSpeedOwner(undefined, null)).toBe('official')
    expect(resolveSpeedOwner({ params: { section: 'invalid' } }, null)).toBe('official')
  })
})
