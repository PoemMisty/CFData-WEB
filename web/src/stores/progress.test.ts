import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { TaskSnapshot } from '../lib/ws/protocol'
import { useProgressStore } from './progress'

/** 构造任务快照夹具。 */
function snapshot(overrides: Partial<TaskSnapshot> = {}): TaskSnapshot {
  return {
    label: '官方优选扫描',
    mode: 'official',
    phase: '扫描中',
    message: '',
    current: 1,
    total: 10,
    percent: 10,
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
    running: true,
    startedAt: 'task-1',
    updatedAt: 'u1',
    ...overrides,
  }
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('progress store', () => {
  it('保存快照浅拷贝，后续修改入参不影响已记录基准', () => {
    const store = useProgressStore()
    const scan = snapshot()
    store.recordOfficialScan(scan)
    scan.scanSuccess = 0
    scan.startedAt = 'mutated'

    expect(store.officialScan?.scanSuccess).toBe(8)
    expect(store.officialScan?.startedAt).toBe('task-1')
  })

  it('同一官方扫描任务内持续更新扫描基准而不清空测试/测速叠加', () => {
    const store = useProgressStore()
    store.recordOfficialScan(snapshot({ percent: 20 }))
    store.recordOfficialTest(snapshot({ label: '官方详细测试', testCount: 4 }))
    store.recordOfficialSpeed(snapshot({ mode: 'speed', label: '测速', speedQualified: 2 }))

    store.recordOfficialScan(snapshot({ percent: 80, scanSuccess: 9, scanFailed: 1 }))

    expect(store.officialScan?.percent).toBe(80)
    expect(store.officialTestCount).toBe(4)
    expect(store.officialSpeed?.speedQualified).toBe(2)
  })

  it('新一轮官方扫描（startedAt 变化）丢弃上一轮测试/测速叠加', () => {
    const store = useProgressStore()
    store.recordOfficialScan(snapshot({ startedAt: 'scan-1' }))
    store.recordOfficialTest(snapshot({ label: '官方详细测试', testCount: 4 }))
    store.recordOfficialSpeed(snapshot({ mode: 'speed', label: '测速', startedAt: 'speed-1' }))

    store.recordOfficialScan(snapshot({ startedAt: 'scan-2', scanTotal: 20 }))

    expect(store.officialScan?.startedAt).toBe('scan-2')
    expect(store.officialScan?.scanTotal).toBe(20)
    expect(store.officialTestCount).toBeNull()
    expect(store.officialSpeed).toBeNull()
  })

  it('新一轮非标扫描（startedAt 变化）丢弃旧测速与复验卡片', () => {
    const store = useProgressStore()
    store.recordNsbScan(snapshot({ mode: 'nsb', startedAt: 'nsb-1' }))
    store.recordNsbSpeed(snapshot({ mode: 'speed', startedAt: 'sp-1' }))
    store.recordNsbReallink(snapshot({ mode: 'reallink', startedAt: 'rl-1' }))

    store.recordNsbScan(snapshot({ mode: 'nsb', startedAt: 'nsb-2', scanTotal: 20 }))

    expect(store.nsbScan?.startedAt).toBe('nsb-2')
    expect(store.nsbSpeed).toBeNull()
    expect(store.nsbReallink).toBeNull()
  })

  it('resetOfficial 仅重置官方状态与提示，不影响非标页面', () => {
    const store = useProgressStore()
    store.recordOfficialScan(snapshot())
    store.recordOfficialTest(snapshot({ label: '官方详细测试', testCount: 2 }))
    store.recordOfficialSpeed(snapshot({ mode: 'speed', label: '测速' }))
    store.recordNsbScan(snapshot({ mode: 'nsb' }))
    store.recordNsbSpeed(snapshot({ mode: 'speed' }))
    store.recordNsbReallink(snapshot({ mode: 'reallink' }))
    store.markSpeedFailure('official')
    store.markSpeedFailure('nsb')

    store.resetOfficial()

    expect(store.officialScan).toBeNull()
    expect(store.officialTestCount).toBeNull()
    expect(store.officialSpeed).toBeNull()
    expect(store.speedCleared.official).toBe(false)
    expect(store.nsbScan).not.toBeNull()
    expect(store.nsbSpeed).not.toBeNull()
    expect(store.nsbReallink).not.toBeNull()
    expect(store.speedCleared.nsb).toBe(true)
  })

  it('resetNsb 仅重置非标状态（含复验卡片）与提示，不影响官方页面', () => {
    const store = useProgressStore()
    store.recordOfficialScan(snapshot())
    store.recordOfficialTest(snapshot({ label: '官方详细测试', testCount: 2 }))
    store.recordOfficialSpeed(snapshot({ mode: 'speed', label: '测速' }))
    store.recordNsbScan(snapshot({ mode: 'nsb' }))
    store.recordNsbSpeed(snapshot({ mode: 'speed' }))
    store.recordNsbReallink(snapshot({ mode: 'reallink' }))
    store.markSpeedFailure('official')
    store.markSpeedFailure('nsb')

    store.resetNsb()

    expect(store.nsbScan).toBeNull()
    expect(store.nsbSpeed).toBeNull()
    expect(store.nsbReallink).toBeNull()
    expect(store.speedCleared.nsb).toBe(false)
    expect(store.officialScan).not.toBeNull()
    expect(store.officialTestCount).toBe(2)
    expect(store.officialSpeed).not.toBeNull()
    expect(store.speedCleared.official).toBe(true)
  })

  it('resetNsbReallink 仅清独立复验卡片，保留扫描/测速基准', () => {
    const store = useProgressStore()
    store.recordNsbScan(snapshot({ mode: 'nsb' }))
    store.recordNsbSpeed(snapshot({ mode: 'speed' }))
    store.recordNsbReallink(snapshot({ mode: 'reallink' }))

    store.resetNsbReallink()

    expect(store.nsbReallink).toBeNull()
    expect(store.nsbScan).not.toBeNull()
    expect(store.nsbSpeed).not.toBeNull()
  })

  it('链路复验新快照/重置清除已应用标记', () => {
    const store = useProgressStore()
    store.recordNsbReallink(snapshot({ mode: 'reallink', startedAt: 'rl-1' }))
    store.setNsbReallinkApplied(true)
    expect(store.nsbReallinkApplied).toBe(true)

    // 同一 startedAt 的后续进度不清除已应用标记（终态后一般不再有进度，防御保留）。
    store.recordNsbReallink(snapshot({ mode: 'reallink', startedAt: 'rl-1' }))
    expect(store.nsbReallinkApplied).toBe(true)

    // 新一轮复验（startedAt 变化）清除上一轮标记。
    store.recordNsbReallink(snapshot({ mode: 'reallink', startedAt: 'rl-2' }))
    expect(store.nsbReallinkApplied).toBe(false)

    store.setNsbReallinkApplied(true)
    store.resetNsbReallink()
    expect(store.nsbReallink).toBeNull()
    expect(store.nsbReallinkApplied).toBe(false)
  })

  it('restoreOfficialProgress 清除旧叠加并按恢复行重建非零基线，不影响非标', () => {
    const store = useProgressStore()
    store.recordOfficialScan(snapshot({ startedAt: 'old-scan' }))
    store.recordOfficialTest(snapshot({ label: '官方详细测试', testCount: 9 }))
    store.recordOfficialSpeed(snapshot({ mode: 'speed', startedAt: 'old-speed' }))
    store.recordNsbScan(snapshot({ mode: 'nsb', startedAt: 'nsb-keep' }))
    store.markSpeedFailure('official')
    store.markSpeedFailure('nsb')

    store.restoreOfficialProgress(
      [
        { ip: '1.1.1.1', port: 443, dc: 'HKG', dcCountry: '', region: '', city: '', latencyStr: '' },
        { ip: '2.2.2.2', port: 443, dc: 'SJC', dcCountry: '', region: '', city: '', latencyStr: '' },
      ],
      [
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
      ],
    )

    expect(store.officialScan).toMatchObject({
      scanTotal: 2,
      scanSuccess: 2,
      resultCount: 2,
      dcCount: 2,
      startedAt: 'restored-last-result',
    })
    expect(store.officialTestCount).toBe(1)
    expect(store.officialSpeed).toBeNull()
    expect(store.speedCleared).toEqual({ official: false, nsb: true })
    expect(store.nsbScan?.startedAt).toBe('nsb-keep')
  })

  it('restoreNsbProgress 清除旧测速/复验卡片与标记并按恢复行重建基线，不影响官方', () => {
    const store = useProgressStore()
    store.recordOfficialScan(snapshot({ startedAt: 'official-keep' }))
    store.recordOfficialTest(snapshot({ label: '官方详细测试', testCount: 4 }))
    store.recordNsbScan(snapshot({ mode: 'nsb', startedAt: 'old-nsb' }))
    store.recordNsbSpeed(snapshot({ mode: 'speed', startedAt: 'old-speed' }))
    store.recordNsbReallink(snapshot({ mode: 'reallink', startedAt: 'old-rl' }))
    store.setNsbReallinkApplied(true)
    store.markSpeedFailure('official')
    store.markSpeedFailure('nsb')

    store.restoreNsbProgress([{ ip: '9.9.9.9', port: '443', dc: 'HKG' }])

    expect(store.nsbScan).toMatchObject({
      scanTotal: 1,
      scanSuccess: 1,
      resultCount: 1,
      dcCount: 1,
      startedAt: 'restored-last-result',
    })
    expect(store.nsbSpeed).toBeNull()
    expect(store.nsbReallink).toBeNull()
    expect(store.nsbReallinkApplied).toBe(false)
    expect(store.speedCleared).toEqual({ official: true, nsb: false })
    expect(store.officialScan?.startedAt).toBe('official-keep')
    expect(store.officialTestCount).toBe(4)
  })

  it('测速结束清空提示按归属页面独立标记与清除', () => {
    const store = useProgressStore()
    store.markSpeedFailure('official')
    expect(store.speedCleared).toEqual({ official: true, nsb: false })

    store.markSpeedFailure('nsb')
    store.clearSpeedFailure('official')
    expect(store.speedCleared).toEqual({ official: false, nsb: true })

    store.clearSpeedFailure('nsb')
    expect(store.speedCleared).toEqual({ official: false, nsb: false })
  })
})
