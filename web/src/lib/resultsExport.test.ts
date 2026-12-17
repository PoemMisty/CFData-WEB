import { describe, expect, it } from 'vitest'
import {
  exportFormFromConfig,
  exportRowsForSource,
  exportSourceOptions,
  exportSpeedMin,
  selectDefaultSource,
  type ResultExportInput,
} from './resultsExport'
import type { ConfigFile, NSBResult, ScanResult, TestResult } from './ws/protocol'

/** 构造结果输入。 */
function input(overrides: Partial<ResultExportInput> = {}): ResultExportInput {
  return {
    officialScan: [],
    officialTest: [],
    nsb: [],
    officialSpeed: [],
    nsbSpeed: [],
    officialScanMode: null,
    officialTestMode: null,
    nsbScanMode: 'tcping',
    officialSortPriorities: [],
    nsbSortPriorities: [],
    ...overrides,
  }
}

/** 扫描结果夹具。 */
function scan(part: Partial<ScanResult>): ScanResult {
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

/** 测试结果夹具。 */
function test(part: Partial<TestResult>): TestResult {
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
    speed: '',
    ...part,
  }
}

/** 非标结果夹具。 */
function nsb(part: Partial<NSBResult>): NSBResult {
  return { ip: '1.1.1.1', port: '443', ...part }
}

describe('exportSourceOptions', () => {
  it('统计可用来源与合并后的行数', () => {
    const options = exportSourceOptions(
      input({
        officialScan: [scan({ ip: '1.1.1.1' })],
        officialTest: [test({ ip: '2.2.2.2' })],
        nsb: [nsb({ ip: '3.3.3.3' })],
      }),
    )
    expect(options).toEqual([
      { value: 'officialScan', label: '官方扫描', available: true, count: 1 },
      { value: 'officialTest', label: '官方测试', available: true, count: 1 },
      { value: 'nsb', label: '非标', available: true, count: 1 },
    ])
  })

  it('默认来源：官方优先测试、非标优先非标，并按可用性回退', () => {
    const both = exportSourceOptions(input({ officialScan: [scan({})], officialTest: [test({})] }))
    expect(selectDefaultSource('official', both)).toBe('officialTest')
    const scanOnly = exportSourceOptions(input({ officialScan: [scan({})] }))
    expect(selectDefaultSource('official', scanOnly)).toBe('officialScan')
    const nsbOnly = exportSourceOptions(input({ nsb: [nsb({})] }))
    expect(selectDefaultSource('nsb', nsbOnly)).toBe('nsb')
    expect(selectDefaultSource('nsb', exportSourceOptions(input()))).toBe('nsb')
  })
})

describe('exportRowsForSource', () => {
  it('官方测试合并测速结果后导出', () => {
    const rows = exportRowsForSource(
      'officialTest',
      input({
        officialTest: [test({ ip: '1.1.1.1', speed: '' })],
        officialSpeed: [test({ ip: '1.1.1.1', speed: '5.00MB/s' })],
      }),
    )
    expect(rows[0].speed).toBe('5.00MB/s')
  })

  it('官方扫描不含 speed 字段', () => {
    const rows = exportRowsForSource('officialScan', input({ officialScan: [scan({})] }))
    expect(rows[0].latency).toBe('10ms')
    expect('speed' in rows[0]).toBe(false)
  })

  it('非标合并 NSB 测速结果后导出', () => {
    const rows = exportRowsForSource(
      'nsb',
      input({
        nsb: [nsb({ ip: '1.1.1.1', port: '443', speed: '' })],
        nsbSpeed: [test({ ip: '1.1.1.1', port: 443, speed: '9.00MB/s' })],
      }),
    )
    expect(rows[0].speed).toBe('9.00MB/s')
    expect(rows[0].ipport).toBe('1.1.1.1:443')
  })

  it('官方来源按本次实际扫描方式导出，缺失时回退全局配置', () => {
    const scanRows = exportRowsForSource(
      'officialScan',
      input({
        officialScan: [scan({})],
        officialScanMode: 'httping',
        nsbScanMode: 'tcping',
      }),
    )
    expect(scanRows[0].scanMode).toBe('HTTPing')

    const testRows = exportRowsForSource(
      'officialTest',
      input({
        officialTest: [test({})],
        officialTestMode: 'httping',
        nsbScanMode: 'tcping',
      }),
    )
    expect(testRows[0].scanMode).toBe('HTTPing')

    const fallback = exportRowsForSource(
      'officialScan',
      input({ officialScan: [scan({})], officialScanMode: null, nsbScanMode: 'httping' }),
    )
    expect(fallback[0].scanMode).toBe('HTTPing')
  })

  it('非标 includeSpeed 由是否存在测速结果决定', () => {
    const withoutSpeed = exportRowsForSource(
      'nsb',
      input({ nsb: [nsb({ speed: '5MB/s' })], nsbSpeed: [] }),
    )
    expect(withoutSpeed[0].speed).toBe('-')

    const withSpeed = exportRowsForSource(
      'nsb',
      input({
        nsb: [nsb({ ip: '1.1.1.1', speed: '' })],
        nsbSpeed: [test({ ip: '1.1.1.1', speed: '9.00MB/s' })],
      }),
    )
    expect(withSpeed[0].speed).toBe('9.00MB/s')
  })

  it('官方测试应用三级排序后导出顺序与表格一致', () => {
    const officialTest = [
      test({ ip: '1.1.1.1', port: 443, lossRate: 0.2, speed: '10.00MB/s' }),
      test({ ip: '2.2.2.2', port: 443, lossRate: 0, speed: '1.00MB/s' }),
    ]
    // 默认按网速降序：1.1.1.1 在前。
    const defaultRows = exportRowsForSource('officialTest', input({ officialTest }))
    expect(defaultRows.map((row) => row.ipport)).toEqual(['1.1.1.1:443', '2.2.2.2:443'])

    // 应用丢包率优先级后：2.2.2.2（丢包 0）在前，且不再被默认网速排序覆盖。
    const sortedRows = exportRowsForSource(
      'officialTest',
      input({ officialTest, officialSortPriorities: ['loss'] }),
    )
    expect(sortedRows.map((row) => row.ipport)).toEqual(['2.2.2.2:443', '1.1.1.1:443'])
  })

  it('非标结果应用三级排序后导出顺序与表格一致', () => {
    const nsbRowsInput = [
      nsb({ ip: '1.1.1.1', latency: '30ms' }),
      nsb({ ip: '2.2.2.2', latency: '5ms' }),
    ]
    const sortedRows = exportRowsForSource(
      'nsb',
      input({ nsb: nsbRowsInput, nsbSortPriorities: ['latency'] }),
    )
    expect(sortedRows.map((row) => row.ipport)).toEqual(['2.2.2.2:443', '1.1.1.1:443'])
  })
})

describe('配置映射', () => {
  it('来源阈值回退默认 0.1', () => {
    const config = {
      official: { speed: { minMB: 1.5 } },
      nsb: { speed: { minMB: 2.5 } },
    } as unknown as ConfigFile
    expect(exportSpeedMin('officialTest', config)).toBe(1.5)
    expect(exportSpeedMin('nsb', config)).toBe(2.5)
    expect(exportSpeedMin('nsb', null)).toBe(0.1)
    expect(exportSpeedMin('officialScan', { official: { speed: { minMB: 0 } }, nsb: { speed: { minMB: 0 } } } as unknown as ConfigFile)).toBe(0.1)
  })

  it('导出表单映射非法枚举与空配置', () => {
    const config = {
      output: {
        export: {
          file: 'x.csv',
          format: 'json',
          fields: 'all',
          custom: 'a:b',
          ipType: 'bogus',
          qualified: 'qualified',
          v6Bracket: true,
          separator: '|',
          startRow: 2,
          endRow: 9,
          latencyMax: 100,
          lossMax: 0,
          speedMin: 2.5,
        },
      },
    } as unknown as ConfigFile
    expect(exportFormFromConfig(config)).toEqual({
      format: 'txt',
      file: 'x.csv',
      fields: 'all',
      custom: 'a:b',
      ipType: 'all',
      qualified: 'qualified',
      v6Bracket: true,
      separator: '|',
      startRow: 2,
      endRow: 9,
      latencyMax: 100,
      lossMax: 0,
      speedMin: 2.5,
    })
    expect(exportFormFromConfig(null)).toMatchObject({
      format: 'txt',
      ipType: 'all',
      startRow: 1,
      latencyMax: null,
      lossMax: null,
      speedMin: null,
    })
  })
})
