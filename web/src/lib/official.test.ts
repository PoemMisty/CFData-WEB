import { describe, expect, it } from 'vitest'
import {
  buildOfficialOverride,
  dcKey,
  dcLabel,
  DEFAULT_OFFICIAL_FORM,
  filterTestRows,
  formFromConfig,
  mergeTestAndSpeed,
  officialPortFallbackLabel,
  officialPortOptions,
  parseLatencyMs,
  parseSpeedMB,
  qualifiedStatus,
  scanCandidates,
  scanIps,
  scanIpsByDC,
  sortScanResults,
  sortTestResults,
  summarizeDataCenters,
  testRowsByDC,
  lossRateText,
  validateOfficialForm,
  withRowKeys,
} from './official'
import type { ConfigFile, ScanResult, TestResult } from './ws/protocol'

/** 构造最小完整配置；仅填充官方页读取的字段。 */
function config(official?: Partial<ConfigFile['official']>, scanMode = 'httping'): ConfigFile {
  return {
    schema: 2,
    mode: 'official',
    cli: false,
    scan: { mode: scanMode },
    official: {
      ipType: 6,
      threads: 32,
      port: 8443,
      delay: 120,
      dc: 'HKG',
      speed: { url: 'https://speed.test', threads: 4, minMB: 1.5, limit: 9 },
      ...official,
    },
    nsb: {
      file: '',
      sourceURL: '',
      mixed: '',
      fallbackPort: 0,
      threads: 0,
      delay: 0,
      dc: '',
      tls: false,
      compact: false,
      relink: false,
      relinkHost: '',
      resultLimit: 0,
      speed: { url: '', threads: 0, minMB: 0, limit: 0 },
    },
    compact: { enabled: false },
    runtime: { debug: 'false', progress: false, noColor: false, skipGeo: false },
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

/** 扫描结果夹具；overrides 可覆盖数据中心等字段。 */
function scan(
  ip: string,
  latencyStr: string,
  port = 443,
  overrides: Partial<ScanResult> = {},
): ScanResult {
  return {
    ip,
    port,
    dc: 'HKG',
    dcCountry: 'HK',
    region: 'HK',
    city: 'Hong Kong',
    latencyStr,
    ...overrides,
  }
}

/** 测试结果夹具；overrides 可覆盖数据中心等字段。 */
function test(
  ip: string,
  avgLatency: string,
  speed = '',
  port = 443,
  overrides: Partial<TestResult> = {},
): TestResult {
  return {
    ip,
    port,
    dc: 'HKG',
    dcCountry: 'HK',
    region: 'HK',
    city: 'Hong Kong',
    minLatency: avgLatency,
    maxLatency: avgLatency,
    avgLatency,
    lossRate: 0,
    speed,
    ...overrides,
  }
}

describe('官方表单映射', () => {
  it('无配置时返回默认值', () => {
    expect(formFromConfig(null)).toEqual(DEFAULT_OFFICIAL_FORM)
  })

  it('从配置读取官方分节与扫描方式', () => {
    expect(formFromConfig(config())).toEqual({
      ipType: 6,
      threads: 32,
      port: 8443,
      delay: 120,
      scanMode: 'httping',
      speedUrl: 'https://speed.test',
      speedThreads: 4,
      speedMinMB: 1.5,
      speedLimit: 9,
    })
  })

  it('覆盖配置只含 scan 与完整 official，不含 output/network', () => {
    const value = validateOfficialForm(formFromConfig(config())).value
    expect(value).not.toBeNull()
    const override = buildOfficialOverride(value!)
    expect(override).toEqual({
      scan: { mode: 'httping' },
      official: {
        ipType: 6,
        threads: 32,
        port: 8443,
        delay: 120,
        dc: '',
        speed: { url: 'https://speed.test', threads: 4, minMB: 1.5, limit: 9 },
      },
    })
    expect(Object.keys(override)).toEqual(['scan', 'official'])
  })
})

describe('表单校验', () => {
  it('默认值与合法端口边界通过', () => {
    expect(validateOfficialForm(DEFAULT_OFFICIAL_FORM).value).not.toBeNull()
    for (const port of [443, 2053, 2083, 2087, 2096, 8443, 80, 8080, 8880, 2052, 2082, 2086, 2095]) {
      const edge = { ...DEFAULT_OFFICIAL_FORM, port, delay: 0, speedMinMB: 0 }
      expect(validateOfficialForm(edge).value).not.toBeNull()
    }
  })

  it('端口限制为官方 13 端口且与配置校验文案一致', () => {
    const off = validateOfficialForm({ ...DEFAULT_OFFICIAL_FORM, port: 8444 })
    expect(off.errors['official.port']).toBe(
      '官方端口仅支持 443、2053、2083、2087、2096、8443、80、8080、8880、2052、2082、2086、2095，实际为 8444',
    )
    const options = officialPortOptions()
    expect(options).toHaveLength(13)
    expect(options[0]).toEqual({ value: '443', label: '443 (HTTPS，默认)' })
    expect(options.find((item) => item.value === '80')?.label).toBe('80 (HTTP)')
  })

  it('端口、空并发、负数延迟与小数端口被拒绝并返回点路径', () => {
    const zeroPort = validateOfficialForm({ ...DEFAULT_OFFICIAL_FORM, port: 0 })
    expect(zeroPort.value).toBeNull()
    expect(zeroPort.errors['official.port']).toBeTruthy()

    const bigPort = validateOfficialForm({ ...DEFAULT_OFFICIAL_FORM, port: 70000 })
    expect(bigPort.errors['official.port']).toBeTruthy()

    const decimalPort = validateOfficialForm({ ...DEFAULT_OFFICIAL_FORM, port: 0.5 })
    expect(decimalPort.errors['official.port']).toBeTruthy()

    const emptyThreads = validateOfficialForm({ ...DEFAULT_OFFICIAL_FORM, threads: null })
    expect(emptyThreads.errors['official.threads']).toBeTruthy()

    const negativeDelay = validateOfficialForm({ ...DEFAULT_OFFICIAL_FORM, delay: -1 })
    expect(negativeDelay.errors['official.delay']).toBeTruthy()
    expect(negativeDelay.firstErrorKey).toBe('official.delay')
  })

  it('测速并发/阈值/上限与枚举校验', () => {
    const bad = validateOfficialForm({
      ...DEFAULT_OFFICIAL_FORM,
      ipType: 5,
      scanMode: 'icmp',
      speedThreads: -1,
      speedMinMB: -0.1,
      speedLimit: -1,
    })
    expect(bad.errors['official.ipType']).toBeTruthy()
    expect(bad.errors['scan.mode']).toBeTruthy()
    expect(bad.errors['official.speed.threads']).toBeTruthy()
    expect(bad.errors['official.speed.minMB']).toBeTruthy()
    expect(bad.errors['official.speed.limit']).toBeTruthy()
  })

  it('超出安全整数范围的整数字段被拒绝', () => {
    const huge = validateOfficialForm({
      ...DEFAULT_OFFICIAL_FORM,
      threads: 1e19,
      delay: 1e19,
      speedThreads: 1e19,
      speedLimit: 1e19,
    })
    expect(huge.value).toBeNull()
    expect(huge.errors['official.threads']).toBeTruthy()
    expect(huge.errors['official.delay']).toBeTruthy()
    expect(huge.errors['official.speed.threads']).toBeTruthy()
    expect(huge.errors['official.speed.limit']).toBeTruthy()
  })
})

describe('展示文本解析', () => {
  it('解析延迟毫秒', () => {
    expect(parseLatencyMs('123ms')).toBe(123)
    expect(parseLatencyMs(' 45.6 ms ')).toBe(45.6)
    expect(parseLatencyMs('88')).toBe(88)
    expect(parseLatencyMs('abc')).toBeNull()
    expect(parseLatencyMs('')).toBeNull()
  })

  it('解析测速 MB/s', () => {
    expect(parseSpeedMB('12.34MB/s')).toBe(12.34)
    expect(parseSpeedMB('0.00 MB/s')).toBe(0)
    expect(parseSpeedMB('未测速')).toBeNull()
    expect(parseSpeedMB('测速失败')).toBeNull()
  })

  it('丢包百分比按 Go %.0f 的 half-even 舍入', () => {
    expect(lossRateText(0.125)).toBe('12%')
    expect(lossRateText(0.135)).toBe('14%')
    expect(lossRateText(0.145)).toBe('14%')
    expect(lossRateText(0.25)).toBe('25%')
    expect(lossRateText(Number.NaN)).toBe('-')
  })
})

describe('合格状态与过滤', () => {
  it('未测速/合格/不合格与 0 阈值边界', () => {
    expect(qualifiedStatus('', 1)).toBe('untested')
    expect(qualifiedStatus('-', 1)).toBe('untested')
    expect(qualifiedStatus('未测速', 1)).toBe('untested')
    expect(qualifiedStatus('0.05MB/s', 0)).toBe('unqualified')
    expect(qualifiedStatus('0.10MB/s', 0)).toBe('qualified')
    expect(qualifiedStatus('0.00MB/s', 0.1)).toBe('unqualified')
    expect(qualifiedStatus('12.5MB/s', 10)).toBe('qualified')
    expect(qualifiedStatus('测速失败', 1)).toBe('unqualified')
  })

  it('过滤只返回匹配状态的行', () => {
    const rows = [test('a', '10ms', '2MB/s'), test('b', '20ms', ''), test('c', '30ms', '测速失败')]
    expect(filterTestRows(rows, 'all', 1)).toHaveLength(3)
    expect(filterTestRows(rows, 'qualified', 1).map((row) => row.ip)).toEqual(['a'])
    expect(filterTestRows(rows, 'unqualified', 1).map((row) => row.ip)).toEqual(['c'])
    expect(filterTestRows(rows, 'untested', 1).map((row) => row.ip)).toEqual(['b'])
  })
})

describe('排序与去重', () => {
  it('扫描结果按延迟升序并以 IP 作为 tiebreak', () => {
    const rows = [scan('b', '80ms'), scan('c', '未知'), scan('a', '20ms'), scan('d', '20ms')]
    expect(sortScanResults(rows).map((row) => row.ip)).toEqual(['a', 'd', 'b', 'c'])
  })

  it('测试结果按平均延迟升序', () => {
    const rows = [test('b', '90ms'), test('a', '10ms'), test('c', '-')]
    expect(sortTestResults(rows).map((row) => row.ip)).toEqual(['a', 'b', 'c'])
  })

  it('扫描 IP 去重且保持首次出现顺序', () => {
    expect(scanIps([scan('1.1.1.1', '1ms'), scan('2.2.2.2', '2ms'), scan('1.1.1.1', '3ms')])).toEqual(
      ['1.1.1.1', '2.2.2.2'],
    )
  })
})

describe('scanCandidates', () => {
  it('空结果 + 任意 ips 返回空数组', () => {
    expect(scanCandidates([], ['1.1.1.1', '2.2.2.2'])).toEqual([])
    expect(scanCandidates([], [])).toEqual([])
  })

  it('ips 首尾空白被 trim，空串跳过', () => {
    const rows = [scan('1.1.1.1', '10ms')]
    expect(scanCandidates(rows, [' 1.1.1.1 ', '', '   '])).toEqual([rows[0]])
  })

  it('ips 有值但无对应扫描行时跳过该 IP，不产出占位', () => {
    const rows = [scan('1.1.1.1', '10ms')]
    expect(scanCandidates(rows, ['1.1.1.1', '9.9.9.9']).map((item) => item.ip)).toEqual(['1.1.1.1'])
  })

  it('同 IP 多行只保留首个，输出顺序跟随 ips 去重顺序', () => {
    const first = scan('1.1.1.1', '10ms')
    const second = scan('2.2.2.2', '20ms')
    const rows = [first, second, scan('1.1.1.1', '99ms')]
    const candidates = scanCandidates(rows, ['2.2.2.2', '1.1.1.1', '2.2.2.2'])
    expect(candidates.map((item) => item.ip)).toEqual(['2.2.2.2', '1.1.1.1'])
    expect(candidates.map((item) => item.latencyStr)).toEqual(['20ms', '10ms'])
    expect(candidates[1]).toEqual(first)
  })

  it('不修改入参数组与对象，并返回新数组', () => {
    const first = scan('1.1.1.1', '10ms')
    const second = scan('2.2.2.2', '20ms')
    const rows = [first, second]
    const ips = ['2.2.2.2', '1.1.1.1']
    const rowsSnapshot = [...rows]
    const ipsSnapshot = [...ips]

    const candidates = scanCandidates(rows, ips)

    expect(rows).toEqual(rowsSnapshot)
    expect(ips).toEqual(ipsSnapshot)
    expect(candidates).not.toBe(rows)
    expect(candidates[0]).toBe(second)
  })
})

describe('数据中心汇总', () => {
  it('归一化键与展示文案', () => {
    expect(dcKey(' hkg ')).toBe('HKG')
    expect(dcKey('')).toBe('')
    expect(dcLabel('')).toBe('未知')
    expect(dcLabel('   ')).toBe('未知')
    expect(dcLabel('HKG')).toBe('HKG')
  })

  it('按 DC 分组、唯一 IP、最小延迟与排序', () => {
    const rows = [
      scan('1.1.1.1', '30ms', 443, { dc: 'hkg', dcCountry: 'HK', city: 'Hong Kong' }),
      scan('1.1.1.1', '10ms', 443, { dc: ' HKG ', dcCountry: '', city: 'Hong Kong' }),
      scan('2.2.2.2', '20ms', 443, { dc: 'HKG', dcCountry: 'HK', city: '' }),
      scan('3.3.3.3', '5ms', 443, { dc: 'sjc', dcCountry: 'US', city: 'San Jose' }),
      scan('4.4.4.4', '-', 443, { dc: '', dcCountry: '', city: '' }),
    ]
    const summary = summarizeDataCenters(rows)
    expect(summary.map((row) => row.dc)).toEqual(['SJC', 'HKG', ''])

    const hkg = summary.find((row) => row.dc === 'HKG')!
    expect(hkg.ipCount).toBe(2)
    expect(hkg.ips).toEqual(['1.1.1.1', '2.2.2.2'])
    expect(hkg.dcCountry).toBe('HK')
    expect(hkg.city).toBe('Hong Kong')
    expect(hkg.minLatencyMs).toBe(10)
    expect(hkg.minLatencyStr).toBe('10ms')

    const unknown = summary[2]
    expect(unknown.minLatencyMs).toBeNull()
    expect(unknown.minLatencyStr).toBe('-')
  })

  it('最小延迟相同按 dc 排序，全部不可解析的组排末尾', () => {
    const rows = [
      scan('1.1.1.1', '-', 443, { dc: 'SJC' }),
      scan('2.2.2.2', '20ms', 443, { dc: 'NRT' }),
      scan('3.3.3.3', '20ms', 443, { dc: 'HKG' }),
      scan('4.4.4.4', '未知', 443, { dc: 'LAX' }),
    ]
    expect(summarizeDataCenters(rows).map((row) => row.dc)).toEqual(['HKG', 'NRT', 'LAX', 'SJC'])
  })

  it('scanIpsByDC 用 dcKey 匹配并去重保序', () => {
    const rows = [
      scan('1.1.1.1', '1ms', 443, { dc: 'HKG' }),
      scan('2.2.2.2', '2ms', 443, { dc: 'SJC' }),
      scan('1.1.1.1', '3ms', 443, { dc: 'hkg' }),
      scan('3.3.3.3', '4ms', 443, { dc: 'HKG' }),
    ]
    expect(scanIpsByDC(rows, ' hkg ')).toEqual(['1.1.1.1', '3.3.3.3'])
    expect(scanIpsByDC(rows, 'NRT')).toEqual([])
  })

  it('testRowsByDC 用 dcKey 匹配并保持原顺序', () => {
    const rows = [
      test('1.1.1.1', '10ms', '', 443, { dc: 'HKG' }),
      test('2.2.2.2', '20ms', '', 443, { dc: 'sjc' }),
      test('3.3.3.3', '30ms', '', 443, { dc: 'HKG' }),
    ]
    expect(testRowsByDC(rows, 'hkg').map((row) => row.ip)).toEqual(['1.1.1.1', '3.3.3.3'])
  })
})

describe('测速合并', () => {
  it('端口匹配优先，且不修改入参', () => {
    const tests = [test('1.1.1.1', '10ms', '', 443), test('1.1.1.1', '20ms', '', 8443)]
    const speeds = [
      test('1.1.1.1', '5ms', '1.00MB/s', 443),
      test('1.1.1.1', '5ms', '3.00MB/s', 8443),
    ]
    const merged = mergeTestAndSpeed(tests, speeds)
    expect(merged.find((row) => row.port === 443)?.speed).toBe('1.00MB/s')
    expect(merged.find((row) => row.port === 8443)?.speed).toBe('3.00MB/s')
    expect(tests[1].speed).toBe('')
  })

  it('存在 speed/result 时用最新一条，覆盖 test_result 自带 speed', () => {
    const tests = [test('1.1.1.1', '10ms', '9.00MB/s', 443)]
    const speeds = [test('1.1.1.1', '5ms', '1.00MB/s', 443), test('2.2.2.2', '6ms', '8.00MB/s')]
    const merged = mergeTestAndSpeed(tests, speeds)
    expect(merged).toHaveLength(1)
    expect(merged[0].speed).toBe('1.00MB/s')
  })

  it('同一 ip:port 第二条 speed/result 覆盖第一条', () => {
    const tests = [test('1.1.1.1', '10ms', '', 443)]
    const speeds = [
      test('1.1.1.1', '5ms', '5.00MB/s', 443),
      test('1.1.1.1', '4ms', '9.00MB/s', 443),
    ]
    expect(mergeTestAndSpeed(tests, speeds)[0].speed).toBe('9.00MB/s')
  })

  it('首次测速失败后可被成功结果覆盖', () => {
    const tests = [test('1.1.1.1', '10ms', '9.00MB/s', 443)]
    const speeds = [test('1.1.1.1', '5ms', '', 443), test('1.1.1.1', '4ms', '3.00MB/s', 443)]
    expect(mergeTestAndSpeed(tests, speeds)[0].speed).toBe('3.00MB/s')
  })

  it('无 speed/result 时回退 test_result.speed', () => {
    const tests = [test('1.1.1.1', '10ms', '9.00MB/s', 443)]
    expect(mergeTestAndSpeed(tests, [])[0].speed).toBe('9.00MB/s')
  })
})

describe('表格行 key', () => {
  it('唯一 ip:port 直接作为 key，重复时追加序号', () => {
    const rows = withRowKeys([
      { ip: '1.1.1.1', port: 443 },
      { ip: '1.1.1.1', port: 8443 },
      { ip: '1.1.1.1', port: 443 },
    ])
    expect(rows.map((row) => row.key)).toEqual(['1.1.1.1:443', '1.1.1.1:8443', '1.1.1.1:443#1'])
  })
})

describe('官方端口兜底文案', () => {
  it('非法或历史端口值保留原值并生成可见兜底标签', () => {
    expect(officialPortFallbackLabel('1234')).toBe('不支持的端口 1234')
    expect(officialPortFallbackLabel('9443')).toBe('不支持的端口 9443')
  })
})
