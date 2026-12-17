import { describe, expect, it } from 'vitest'
import {
  DEFAULT_EXPORT_FORM,
  EXPORT_FIELDS,
  buildCsvText,
  buildDownloadBlob,
  buildDownloadFilename,
  buildExportConfig,
  ensureExtension,
  filterRows,
  formatDownloadTimestamp,
  formatRows,
  nsbRows,
  officialRows,
  parseCustomFields,
  matchLatencyFilter,
  matchLossFilter,
  matchNumericFilters,
  matchSpeedFilter,
  parseLatencyFilterValue,
  parseLossPercentValue,
  previewLines,
  renderExport,
  resolveFieldKeys,
  resolveFields,
  resolveSeparator,
  sanitizeCsvCell,
  safeFilename,
  toggleFieldSelection,
  toExportOptions,
  validateExportForm,
  withDownloadTimestamp,
  type ExportForm,
  type ExportOptions,
  type ExportRow,
} from './export'
import type { NSBResult, ScanResult, TestResult } from './ws/protocol'

/** 构造渲染选项。 */
function opts(overrides: Partial<ExportOptions> = {}): ExportOptions {
  return {
    format: 'csv',
    fields: '',
    custom: '',
    ipType: 'all',
    qualified: 'all',
    v6Bracket: false,
    separator: '',
    startRow: 1,
    endRow: 0,
    qualifiedSpeedMin: 0.1,
    latencyMax: null,
    lossMax: null,
    speedMin: null,
    ...overrides,
  }
}

/** 构造表单。 */
function form(overrides: Partial<ExportForm> = {}): ExportForm {
  return { ...DEFAULT_EXPORT_FORM, ...overrides }
}

/** 官方扫描夹具。 */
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
    speed: '',
    ...part,
  }
}

/** 非标结果夹具。 */
function nsb(part: Partial<NSBResult> = {}): NSBResult {
  return { ip: '1.1.1.1', port: '443', ...part }
}

describe('EXPORT_FIELDS', () => {
  it('27 个字段顺序与 Go 注册表一致', () => {
    expect(EXPORT_FIELDS.map((field) => field.key)).toEqual([
      'ipport',
      'ip',
      'port',
      'tls',
      'lossRate',
      'latency',
      'scanMode',
      'speed',
      'outboundIP',
      'ipType',
      'originalInput',
      'dc',
      'dcCountry',
      'loc',
      'region',
      'city',
      'asnNumber',
      'asnOrg',
      'visitScheme',
      'tlsVersion',
      'sni',
      'httpVersion',
      'warp',
      'gateway',
      'rbi',
      'kex',
      'timestamp',
    ])
    expect(EXPORT_FIELDS.map((field) => field.label)).toContain('IP地址')
  })
})

describe('filterRows', () => {
  const rows: ExportRow[] = [
    { ip: '1.1.1.1', ipType: 'IPv4' },
    { ip: '::1' },
    { ip: '2.2.2.2', ipType: 'IPv6' },
    { ip: '3.3.3.3' },
  ]

  it('IP 类型筛选（缺省按冒号推断、非法值不匹配）', () => {
    expect(filterRows(rows, opts())).toHaveLength(4)
    expect(filterRows(rows, opts({ ipType: 'ipv4' }))).toHaveLength(2)
    expect(filterRows(rows, opts({ ipType: '4' }))).toHaveLength(2)
    expect(filterRows(rows, opts({ ipType: 'ipv6' }))).toHaveLength(2)
    expect(filterRows(rows, opts({ ipType: 'weird' }))).toHaveLength(0)
  })

  it('合格筛选阈值与 untested 语义', () => {
    const speedRows: ExportRow[] = [
      { ip: 'a', speed: '12.00MB/s' },
      { ip: 'b', speed: '0.05MB/s' },
      { ip: 'c', speed: '' },
      { ip: 'd', speed: '-' },
      { ip: 'e', speed: '未测速' },
      { ip: 'f', speed: 'abc' },
      { ip: 'g', speed: '1.00MB/s' },
    ]
    expect(filterRows(speedRows, opts({ qualified: 'qualified' }))).toHaveLength(2)
    expect(filterRows(speedRows, opts({ qualified: 'unqualified' }))).toHaveLength(2)
    expect(filterRows(speedRows, opts({ qualified: 'bogus' }))).toHaveLength(7)
    expect(filterRows(speedRows, opts({ qualified: 'qualified', qualifiedSpeedMin: 2 }))).toHaveLength(1)
  })

  it('行区间边界', () => {
    const rangeRows = Array.from({ length: 5 }, (_, index) => ({ ip: String(index) }))
    const ips = (overrides: Partial<ExportOptions>): string[] =>
      filterRows(rangeRows, opts(overrides)).map((row) => row.ip)
    expect(ips({ startRow: 0, endRow: 2 })).toEqual(['0', '1'])
    expect(ips({ startRow: 2, endRow: 4 })).toEqual(['1', '2', '3'])
    expect(ips({ startRow: 1, endRow: 0 })).toEqual(['0', '1', '2', '3', '4'])
    expect(ips({ startRow: 4, endRow: 100 })).toEqual(['3', '4'])
    expect(ips({ startRow: 6, endRow: 0 })).toEqual([])
    expect(ips({ startRow: 4, endRow: 2 })).toEqual([])
  })

  it('筛选顺序 IP 类型 → 合格 → 区间', () => {
    const mixed: ExportRow[] = [
      { ip: '1.1.1.1', ipType: 'IPv4', speed: '5MB/s' },
      { ip: '::1', speed: '10MB/s' },
      { ip: '2.2.2.2', speed: '0.01MB/s' },
      { ip: '3.3.3.3', speed: '8MB/s' },
      { ip: '4.4.4.4', speed: '9MB/s' },
    ]
    const result = filterRows(
      mixed,
      opts({ ipType: 'ipv4', qualified: 'qualified', startRow: 1, endRow: 2 }),
    )
    expect(result.map((row) => row.ip)).toEqual(['1.1.1.1', '3.3.3.3'])
  })

  it('数值过滤 AND 组合且缺失/不可解析行被丢弃', () => {
    const numeric: ExportRow[] = [
      { ip: 'a', latency: '10ms', lossRate: '0%', speed: '5.00MB/s' },
      { ip: 'b', latency: '50ms', lossRate: '10%', speed: '1.00MB/s' },
      { ip: 'c', latency: '', lossRate: '', speed: '' },
      { ip: 'd', latency: 'abc', lossRate: 'abc', speed: '未测速' },
      { ip: 'e', latency: '10ms', lossRate: '25%', speed: '0.50MB/s' },
    ]
    const ips = (overrides: Partial<ExportOptions>): string[] =>
      filterRows(numeric, opts(overrides)).map((row) => row.ip)
    expect(ips({ latencyMax: 50 })).toEqual(['a', 'e'])
    expect(ips({ lossMax: 0 })).toEqual(['a'])
    expect(ips({ lossMax: 10 })).toEqual(['a', 'b'])
    expect(ips({ speedMin: 1 })).toEqual(['a'])
    expect(ips({ latencyMax: 50, lossMax: 10, speedMin: 2 })).toEqual(['a'])
  })

  it('数值过滤关闭语义：延迟/网速 0 关闭，丢包 null 关闭', () => {
    const rowsWithMissing: ExportRow[] = [
      { ip: 'a', latency: '', lossRate: '', speed: '' },
      { ip: 'b', latency: '10ms', lossRate: '0%', speed: '2MB/s' },
    ]
    expect(filterRows(rowsWithMissing, opts({ latencyMax: 0 }))).toHaveLength(2)
    expect(filterRows(rowsWithMissing, opts({ speedMin: 0 }))).toHaveLength(2)
    expect(filterRows(rowsWithMissing, opts({ lossMax: null }))).toHaveLength(2)
    expect(filterRows(rowsWithMissing, opts({ lossMax: 0 }))).toHaveLength(1)
  })

  it('数值过滤先于行区间应用', () => {
    const rows5: ExportRow[] = [
      { ip: 'a', latency: '10ms' },
      { ip: 'b', latency: '20ms' },
      { ip: 'c', latency: '30ms' },
      { ip: 'd', latency: '40ms' },
    ]
    // 过滤后仅剩 a/b，区间 1..2 应取 a、b；若区间先应用只会剩 b。
    const result = filterRows(rows5, opts({ latencyMax: 30, startRow: 1, endRow: 2 }))
    expect(result.map((row) => row.ip)).toEqual(['a', 'b'])
  })
})

describe('数值过滤谓词', () => {
  it('解析延迟与丢包文本', () => {
    expect(parseLatencyFilterValue('12ms')).toBe(12)
    expect(parseLatencyFilterValue('12')).toBe(12)
    expect(parseLatencyFilterValue('')).toBeNull()
    expect(parseLatencyFilterValue('abc')).toBeNull()
    expect(parseLossPercentValue('25%')).toBe(25)
    expect(parseLossPercentValue('0%')).toBe(0)
    expect(parseLossPercentValue('')).toBeNull()
  })

  it('延迟上限：严格小于，关闭值放行', () => {
    expect(matchLatencyFilter('10ms', 50)).toBe(true)
    expect(matchLatencyFilter('50ms', 50)).toBe(false)
    expect(matchLatencyFilter('', 50)).toBe(false)
    expect(matchLatencyFilter('', null)).toBe(true)
    expect(matchLatencyFilter('', 0)).toBe(true)
  })

  it('丢包上限：0 仅 0%，其余 <=，关闭值放行', () => {
    expect(matchLossFilter('0%', 0)).toBe(true)
    expect(matchLossFilter('1%', 0)).toBe(false)
    expect(matchLossFilter('10%', 10)).toBe(true)
    expect(matchLossFilter('11%', 10)).toBe(false)
    expect(matchLossFilter('', null)).toBe(true)
    expect(matchLossFilter('', 0)).toBe(false)
  })

  it('网速下限：严格大于，未测速/关闭语义', () => {
    expect(matchSpeedFilter('2.00MB/s', 1)).toBe(true)
    expect(matchSpeedFilter('1.00MB/s', 1)).toBe(false)
    expect(matchSpeedFilter('未测速', 1)).toBe(false)
    expect(matchSpeedFilter('', null)).toBe(true)
    expect(matchSpeedFilter('', 0)).toBe(true)
  })

  it('matchNumericFilters 为 AND 组合', () => {
    const filters = { latencyMax: 50, lossMax: 0, speedMin: 1 }
    expect(matchNumericFilters({ ip: 'a', latency: '10ms', lossRate: '0%', speed: '2MB/s' }, filters)).toBe(true)
    expect(matchNumericFilters({ ip: 'b', latency: '10ms', lossRate: '1%', speed: '2MB/s' }, filters)).toBe(false)
    expect(
      matchNumericFilters({ ip: 'c' }, { latencyMax: null, lossMax: null, speedMin: null }),
    ).toBe(true)
  })
})

describe('formatRows', () => {
  const v6: ExportRow = {
    ip: '2606:4700::1',
    port: '443',
    ipport: '2606:4700::1:443',
    dc: 'SJC',
    loc: 'LAX',
  }

  it('TXT 方括号、分隔符与空 extra', () => {
    expect(formatRows([v6], opts({ format: 'txt', v6Bracket: true }))).toBe(
      '[2606:4700::1]:443#SJC-LAX\n',
    )
    expect(formatRows([v6], opts({ format: 'txt', v6Bracket: false }))).toBe(
      '2606:4700::1:443#SJC-LAX\n',
    )
    expect(
      formatRows([v6], opts({ format: 'txt', v6Bracket: true, separator: '空格' })),
    ).toBe('[2606:4700::1]:443#SJC LAX\n')
    expect(
      formatRows([v6], opts({ format: 'txt', v6Bracket: true, separator: 'tab' })),
    ).toBe('[2606:4700::1]:443#SJC\tLAX\n')
    expect(
      formatRows([{ ip: '1.1.1.1', port: '80', ipport: '1.1.1.1:80', dc: 'SJC' }], opts({ format: 'txt' })),
    ).toBe('1.1.1.1:80#SJC\n')
    expect(formatRows([{ port: '80' }], opts({ format: 'txt', fields: 'ipport' }))).toBe(':80\n')
  })

  it('CSV 中文表头与标准转义', () => {
    const content = formatRows(
      [{ ip: '1.1.1.1', port: '443', speed: 'a,b"c\nd' }],
      opts({ format: 'csv', fields: 'ip,port,speed' }),
    )
    expect(content).toBe('IP地址,端口号,下载速度\n1.1.1.1,443,"a,b""c\nd"\n')
    expect(formatRows([], opts({ format: 'csv', fields: 'ipport' }))).toBe('ip:port\n')
    expect(content.startsWith('\uFEFF')).toBe(false)
  })

  it('自定义字段覆盖标题与取值，并追加到字段末尾', () => {
    const content = formatRows(
      [{ ip: '1.1.1.1', speed: '1MB/s' }],
      opts({ format: 'csv', fields: 'ip,speed', custom: 'speed=高速:99' }),
    )
    expect(content).toBe('IP地址,高速\n1.1.1.1,99\n')
    expect(resolveFields('ip', 'csv', [{ ip: '1.1.1.1' }], parseCustomFields('note:hi'))).toEqual([
      'ip',
      'note',
    ])
  })

  it('Render 先筛选后渲染', () => {
    const rows: ExportRow[] = [
      { ip: '1.1.1.1', port: '443', ipport: '1.1.1.1:443' },
      { ip: '2.2.2.2', port: '80', ipport: '2.2.2.2:80' },
      { ip: '3.3.3.3', port: '8080', ipport: '3.3.3.3:8080' },
    ]
    expect(
      renderExport(rows, opts({ format: 'txt', fields: 'ipport', startRow: 2, endRow: 3 })),
    ).toBe('2.2.2.2:80\n3.3.3.3:8080\n')
  })
})

describe('resolveFields', () => {
  it('compact/ipport/all/显式 key', () => {
    const officialWithSpeed: ExportRow[] = [{ ip: '1.1.1.1', speed: '1MB/s' }]
    const officialNoSpeed: ExportRow[] = [{ ip: '1.1.1.1', latency: '10ms' }]
    const nsbRowsFixture: ExportRow[] = [{ ip: '1.1.1.1', tls: 'true' }]
    expect(resolveFields('', 'csv', officialWithSpeed, [])).toEqual([
      'ip',
      'port',
      'latency',
      'speed',
      'dc',
      'dcCountry',
      'region',
      'city',
    ])
    expect(resolveFields('compact', 'csv', officialNoSpeed, [])).toEqual([
      'ip',
      'port',
      'latency',
      'dc',
      'dcCountry',
      'region',
      'city',
    ])
    expect(resolveFields('', 'csv', nsbRowsFixture, [])).toEqual([
      'ip',
      'port',
      'tls',
      'lossRate',
      'latency',
      'speed',
      'outboundIP',
      'ipType',
      'originalInput',
      'dc',
      'loc',
      'region',
      'city',
      'asnNumber',
      'asnOrg',
    ])
    // Web 默认 TXT：官方带 dcCountry，NSB 带 loc。
    expect(resolveFields('', 'txt', officialWithSpeed, [])).toEqual(['ipport', 'dc', 'dcCountry'])
    expect(resolveFields('', 'txt', nsbRowsFixture, [])).toEqual(['ipport', 'dc', 'loc'])
    expect(resolveFields('ipport', 'csv', officialWithSpeed, [])).toEqual(['ipport'])
    expect(resolveFields('all', 'csv', [{ ip: '1.1.1.1', port: '443', dc: 'SJC' }], [])).toEqual([
      'ip',
      'port',
      'dc',
    ])
    expect(resolveFields('IP,Port,SPEED', 'csv', officialWithSpeed, [])).toEqual([
      'ip',
      'port',
      'speed',
    ])
    expect(resolveFields('ip,unknown,port', 'csv', officialWithSpeed, [])).toEqual(['ip', 'port'])
    expect(resolveFields('unknown', 'csv', officialWithSpeed, [])).toEqual(['ipport'])
    expect(resolveFields('ip,IP', 'csv', officialWithSpeed, [])).toEqual(['ip'])
  })

  it('切换字段保留当前选择', () => {
    expect(toggleFieldSelection('ip,port', 'csv', [], '', 'speed')).toBe('ip,port,speed')
    expect(toggleFieldSelection('ip,port', 'csv', [], '', 'port')).toBe('ip')
    expect(resolveFieldKeys('ip,speed', 'csv', [], 'note:hi')).toEqual(['ip', 'speed', 'note'])
  })
})

describe('parseCustomFields', () => {
  it('解析合法项、跳过非法项、重复 key 后缀与冲突', () => {
    expect(parseCustomFields('')).toEqual([])
    expect(parseCustomFields('nocolon,:x,x:,')).toEqual([])
    expect(parseCustomFields('note:hello')).toEqual([{ key: 'note', label: 'note', value: 'hello' }])
    expect(parseCustomFields('speed=高速:99')).toEqual([
      { key: 'speed', label: '高速', value: '99' },
    ])
    expect(parseCustomFields('a:1,a:2')).toEqual([
      { key: 'a', label: 'a', value: '1' },
      { key: 'a1', label: 'a', value: '2' },
    ])
    expect(parseCustomFields('a1:x,a:1,a:2').map((field) => field.key)).toEqual(['a1', 'a', 'a2'])
  })
})

describe('validateExportForm', () => {
  it('枚举与行号规则', () => {
    expect(validateExportForm(form())).toEqual({ errors: {}, firstErrorKey: null })
    expect(validateExportForm(form({ format: '' })).errors.format).toBeUndefined()
    expect(validateExportForm(form({ ipType: '' })).errors.ipType).toBeUndefined()
    expect(validateExportForm(form({ qualified: '' })).errors.qualified).toBeUndefined()
    expect(validateExportForm(form({ format: 'json' })).errors.format).toBeDefined()
    expect(validateExportForm(form({ ipType: 'x' })).errors.ipType).toBeDefined()
    expect(validateExportForm(form({ qualified: 'x' })).errors.qualified).toBeDefined()
    expect(validateExportForm(form({ startRow: 0 })).errors.startRow).toBeDefined()
    expect(validateExportForm(form({ startRow: null })).errors.startRow).toBeDefined()
    expect(validateExportForm(form({ endRow: -1 })).errors.endRow).toBeDefined()
    expect(validateExportForm(form({ startRow: 5, endRow: 2 })).errors.endRow).toBeDefined()
    expect(validateExportForm(form({ startRow: 5, endRow: 0 })).errors.endRow).toBeUndefined()
    expect(validateExportForm(form({ format: 'json', startRow: 0 })).firstErrorKey).toBe('format')
    expect(validateExportForm(form({ latencyMax: -1 })).errors.latencyMax).toBeDefined()
    expect(validateExportForm(form({ latencyMax: 1.5 })).errors.latencyMax).toBeDefined()
    expect(validateExportForm(form({ latencyMax: 0 })).errors.latencyMax).toBeUndefined()
    expect(validateExportForm(form({ lossMax: -0.1 })).errors.lossMax).toBeDefined()
    expect(validateExportForm(form({ lossMax: 100.1 })).errors.lossMax).toBeDefined()
    expect(validateExportForm(form({ lossMax: 0 })).errors.lossMax).toBeUndefined()
    expect(validateExportForm(form({ lossMax: 100 })).errors.lossMax).toBeUndefined()
    expect(validateExportForm(form({ speedMin: -1 })).errors.speedMin).toBeDefined()
    expect(validateExportForm(form({ speedMin: 0 })).errors.speedMin).toBeUndefined()
    expect(validateExportForm(form({ latencyMax: -1, lossMax: -1 })).firstErrorKey).toBe(
      'latencyMax',
    )
  })

  it('表单转配置与选项', () => {
    expect(
      buildExportConfig(form({ file: '  results.txt  ', fields: ' compact ', startRow: 2, endRow: 9 })),
    ).toEqual({
      file: 'results.txt',
      format: 'txt',
      fields: 'compact',
      custom: '',
      ipType: 'all',
      qualified: 'all',
      v6Bracket: false,
      separator: '',
      startRow: 2,
      endRow: 9,
      latencyMax: null,
      lossMax: null,
      speedMin: null,
    })
    expect(toExportOptions(form({ startRow: null, endRow: null }), 0.5)).toMatchObject({
      startRow: 1,
      endRow: 0,
      qualifiedSpeedMin: 0.5,
      latencyMax: null,
      lossMax: null,
      speedMin: null,
    })
  })
})

describe('文件名与预览', () => {
  it('SafeFilename/扩展名/Blob/预览', () => {
    expect(safeFilename('')).toBe('ip.csv')
    expect(safeFilename('   ')).toBe('ip.csv')
    expect(safeFilename('/a/b/c.csv')).toBe('c.csv')
    expect(safeFilename('C:\\tmp\\x.txt')).toBe('x.txt')
    expect(safeFilename('d/../x.json')).toBe('x.json')
    // 尾分隔符取最后一个非空段（对齐 Go filepath.Base）；全分隔符回退默认名。
    expect(safeFilename('a/b/')).toBe('b')
    expect(safeFilename('/')).toBe('ip.csv')
    expect(safeFilename('a\\b\\')).toBe('b')
    expect(ensureExtension('results', 'txt')).toBe('results.txt')
    expect(ensureExtension('data.json', 'csv')).toBe('data.csv')
    expect(ensureExtension('Keep.CSV', 'csv')).toBe('Keep.CSV')
    expect(buildDownloadFilename('/a/b/f.txt', 'csv')).toBe('f.csv')
    expect(buildDownloadFilename('', 'txt')).toBe('cfdata-results.txt')
    expect(buildDownloadFilename('   ', 'csv')).toBe('cfdata-results.csv')
    const blob = buildDownloadBlob('a,b\n', 'csv')
    expect(blob.type).toContain('text/csv')
    expect(blob.size).toBe(7)
    expect(resolveSeparator('')).toBe('-')
    expect(resolveSeparator('空格')).toBe(' ')
    expect(resolveSeparator('\\t')).toBe('\t')
    expect(previewLines('a\nb\nc\n')).toBe('a\nb\nc')
    expect(previewLines('a\nb\nc', 2)).toBe('a\nb\n…')
    expect(buildCsvText(['a', 'b'], [['1', 'x,y']])).toBe('a,b\n1,"x,y"\n')
  })

  it('CSV 转义对齐 Go：Unicode 首空白、字面量 \\. 与短行', () => {
    expect(buildCsvText(['a', 'b'], [['\u00a0x', '\\.']])).toBe('a,b\n"\u00a0x","\\."\n')
    expect(buildCsvText(['a'], [['\u3000全角空格']])).toBe('a\n"\u3000全角空格"\n')
    // U+0085（NEL）在 Go unicode.IsSpace 中算空白，必须加引号。
    expect(buildCsvText(['a'], [['\u0085x']])).toBe('a\n"\u0085x"\n')
    // U+FEFF（BOM）在 Go 中不是空白，不应加引号（与 JS \s 的差异）。
    expect(buildCsvText(['a'], [['\uFEFFx']])).toBe('a\n\uFEFFx\n')
    // 后端短行/缺列不得抛错，缺失单元格按空串输出。
    const rows = [['1']] as unknown as string[][]
    expect(buildCsvText(['a', 'b'], rows)).toBe('a,b\n1\n')
    const holes = [['1', undefined]] as unknown as string[][]
    expect(buildCsvText(['a', 'b'], holes)).toBe('a,b\n1,\n')
  })
})

describe('下载时间戳', () => {
  // 本地构造时刻，避免依赖运行时区；断言只涉及本地时间字段。
  const fixed = new Date(2026, 11, 14, 10, 5, 0)

  it('格式化本地时间为 YYYYMMDD_HHMMSS 并补零', () => {
    expect(formatDownloadTimestamp(fixed)).toBe('20261214_100500')
    expect(formatDownloadTimestamp(new Date(2026, 0, 2, 3, 4, 5))).toBe('20260102_030405')
  })

  it('时间戳插在扩展名前', () => {
    expect(withDownloadTimestamp('cfdata-results.csv', fixed)).toBe(
      'cfdata-results_20261214_100500.csv',
    )
    expect(withDownloadTimestamp('notes.txt', fixed)).toBe('notes_20261214_100500.txt')
  })

  it('仅按最后一个点切分扩展名', () => {
    expect(withDownloadTimestamp('archive.tar.gz', fixed)).toBe('archive.tar_20261214_100500.gz')
  })

  it('无扩展名、隐藏文件与空名回退', () => {
    expect(withDownloadTimestamp('README', fixed)).toBe('README_20261214_100500')
    expect(withDownloadTimestamp('.env', fixed)).toBe('.env_20261214_100500')
    expect(withDownloadTimestamp('', fixed)).toBe('cfdata-results_20261214_100500')
    expect(withDownloadTimestamp('   ', fixed)).toBe('cfdata-results_20261214_100500')
  })
})

describe('CSV 公式注入转义', () => {
  it('按前缀规则转义，并区分导出与原始下载', () => {
    expect(sanitizeCsvCell('=cmd')).toBe("'=cmd")
    expect(sanitizeCsvCell('+cmd')).toBe("'+cmd")
    expect(sanitizeCsvCell('-cmd')).toBe("'-cmd")
    expect(sanitizeCsvCell('@cmd')).toBe("'@cmd")
    expect(sanitizeCsvCell('\t=')).toBe("'\t=")
    // 单个 - 与合法负数为正常数据，不转义。
    expect(sanitizeCsvCell('-')).toBe('-')
    expect(sanitizeCsvCell('-1.5')).toBe('-1.5')
    expect(sanitizeCsvCell('-1e3')).toBe('-1e3')
    // 以 + 开头的数字仍按规则转义。
    expect(sanitizeCsvCell('+1')).toBe("'+1")
    expect(sanitizeCsvCell('')).toBe('')

    // 导出/上传路径套用转义。
    const exported = formatRows([{ ip: '=cmd' }], opts({ format: 'csv', fields: 'ip' }))
    expect(exported).toBe("IP地址\n'=cmd\n")
    // 下载后端落盘原始 CSV 不转义。
    expect(buildCsvText(['IP地址'], [['=cmd']])).toBe('IP地址\n=cmd\n')
  })
})

describe('officialRows', () => {
  it('仅扫描结果按延迟升序且无 speed 字段', () => {
    const rows = officialRows(
      [scan({ ip: '1.1.1.1', latencyStr: '30ms' }), scan({ ip: '2.2.2.2', port: 80, latencyStr: '10ms' })],
      [],
      'tcping',
    )
    expect(rows.map((row) => row.ip)).toEqual(['2.2.2.2', '1.1.1.1'])
    expect(rows[0]).toMatchObject({
      ipport: '2.2.2.2:80',
      latency: '10ms',
      scanMode: 'TCPing',
    })
    expect('speed' in rows[0]).toBe(false)
  })

  it('测试优先、扫描补全与 speed 排序', () => {
    const scans = [scan({ ip: '1.1.1.1', port: 2053, region: 'scan-region', city: 'scan-city' })]
    const tests = [
      test({ ip: '1.1.1.1', port: 9999, avgLatency: '15ms', speed: '12.34MB/s' }),
      test({ ip: '2.2.2.2', dc: 'LAX', region: 'Cali', city: 'LA', avgLatency: '5ms' }),
      test({ ip: '3.3.3.3', avgLatency: '100ms', speed: '99.00MB/s' }),
    ]
    const rows = officialRows(scans, tests, 'httping')
    expect(rows.map((row) => row.ip)).toEqual(['3.3.3.3', '1.1.1.1', '2.2.2.2'])
    expect(rows[1]).toMatchObject({
      port: '2053',
      ipport: '1.1.1.1:2053',
      dc: 'SJC',
      region: 'scan-region',
      city: 'scan-city',
      latency: '15ms',
      speed: '12.34MB/s',
      scanMode: 'HTTPing',
    })
    expect(rows[2]).toMatchObject({ port: '443', dc: 'LAX', region: 'Cali', speed: '' })
  })

  it('同 speed 比延迟、同延迟比 IP', () => {
    const rows = officialRows(
      [],
      [
        test({ ip: '3.3.3.3', speed: '5MB/s', avgLatency: '20ms' }),
        test({ ip: '1.1.1.1', speed: '5MB/s', avgLatency: '10ms' }),
        test({ ip: '2.2.2.2', speed: '', avgLatency: '10ms' }),
        test({ ip: '0.0.0.0', speed: '', avgLatency: '10ms' }),
      ],
      'tcping',
    )
    expect(rows.map((row) => row.ip)).toEqual(['1.1.1.1', '3.3.3.3', '0.0.0.0', '2.2.2.2'])
  })

  it('丢包百分比按 Go %.0f 的 half-even 舍入（12.5%→12%，13.5%→14%）', () => {
    const rows = officialRows(
      [],
      [
        test({ ip: '1.1.1.1', lossRate: 0.125 }),
        test({ ip: '2.2.2.2', lossRate: 0.135 }),
        test({ ip: '3.3.3.3', lossRate: 0.145 }),
        test({ ip: '4.4.4.4', lossRate: 0.25 }),
      ],
      'tcping',
    )
    const byIp = new Map(rows.map((row) => [row.ip, row.lossRate]))
    expect(byIp.get('1.1.1.1')).toBe('12%')
    expect(byIp.get('2.2.2.2')).toBe('14%')
    expect(byIp.get('3.3.3.3')).toBe('14%')
    expect(byIp.get('4.4.4.4')).toBe('25%')
  })
})

describe('nsbRows', () => {
  it('字段映射、TLS/丢包、ASN 回退与测速三态', () => {
    const rows = nsbRows(
      [
        nsb({ ip: '1.1.1.1', tls: 'true', lossRate: '25%', latency: '30ms', speed: '12.35MB/s', asnOrg: 'Cloudflare', dc: 'SJC', loc: 'LAX', region: 'CA', city: 'SJ' }),
        nsb({ ip: '2606:4700::1', port: '80', tls: 'false', lossRate: '0%', latency: '8ms', speed: '', asnNumber: '13335' }),
        nsb({ ip: '3.3.3.3', speed: '88.88MB/s' }),
      ],
      'httping',
      true,
    )
    expect(rows[0]).toMatchObject({
      tls: 'true',
      lossRate: '25%',
      speed: '12.35MB/s',
      asnNumber: '-',
      asnOrg: 'Cloudflare',
      ipport: '1.1.1.1:443',
      scanMode: 'HTTPing',
    })
    expect(rows[1]).toMatchObject({ tls: 'false', lossRate: '0%', speed: '未测速', asnNumber: '13335', asnOrg: '-' })
    expect(rows[2].speed).toBe('88.88MB/s')
  })

  it('includeSpeed=false 时 speed 恒为 -', () => {
    const rows = nsbRows([nsb({ speed: '5MB/s' })], 'tcping', false)
    expect(rows[0].speed).toBe('-')
  })
})
