import { describe, expect, it } from 'vitest'
import {
  AUTO_RELINK_HOST,
  buildNSBOverride,
  buildReallinkOverride,
  cellText,
  DEFAULT_NSB_FORM,
  DEFAULT_RELINK_HOST,
  formFromConfig,
  ipTypeFilter,
  mergeNSBSpeed,
  normalizeRelinkConfig,
  NSB_COMPACT_COLUMNS,
  NSB_FULL_COLUMNS,
  nsbColumns,
  nsbSpeedStatus,
  parseNSBPort,
  qualifiedFilter,
  sortNSBRows,
  targetsFromRows,
  validateNSBForm,
  withNSBRowKeys,
  type NSBForm,
  type NSBFormValid,
} from './nsb'
import type { ConfigFile, NSBResult, TestResult } from './ws/protocol'
import { NSB_UPLOAD_MAX_BYTES } from './nsbFile'

/** 构造仅填充非标分节的最小完整配置。 */
function config(nsb: Partial<ConfigFile['nsb']> = {}): ConfigFile {
  return {
    schema: 2,
    mode: 'nsb',
    cli: false,
    scan: { mode: 'tcping' },
    official: {
      ipType: 4,
      threads: 100,
      port: 443,
      delay: 0,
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
      ...nsb,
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

/** 构造合法表单。 */
function validForm(part: Partial<NSBForm> = {}): NSBForm {
  return { ...DEFAULT_NSB_FORM, sourceURL: 'https://example.com/list.txt', ...part }
}

/** 构造通过校验后的表单（数值非 null）。 */
function validInput(part: Partial<NSBFormValid> = {}): NSBFormValid {
  const base: NSBFormValid = {
    ...DEFAULT_NSB_FORM,
    sourceURL: 'https://example.com/list.txt',
    fallbackPort: 0,
    threads: 100,
    delay: 0,
    resultLimit: 1000,
    speedMinMB: 0.1,
    speedLimit: 5,
    speedThreads: 0,
  }
  return { ...base, ...part }
}

/** 构造非标结果。 */
function nsb(part: Partial<NSBResult> = {}): NSBResult {
  return { ip: '1.1.1.1', port: '443', ...part }
}

/** 构造测速结果。 */
function speed(ip: string, port: number, text: string): TestResult {
  return {
    ip,
    port,
    dc: '',
    dcCountry: '',
    region: '',
    city: '',
    minLatency: '',
    maxLatency: '',
    avgLatency: '',
    lossRate: 0,
    speed: text,
  }
}

describe('nsb 表单与覆盖', () => {
  it('默认值对齐后端，formFromConfig 按 mixed/url/file 优先级推断模式', () => {
    expect(DEFAULT_NSB_FORM).toMatchObject({
      fallbackPort: 0,
      threads: 100,
      delay: 0,
      tls: true,
      compactTable: true,
      resultLimit: 1000,
      speedMinMB: 0.1,
      speedLimit: 5,
      speedThreads: 0,
      speedUrl: 'auto',
    })

    const urlForm = formFromConfig(config())
    expect(urlForm.inputMode).toBe('url')
    expect(urlForm.sourceURL).toBe('https://example.com/list.txt')
    expect(urlForm.compactTable).toBe(true)
    expect(urlForm.fileText).toBe('')

    // 仅有服务端 file 时作为混合输入的一行回填。
    const fileForm = formFromConfig(config({ file: '/tmp/ips.txt', sourceURL: '' }))
    expect(fileForm.inputMode).toBe('mixed')
    expect(fileForm.mixed).toBe('/tmp/ips.txt')
    expect(fileForm.sourceURL).toBe('')

    // nsb.mixed 优先级最高，即使同时存在 sourceURL。
    const mixedForm = formFromConfig(
      config({ file: '/tmp/ips.txt', sourceURL: 'https://example.com/list.txt', mixed: '1.1.1.1' }),
    )
    expect(mixedForm.inputMode).toBe('mixed')
    expect(mixedForm.mixed).toBe('1.1.1.1')

    expect(formFromConfig(null)).toEqual(DEFAULT_NSB_FORM)
  })

  it('buildNSBOverride 完整上报并保留 compact，裁剪 relink 死字段', () => {
    const base = config().nsb
    const fileOverride = buildNSBOverride(
      validInput({ inputMode: 'file', fileText: ' 1.1.1.1\n2.2.2.2 ', fileName: 'a.txt' }),
      base,
    )
    expect(fileOverride.nsb).toEqual({
      file: '',
      sourceURL: '',
      mixed: '1.1.1.1\n2.2.2.2',
      fallbackPort: 0,
      threads: 100,
      delay: 0,
      dc: '',
      tls: true,
      compact: false,
      resultLimit: 1000,
      speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
    })
    // Web 不自动复验：nsb/start 覆盖裁剪 relink/relinkHost，避免发送空 host/死字段。
    expect('relink' in fileOverride.nsb).toBe(false)
    expect('relinkHost' in fileOverride.nsb).toBe(false)

    const urlOverride = buildNSBOverride(
      validInput({
        inputMode: 'url',
        sourceURL: 'https://example.com/list.txt',
        mixed: '2.2.2.2',
        fileText: '1.1.1.1',
      }),
      base,
    )
    expect(urlOverride.nsb?.file).toBe('')
    expect(urlOverride.nsb?.sourceURL).toBe('https://example.com/list.txt')
    expect(urlOverride.nsb?.mixed).toBe('')

    // 混合模式：手动文本在前、附加文件内容随后，用换行拼接。
    const mixedOverride = buildNSBOverride(
      validInput({ inputMode: 'mixed', mixed: ' 3.3.3.3 ', fileText: '4.4.4.4\n' }),
      base,
    )
    expect(mixedOverride.nsb?.mixed).toBe('3.3.3.3\n4.4.4.4')

    // 未提供当前配置时回退内置默认隐藏字段。
    const fallback = buildNSBOverride(validInput(), null)
    expect(fallback.nsb).toMatchObject({ compact: true })
    expect('relinkHost' in fallback.nsb).toBe(false)
  })

  it('buildReallinkOverride 以当前 nsb 为基底，仅覆盖 tls 并保留 relinkHost/threads', () => {
    // 无当前配置：返回空覆盖，交由服务端使用 Store 配置。
    expect(buildReallinkOverride(validForm(), null)).toEqual({})
    expect(buildReallinkOverride(validForm())).toEqual({})

    const current = config({ threads: 50, tls: false, relinkHost: 'probe.keep', delay: 123 }).nsb
    const override = buildReallinkOverride(
      validForm({ threads: 8, tls: true }),
      current,
    )
    // 复验并发由后端固定为 10，表单 threads 不再覆盖已保存配置。
    expect(override).toEqual({
      nsb: {
        ...current,
        tls: true,
      },
    })
    expect(override.nsb?.threads).toBe(50)
    // 未暴露字段随基底保留，且负载不含 targets。
    expect(override.nsb?.relinkHost).toBe('probe.keep')
    expect(override.nsb?.delay).toBe(123)
    expect('targets' in override).toBe(false)

    // 表单 threads 为各种值都不影响复验覆盖（后端忽略，沿用基底配置）。
    expect(buildReallinkOverride(validForm({ threads: null }), current).nsb?.threads).toBe(50)
    expect(buildReallinkOverride(validForm({ threads: 0 }), current).nsb?.threads).toBe(50)
    expect(buildReallinkOverride(validForm({ threads: -3 }), current).nsb?.threads).toBe(50)
    expect(buildReallinkOverride(validForm({ threads: 1.5 }), current).nsb?.threads).toBe(50)
  })

  it('buildNSBOverride 裁剪 relink，buildReallinkOverride 归一化空 relinkHost', () => {
    // 旧配置 relink=true 但 host 为空：nsb/start 已裁剪 relink 字段，空 host 不会上行。
    const emptyHost = config({ relink: true, relinkHost: '   ' }).nsb
    const nsbOverride = buildNSBOverride(validInput(), emptyHost)
    expect('relink' in nsbOverride.nsb).toBe(false)
    expect('relinkHost' in nsbOverride.nsb).toBe(false)

    // reallink/start 仍携带 relinkHost 并归一化空域名为内置代号 auto。
    const reallinkOverride = buildReallinkOverride(validForm(), emptyHost)
    expect(reallinkOverride.nsb?.relinkHost).toBe(AUTO_RELINK_HOST)
    // 旧字面内置域名同样归一为 auto，不把域名原文继续写入配置。
    const legacyHost = config({ relink: true, relinkHost: DEFAULT_RELINK_HOST }).nsb
    expect(buildReallinkOverride(validForm(), legacyHost).nsb?.relinkHost).toBe(AUTO_RELINK_HOST)

    // 未启用时空域名保持原样（不写入默认，交由后端按“关闭”处理）。
    const offEmpty = config({ relink: false, relinkHost: '' }).nsb
    expect(buildReallinkOverride(validForm(), offEmpty).nsb?.relinkHost).toBe('')
  })
})

describe('nsb 表单校验', () => {
  it('三种输入模式分别要求文件内容/URL/混合文本或附加文件', () => {
    const fileEmpty = validateNSBForm(validForm({ inputMode: 'file', fileText: '' }))
    expect(fileEmpty.value).toBeNull()
    expect(fileEmpty.errors['nsb.file']).toContain('请选择')

    const urlEmpty = validateNSBForm(validForm({ inputMode: 'url', sourceURL: '' }))
    expect(urlEmpty.value).toBeNull()
    expect(urlEmpty.errors['nsb.sourceURL']).toContain('请填写')

    const mixedEmpty = validateNSBForm(
      validForm({ inputMode: 'mixed', mixed: '', fileText: '' }),
    )
    expect(mixedEmpty.value).toBeNull()
    expect(mixedEmpty.errors['nsb.mixed']).toContain('请填写')

    // 混合模式任一来源非空即可通过。
    expect(
      validateNSBForm(validForm({ inputMode: 'mixed', mixed: '', fileText: '1.1.1.1' })).value,
    ).not.toBeNull()
    expect(
      validateNSBForm(validForm({ inputMode: 'file', fileText: '1.1.1.1' })).value,
    ).not.toBeNull()
  })

  it('最终上送 nsb.mixed 文本按 UTF-8 字节数校验 8 MiB 上限', () => {
    const exactText = 'a'.repeat(NSB_UPLOAD_MAX_BYTES)
    // 恰好 8 MiB（mixed 手动文本）通过。
    const exact = validateNSBForm(validForm({ inputMode: 'mixed', mixed: exactText, fileText: '' }))
    expect(exact.value).not.toBeNull()
    expect(exact.errors['nsb.mixed']).toBeUndefined()

    // 超过 1 字节即拒绝，且首个错误键定位到 nsb.mixed。
    const over = validateNSBForm(
      validForm({ inputMode: 'mixed', mixed: 'a'.repeat(NSB_UPLOAD_MAX_BYTES + 1), fileText: '' }),
    )
    expect(over.value).toBeNull()
    expect(over.errors['nsb.mixed']).toContain('8 MiB')
    expect(over.firstErrorKey).toBe('nsb.mixed')

    // 手写文本与附加文件各自未超、合计（含换行）超限时拒绝。
    const half = NSB_UPLOAD_MAX_BYTES / 2
    const combined = validateNSBForm(
      validForm({ inputMode: 'mixed', mixed: 'a'.repeat(half), fileText: 'b'.repeat(half + 1) }),
    )
    expect(combined.value).toBeNull()
    expect(combined.errors['nsb.mixed']).toContain('8 MiB')

    // file 模式按文件内容计：恰好上限通过；+1 错误键落到可见的 nsb.file。
    expect(validateNSBForm(validForm({ inputMode: 'file', fileText: exactText })).value).not.toBeNull()
    const fileOver = validateNSBForm(
      validForm({ inputMode: 'file', fileText: 'a'.repeat(NSB_UPLOAD_MAX_BYTES + 1) }),
    )
    expect(fileOver.value).toBeNull()
    expect(fileOver.errors['nsb.file']).toContain('8 MiB')
    expect(fileOver.errors['nsb.mixed']).toBeUndefined()
    expect(fileOver.firstErrorKey).toBe('nsb.file')

    // file 模式“多文件合计恰好 8 MiB、join 换行 +1 字节”等价文本同样超限并落到 nsb.file。
    const joinedFiles = 'a'.repeat(4 * 1024 * 1024) + '\n' + 'b'.repeat(4 * 1024 * 1024)
    const fileJoined = validateNSBForm(validForm({ inputMode: 'file', fileText: joinedFiles }))
    expect(fileJoined.value).toBeNull()
    expect(fileJoined.errors['nsb.file']).toContain('8 MiB')
    expect(fileJoined.firstErrorKey).toBe('nsb.file')
  })

  it('数值边界：0/负数/小数/1e19 与空值均拒绝', () => {
    const cases: Array<Partial<NSBForm>> = [
      { threads: 0 },
      { threads: -1 },
      { threads: 1.5 },
      { threads: 1e19 },
      { fallbackPort: -1 },
      { fallbackPort: 65536 },
      { fallbackPort: 1e19 },
      { delay: -1 },
      { delay: 0.5 },
      { resultLimit: 0 },
      { resultLimit: 1e19 },
      { speedThreads: -1 },
      { speedThreads: null },
      { speedMinMB: -0.1 },
      { speedMinMB: null },
      { speedLimit: -1 },
    ]
    for (const part of cases) {
      expect(validateNSBForm(validForm(part)).value, JSON.stringify(part)).toBeNull()
    }
  })

  it('合法边界通过并收窄数值', () => {
    const result = validateNSBForm(
      validForm({ threads: 1, fallbackPort: 65535, delay: 0, resultLimit: 1, speedMinMB: 0, speedLimit: 0, speedThreads: 0 }),
    )
    expect(result.value).toMatchObject({
      threads: 1,
      fallbackPort: 65535,
      delay: 0,
      resultLimit: 1,
      speedMinMB: 0,
      speedLimit: 0,
      speedThreads: 0,
    })
    expect(result.firstErrorKey).toBeNull()
  })
})

describe('nsb 过滤、排序与目标', () => {
  it('IP 类型过滤按精确值匹配', () => {
    expect(ipTypeFilter(nsb({ ipType: 'IPv4' }), 'ipv4')).toBe(true)
    expect(ipTypeFilter(nsb({ ipType: 'IPv4' }), 'ipv6')).toBe(false)
    expect(ipTypeFilter(nsb({ ipType: 'IPv6' }), 'ipv6')).toBe(true)
    expect(ipTypeFilter(nsb({ ipType: '未知' }), 'all')).toBe(true)
    expect(ipTypeFilter(nsb({ ipType: '未知' }), 'ipv4')).toBe(false)
  })

  it('合格过滤优先 speedQualified，否则按阈值；空值视为未测速', () => {
    expect(nsbSpeedStatus('', undefined, 1)).toBe('untested')
    expect(nsbSpeedStatus('-', undefined, 1)).toBe('untested')
    expect(nsbSpeedStatus('未测速', undefined, 1)).toBe('untested')
    expect(nsbSpeedStatus('0.50MB/s', true, 1)).toBe('qualified')
    expect(nsbSpeedStatus('5.00MB/s', false, 1)).toBe('unqualified')
    expect(nsbSpeedStatus('5.00MB/s', undefined, 1)).toBe('qualified')
    expect(nsbSpeedStatus('0.50MB/s', undefined, 1)).toBe('unqualified')

    expect(qualifiedFilter(nsb({ speed: '0.50MB/s', speedQualified: true }), 'qualified', 1)).toBe(true)
    expect(qualifiedFilter(nsb({ speed: '5.00MB/s', speedQualified: false }), 'qualified', 1)).toBe(false)
    expect(qualifiedFilter(nsb({ speed: '' }), 'unqualified', 1)).toBe(false)
  })

  it('延迟升序、不可解析排最后并按 IP tiebreak', () => {
    const rows = [
      nsb({ ip: '2.2.2.2', latency: '80ms' }),
      nsb({ ip: '3.3.3.3', latency: 'bad' }),
      nsb({ ip: '1.1.1.1', latency: '10ms' }),
      nsb({ ip: '0.0.0.0', latency: '10ms' }),
    ]
    expect(sortNSBRows(rows).map((row) => row.ip)).toEqual(['0.0.0.0', '1.1.1.1', '2.2.2.2', '3.3.3.3'])
  })

  it('parseNSBPort 仅接受全串数字端口并落在 1–65535', () => {
    expect(parseNSBPort('443')).toBe(443)
    expect(parseNSBPort(' 8443 ')).toBe(8443)
    expect(parseNSBPort('1')).toBe(1)
    expect(parseNSBPort('65535')).toBe(65535)
    expect(parseNSBPort('443abc')).toBeNull()
    expect(parseNSBPort('443.5')).toBeNull()
    expect(parseNSBPort('')).toBeNull()
    expect(parseNSBPort(undefined)).toBeNull()
    expect(parseNSBPort('0')).toBeNull()
    expect(parseNSBPort('65536')).toBeNull()
    expect(parseNSBPort('99999')).toBeNull()
    expect(parseNSBPort('99999999999999999999')).toBeNull()
  })

  it('targetsFromRows 全部/继续、去重并跳过非法端口', () => {
    const rows = [
      nsb({ ip: '1.1.1.1', port: '443', speed: '' }),
      nsb({ ip: '1.1.1.1', port: '443', speed: '1.0MB/s' }),
      nsb({ ip: '2.2.2.2', port: '8443', speed: '9.0MB/s' }),
      nsb({ ip: '', port: '443' }),
      nsb({ ip: '3.3.3.3', port: '99999' }),
    ]
    expect(targetsFromRows(rows, 'all')).toEqual([
      { ip: '1.1.1.1', port: 443 },
      { ip: '2.2.2.2', port: 8443 },
    ])
    // 同一 ip:port 存在未测速行时仍会被继续测速选中（按首次出现判定）。
    expect(targetsFromRows(rows, 'continue')).toEqual([{ ip: '1.1.1.1', port: 443 }])

    const mixed = [nsb({ ip: '4.4.4.4', port: '443', speed: '' }), nsb({ ip: '5.5.5.5', port: '443', speed: '2.0MB/s' })]
    expect(targetsFromRows(mixed, 'continue')).toEqual([{ ip: '4.4.4.4', port: 443 }])
  })
})

describe('nsb 测速合并与列映射', () => {
  it('端口优先、同 IP 回退、last-wins 并按阈值重算合格', () => {
    const rows = [
      nsb({ ip: '1.1.1.1', port: '443' }),
      nsb({ ip: '1.1.1.1', port: '8443' }),
      nsb({ ip: '2.2.2.2', port: '443' }),
      nsb({ ip: '3.3.3.3', port: '443', speed: '2.00MB/s', speedQualified: true }),
    ]
    const speeds = [
      speed('1.1.1.1', 443, '1.00MB/s'),
      speed('1.1.1.1', 443, '5.00MB/s'),
      speed('1.1.1.1', 8443, '2.00MB/s'),
      speed('2.2.2.2', 9999, '0.10MB/s'),
    ]
    const merged = mergeNSBSpeed(rows, speeds, 1)
    expect(merged[0]).toMatchObject({ speed: '5.00MB/s', speedQualified: true })
    expect(merged[1]).toMatchObject({ speed: '2.00MB/s', speedQualified: true })
    // 同 IP 不同端口回退到该 IP 最新一条，并按阈值判为不合格。
    expect(merged[2]).toMatchObject({ speed: '0.10MB/s', speedQualified: false })
    // 无测速结果保留行自带字段。
    expect(merged[3]).toMatchObject({ speed: '2.00MB/s', speedQualified: true })
  })

  it('空测速结果保留未测速语义', () => {
    const merged = mergeNSBSpeed([nsb({ speed: '9.00MB/s', speedQualified: true })], [speed('1.1.1.1', 443, '')], 1)
    expect(merged[0].speed).toBe('')
    expect(merged[0].speedQualified).toBeUndefined()
    expect(nsbSpeedStatus(merged[0].speed, merged[0].speedQualified, 1)).toBe('untested')
  })

  it('精简/完整列映射与空值展示', () => {
    expect(nsbColumns(true)).toBe(NSB_COMPACT_COLUMNS)
    expect(nsbColumns(false)).toBe(NSB_FULL_COLUMNS)
    expect(NSB_COMPACT_COLUMNS).toHaveLength(14)
    expect(NSB_FULL_COLUMNS).toHaveLength(23)
    expect(NSB_FULL_COLUMNS.slice(0, 14)).toEqual(NSB_COMPACT_COLUMNS)
    expect(NSB_FULL_COLUMNS.map((column) => column.key)).toContain('visitScheme')
    expect(cellText('')).toBe('-')
    expect(cellText('  ')).toBe('-')
    expect(cellText('HKG')).toBe('HKG')
  })

  it('行 key 唯一：重复 ip:port 追加序号', () => {
    const rows = withNSBRowKeys([nsb(), nsb(), nsb({ ip: '2.2.2.2' })])
    expect(rows.map((row) => row.key)).toEqual(['1.1.1.1:443', '1.1.1.1:443#1', '2.2.2.2:443'])
  })

  it('normalizeRelinkConfig 在启用时把空/旧字面内置域名归一为 auto', () => {
    const empty = { relink: true, relinkHost: '   ' }
    expect(normalizeRelinkConfig(empty)).toEqual({
      relink: true,
      relinkHost: AUTO_RELINK_HOST,
    })
    const legacy = { relink: true, relinkHost: ` ${DEFAULT_RELINK_HOST} ` }
    expect(normalizeRelinkConfig(legacy)).toEqual({
      relink: true,
      relinkHost: AUTO_RELINK_HOST,
    })
    // 已是规范 auto 时不重建对象；未启用或自定义域名保持原引用。
    const canonical = { relink: true, relinkHost: AUTO_RELINK_HOST }
    expect(normalizeRelinkConfig(canonical)).toBe(canonical)
    const off = { relink: false, relinkHost: '' }
    expect(normalizeRelinkConfig(off)).toBe(off)
    const custom = { relink: true, relinkHost: 'probe.custom' }
    expect(normalizeRelinkConfig(custom)).toBe(custom)
  })
})
