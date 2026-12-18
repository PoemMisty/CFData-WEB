import { describe, expect, it } from 'vitest'
import type { ConfigFile } from './ws/protocol'
import { validateConfig } from './configValidation'
import { NSB_UPLOAD_MAX_BYTES } from './nsbFile'

/** 与 `internal/config/defaults.go` 一致的合法配置工厂。 */
function validConfig(): ConfigFile {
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
      relinkHost: 'auto',
      resultLimit: 1000,
      speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
    },
    compact: { enabled: false },
    runtime: { debug: 'false', progress: true, noColor: false, skipGeo: false },
    output: {
      export: {
        file: 'cfdata-results',
        format: 'txt',
        fields: 'compact',
        custom: '',
        ipType: 'all',
        qualified: 'all',
        v6Bracket: true,
        separator: '-',
        startRow: 1,
        endRow: 20,
        latencyMax: null,
        lossMax: null,
        speedMin: null,
      },
      github: {
        enabled: false,
        repo: '',
        branch: 'main',
        path: '',
        message: 'update cfdata results',
        token: '',
        tokenFile: '',
        upload: '',
      },
      edgeTunnel: { enabled: false, host: '', password: '', mode: 'overwrite' },
    },
    network: { dns: '223.5.5.5,8.8.8.8', dnsForced: false, proxy: '' },
  }
}

/** 深拷贝合法配置，避免用例间污染。 */
function clone(): ConfigFile {
  return JSON.parse(JSON.stringify(validConfig())) as ConfigFile
}

describe('validateConfig', () => {
  it('默认配置通过校验', () => {
    const result = validateConfig(validConfig())
    expect(result.errors).toEqual({})
    expect(result.firstErrorKey).toBeNull()
  })

  it('接受官方 13 端口、endRow=0、空枚举', () => {
    const config = clone()
    config.official.port = 443
    config.nsb.fallbackPort = 65535
    config.output.export.endRow = 0
    config.output.export.format = ''
    config.output.export.ipType = ''
    config.output.export.qualified = ''
    config.output.export.latencyMax = 0
    config.output.export.lossMax = 100
    config.output.export.speedMin = 0
    config.output.edgeTunnel.mode = ''
    config.runtime.debug = ''
    // nsb.mixed 恰好 8 MiB 视为合法（后端按字节数，超限仅 +1）。
    config.nsb.mixed = 'a'.repeat(NSB_UPLOAD_MAX_BYTES)
    expect(validateConfig(config).errors).toEqual({})
  })

  const cases: Array<[string, (config: ConfigFile) => void, string]> = [
    ['schema 非 2', (c) => (c.schema = 1), 'schema'],
    ['mode 非法', (c) => (c.mode = 'web'), 'mode'],
    ['scan.mode 非法', (c) => (c.scan.mode = 'udp'), 'scan.mode'],
    ['official.ipType 非法', (c) => (c.official.ipType = 5), 'official.ipType'],
    ['official.threads 为 0', (c) => (c.official.threads = 0), 'official.threads'],
    ['official.threads 为小数', (c) => (c.official.threads = 1.5), 'official.threads'],
    ['official.port 为 0', (c) => (c.official.port = 0), 'official.port'],
    ['official.port 超上界', (c) => (c.official.port = 65536), 'official.port'],
    ['official.port 非官方端口', (c) => (c.official.port = 8444), 'official.port'],
    ['official.delay 为负', (c) => (c.official.delay = -1), 'official.delay'],
    ['official.speed.threads 为负', (c) => (c.official.speed.threads = -1), 'official.speed.threads'],
    ['official.speed.minMB 为负', (c) => (c.official.speed.minMB = -0.1), 'official.speed.minMB'],
    ['official.speed.limit 为负', (c) => (c.official.speed.limit = -1), 'official.speed.limit'],
    ['nsb.mixed 超 8 MiB', (c) => (c.nsb.mixed = 'a'.repeat(NSB_UPLOAD_MAX_BYTES + 1)), 'nsb.mixed'],
    ['nsb.threads 为 0', (c) => (c.nsb.threads = 0), 'nsb.threads'],
    ['nsb.fallbackPort 为负', (c) => (c.nsb.fallbackPort = -1), 'nsb.fallbackPort'],
    ['nsb.fallbackPort 超上界', (c) => (c.nsb.fallbackPort = 65536), 'nsb.fallbackPort'],
    ['nsb.delay 为负', (c) => (c.nsb.delay = -1), 'nsb.delay'],
    ['nsb.resultLimit 为 0', (c) => (c.nsb.resultLimit = 0), 'nsb.resultLimit'],
    ['nsb.speed.threads 为负', (c) => (c.nsb.speed.threads = -1), 'nsb.speed.threads'],
    ['nsb.speed.minMB 为负', (c) => (c.nsb.speed.minMB = -0.1), 'nsb.speed.minMB'],
    ['nsb.speed.limit 为负', (c) => (c.nsb.speed.limit = -1), 'nsb.speed.limit'],
    ['runtime.debug 非法', (c) => (c.runtime.debug = 'verbose'), 'runtime.debug'],
    ['export.format 非法', (c) => (c.output.export.format = 'xml'), 'output.export.format'],
    ['export.ipType 非法', (c) => (c.output.export.ipType = 'ipv5'), 'output.export.ipType'],
    ['export.qualified 非法', (c) => (c.output.export.qualified = 'ok'), 'output.export.qualified'],
    ['startRow 为 0', (c) => (c.output.export.startRow = 0), 'output.export.startRow'],
    ['endRow 为负', (c) => (c.output.export.endRow = -1), 'output.export.endRow'],
    ['latencyMax 为负', (c) => (c.output.export.latencyMax = -1), 'output.export.latencyMax'],
    ['latencyMax 非整数', (c) => (c.output.export.latencyMax = 1.5), 'output.export.latencyMax'],
    ['lossMax 为负', (c) => (c.output.export.lossMax = -1), 'output.export.lossMax'],
    ['lossMax 超上界', (c) => (c.output.export.lossMax = 100.5), 'output.export.lossMax'],
    ['speedMin 为负', (c) => (c.output.export.speedMin = -0.1), 'output.export.speedMin'],
    [
      'endRow 小于 startRow',
      (c) => {
        c.output.export.startRow = 20
        c.output.export.endRow = 10
      },
      'output.export.endRow',
    ],
    ['edgeTunnel.mode 非法', (c) => (c.output.edgeTunnel.mode = 'merge'), 'output.edgeTunnel.mode'],
  ]

  it.each(cases)('%s', (_name, mutate, expectedKey) => {
    const config = clone()
    mutate(config)
    const result = validateConfig(config)
    expect(result.errors[expectedKey]).toBeTruthy()
    expect(result.firstErrorKey).toBe(expectedKey)
  })

  it('空数字（null）视为非法，不按 0 处理', () => {
    const config = clone()
    // 模拟 NumberField 清空后写入的 null。
    ;(config.official.port as unknown) = null
    const result = validateConfig(config)
    expect(result.errors['official.port']).toBeTruthy()
  })

  it('数值筛选键缺失（undefined）视为关闭，不误判为非法', () => {
    const config = clone()
    const exportConfig = config.output.export as unknown as Record<string, unknown>
    delete exportConfig.latencyMax
    delete exportConfig.lossMax
    delete exportConfig.speedMin
    expect(validateConfig(config).errors).toEqual({})
  })

  it('多个错误时 firstErrorKey 按固定顺序稳定', () => {
    const config = clone()
    config.output.export.startRow = 0
    config.official.port = 0
    config.mode = 'bad'
    expect(validateConfig(config).firstErrorKey).toBe('mode')
  })
})
