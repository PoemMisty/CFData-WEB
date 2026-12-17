import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type {
  CSVCompletePayload,
  CSVHeaderPayload,
  NSBResult,
  RemoteResultPayload,
  ScanResult,
  SpeedURLStatusPayload,
  TestResult,
} from '../lib/ws/protocol'
import { useResultsStore } from './results'

/** 构造扫描结果。 */
function scan(ip: string): ScanResult {
  return { ip, port: 443, dc: '', dcCountry: '', region: '', city: '', latencyStr: '' }
}

/** 构造测速结果。 */
function test(ip: string, port = 443): TestResult {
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
    speed: '',
  }
}

/** 构造非标结果。 */
function nsb(ip: string): NSBResult {
  return { ip, port: '443' }
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('results store', () => {
  it('按命名空间独立追加结果', () => {
    const store = useResultsStore()
    store.append('officialScan', scan('1.1.1.1'))
    store.append('officialTest', test('2.2.2.2'))
    store.append('nsb', nsb('3.3.3.3'))
    store.append('compact', scan('4.4.4.4'))
    store.append('reallink', nsb('5.5.5.5'))
    store.append('officialSpeed', test('6.6.6.6'))

    expect(store.officialScan).toHaveLength(1)
    expect(store.officialTest).toHaveLength(1)
    expect(store.nsb).toHaveLength(1)
    expect(store.compact).toHaveLength(1)
    expect(store.reallink).toHaveLength(1)
    expect(store.officialSpeed).toHaveLength(1)
  })

  it('超出上限丢弃最旧元素', () => {
    const store = useResultsStore()
    store.setLimit('nsb', 2)
    store.append('nsb', nsb('a'))
    store.append('nsb', nsb('b'))
    store.append('nsb', nsb('c'))
    expect(store.nsb.map((item) => item.ip)).toEqual(['b', 'c'])
  })

  it('clear 可清空单个命名空间或全部', () => {
    const store = useResultsStore()
    store.append('officialScan', scan('1'))
    store.append('nsb', nsb('2'))

    store.clear('nsb')
    expect(store.nsb).toHaveLength(0)
    expect(store.officialScan).toHaveLength(1)

    store.clear()
    expect(store.officialScan).toHaveLength(0)
  })

  it('清空结果时同步重置对应排序优先级', () => {
    const store = useResultsStore()
    store.setSortPriorities('official', ['speed'])
    store.setSortPriorities('nsb', ['latency'])

    // 清官方扫描应仅重置官方优先级，非标保持不变。
    store.clear('officialScan')
    expect(store.officialSortPriorities).toEqual([])
    expect(store.nsbSortPriorities).toEqual(['latency'])

    // 清非标仅重置非标。
    store.setSortPriorities('official', ['loss'])
    store.clear('nsb')
    expect(store.nsbSortPriorities).toEqual([])
    expect(store.officialSortPriorities).toEqual(['loss'])

    // 全量清空两者都重置。
    store.setSortPriorities('nsb', ['speed'])
    store.clear()
    expect(store.officialSortPriorities).toEqual([])
    expect(store.nsbSortPriorities).toEqual([])
  })

  it('记录实际扫描方式并按命名空间/全部清空', () => {
    const store = useResultsStore()
    store.setOfficialScanMode('httping')
    store.setOfficialTestMode('httping')
    expect(store.officialScanMode).toBe('httping')
    expect(store.officialTestMode).toBe('httping')

    store.clear('officialScan')
    expect(store.officialScanMode).toBeNull()
    expect(store.officialTestMode).toBe('httping')

    store.clear()
    expect(store.officialTestMode).toBeNull()
  })

  it('清空非标命名空间时同步丢弃后端 CSV 状态', () => {
    const store = useResultsStore()
    store.setCsvHeader({ headers: ['ip'], rows: [], file: 'a.csv' })
    store.setCsv({
      headers: ['ip'],
      rows: [['1.1.1.1']],
      file: 'a.csv',
      status: 'success',
      message: '完成',
      qualifiedCount: 1,
    })

    store.clear('nsb')
    expect(store.lastCsvHeader).toBeNull()
    expect(store.lastCsv).toBeNull()
  })

  it('官方 CSV 在清空非标/官方测试时保留、清空官方扫描时丢弃', () => {
    const store = useResultsStore()
    store.setCsvHeader({ headers: ['ip'], rows: [], file: 'a-official.csv' })
    store.setCsv({
      headers: ['ip'],
      rows: [['1.1.1.1']],
      file: 'a-official.csv',
      status: 'success',
      message: '完成',
      qualifiedCount: 1,
    })

    store.clear('nsb')
    expect(store.lastCsvHeader?.file).toBe('a-official.csv')
    expect(store.lastCsv?.file).toBe('a-official.csv')

    // M19：清空详细测试不再清官方 CSV，避免测试刚开始时面板与磁盘短暂不一致。
    store.clear('officialTest')
    expect(store.lastCsvHeader?.file).toBe('a-official.csv')
    expect(store.lastCsv?.file).toBe('a-official.csv')

    store.clear('officialScan')
    expect(store.lastCsvHeader).toBeNull()
    expect(store.lastCsv).toBeNull()
  })

  it('识别 -scan.csv/-test.csv 为官方并仅清官方模式', () => {
    const store = useResultsStore()
    for (const file of ['a-scan.csv', 'A-TEST.CSV']) {
      store.setCsvHeader({ headers: ['ip'], rows: [], file })
      store.setCsv({
        headers: ['ip'],
        rows: [['1.1.1.1']],
        file,
        status: 'success',
        message: '完成',
        qualifiedCount: 1,
      })

      store.clear('nsb')
      expect(store.lastCsvHeader?.file).toBe(file)
      expect(store.lastCsv?.file).toBe(file)

      store.clear('officialScan')
      expect(store.lastCsvHeader).toBeNull()
      expect(store.lastCsv).toBeNull()
    }
  })

  it('非标 CSV 在清空官方扫描时保留、清空非标时丢弃', () => {
    const store = useResultsStore()
    store.setCsvHeader({ headers: ['ip'], rows: [], file: 'a-nsb.csv' })
    store.setCsv({
      headers: ['ip'],
      rows: [['1.1.1.1']],
      file: 'a-nsb.csv',
      status: 'success',
      message: '完成',
      qualifiedCount: 1,
    })

    store.clear('officialScan')
    expect(store.lastCsvHeader?.file).toBe('a-nsb.csv')
    expect(store.lastCsv?.file).toBe('a-nsb.csv')

    store.clear('nsb')
    expect(store.lastCsvHeader).toBeNull()
    expect(store.lastCsv).toBeNull()
  })

  it('clearResultRows 仅清对应页结果行，保留扫描/精简、排序与 CSV 元数据', () => {
    const store = useResultsStore()
    store.append('officialScan', scan('1.1.1.1'))
    store.append('officialTest', test('2.2.2.2'))
    store.append('compact', scan('9.9.9.9'))
    store.append('officialSpeed', test('2.2.2.2'))
    store.append('nsb', nsb('3.3.3.3'))
    store.append('nsbSpeed', test('3.3.3.3'))
    store.append('reallink', nsb('4.4.4.4'))
    store.setOfficialScanMode('httping')
    store.setOfficialTestMode('httping')
    store.setSortPriorities('official', ['speed'])
    store.setSortPriorities('nsb', ['latency'])
    store.setCsvHeader({ headers: ['ip'], rows: [], file: 'a-test.csv' })
    store.setCsv({
      headers: ['ip'],
      rows: [['1.1.1.1']],
      file: 'a-test.csv',
      status: 'success',
      message: '完成',
      qualifiedCount: 1,
    })

    store.clearResultRows('official')

    expect(store.officialTest).toEqual([])
    expect(store.officialSpeed).toEqual([])
    expect(store.officialScan).toHaveLength(1)
    expect(store.compact).toHaveLength(1)
    expect(store.nsb).toHaveLength(1)
    expect(store.nsbSpeed).toHaveLength(1)
    expect(store.reallink).toHaveLength(1)
    expect(store.officialSortPriorities).toEqual(['speed'])
    expect(store.officialScanMode).toBe('httping')
    expect(store.officialTestMode).toBe('httping')
    expect(store.lastCsvHeader?.file).toBe('a-test.csv')
    expect(store.lastCsv?.file).toBe('a-test.csv')

    store.append('officialTest', test('5.5.5.5'))
    store.clearResultRows('nsb')

    expect(store.nsb).toEqual([])
    expect(store.nsbSpeed).toEqual([])
    expect(store.reallink).toEqual([])
    expect(store.officialScan).toHaveLength(1)
    expect(store.officialTest).toHaveLength(1)
    expect(store.compact).toHaveLength(1)
    expect(store.nsbSortPriorities).toEqual(['latency'])
    expect(store.lastCsvHeader?.file).toBe('a-test.csv')
    expect(store.lastCsv?.file).toBe('a-test.csv')
  })

  it('记录测速地址、远程上传与 CSV 辅助状态', () => {
    const store = useResultsStore()
    const urlStatus: SpeedURLStatusPayload = {
      ready: true,
      urls: [{ url: 'https://example.com', label: '自定义', available: true, tested: true }],
    }
    const remote: RemoteResultPayload = { target: 'github', success: true, message: 'ok' }
    const header: CSVHeaderPayload = { headers: ['ip'], rows: [], file: 'a.csv' }
    const csv: CSVCompletePayload = {
      headers: ['ip'],
      rows: [['1.1.1.1']],
      file: 'a.csv',
      status: 'success',
      message: '完成',
      qualifiedCount: 1,
    }

    store.setSpeedUrl(urlStatus)
    store.setRemote(remote)
    store.setCsvHeader(header)
    store.setCsv(csv)

    expect(store.speedUrl).toEqual(urlStatus)
    expect(store.lastRemote).toEqual(remote)
    expect(store.lastCsvHeader).toEqual(header)
    expect(store.lastCsv).toEqual(csv)

    store.clear()
    expect(store.speedUrl).toBeNull()
    expect(store.lastRemote).toBeNull()
    expect(store.lastCsvHeader).toBeNull()
    expect(store.lastCsv).toBeNull()
  })

  it('speed 结果按目标归属分桶，官方与非标互不清空', () => {
    const store = useResultsStore()
    store.append('officialTest', test('1.1.1.1', 443))
    store.append('nsb', { ip: '2.2.2.2', port: '8443' })

    expect(store.appendSpeed(test('1.1.1.1', 443))).toBe('official')
    expect(store.appendSpeed(test('2.2.2.2', 8443))).toBe('nsb')
    expect(store.speedFor('official')).toHaveLength(1)
    expect(store.speedFor('nsb')).toHaveLength(1)

    store.clearSpeed('nsb')
    expect(store.speedFor('nsb')).toHaveLength(0)
    expect(store.speedFor('official')).toHaveLength(1)

    store.clearSpeed('official')
    expect(store.speedFor('official')).toHaveLength(0)
  })

  it('replaceNsbWithReallink 用保留项替换非标并在匹配时清空 reallink', () => {
    const store = useResultsStore()
    store.append('nsb', nsb('old'))
    store.append('reallink', nsb('kept-1'))
    store.append('reallink', nsb('kept-2'))

    expect(store.replaceNsbWithReallink(2)).toBe(true)

    expect(store.nsb.map((item) => item.ip)).toEqual(['kept-1', 'kept-2'])
    expect(store.reallink).toHaveLength(0)
  })

  it('replaceNsbWithReallink 在 expected 不符时返回 false 且不改变任何集合', () => {
    const store = useResultsStore()
    store.append('nsb', nsb('old'))
    store.append('reallink', nsb('kept'))

    // 已收 1 条但快照声称 2 条：断线漏收，保留原表不做整体覆盖。
    expect(store.replaceNsbWithReallink(2)).toBe(false)

    expect(store.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(store.reallink.map((item) => item.ip)).toEqual(['kept'])
  })

  it('replaceNsbWithReallink 匹配时按非标上限裁剪再清空 reallink', () => {
    const store = useResultsStore()
    store.setLimit('nsb', 2)
    store.append('nsb', nsb('old'))
    store.append('reallink', nsb('kept-1'))
    store.append('reallink', nsb('kept-2'))
    store.append('reallink', nsb('kept-3'))

    expect(store.replaceNsbWithReallink(3)).toBe(true)

    expect(store.nsb.map((item) => item.ip)).toEqual(['kept-2', 'kept-3'])
    expect(store.reallink).toHaveLength(0)
  })

  it('replaceNsbWithReallink 对超上限的 expected 取 Math.min 避免假阴性', () => {
    const store = useResultsStore()
    store.setLimit('reallink', 2)
    store.append('reallink', nsb('kept-1'))
    store.append('reallink', nsb('kept-2'))
    // 超出上限后 append 裁剪为最新两条；后端 resultCount 仍可能大于 5000/自定义上限。
    store.append('reallink', nsb('kept-3'))
    expect(store.reallink.map((item) => item.ip)).toEqual(['kept-2', 'kept-3'])

    // expected=5 大于上限 2：比较值应取 2，已收恰好 2 条即替换成功。
    expect(store.replaceNsbWithReallink(5)).toBe(true)

    expect(store.nsb.map((item) => item.ip)).toEqual(['kept-2', 'kept-3'])
    expect(store.reallink).toHaveLength(0)
  })

  it('replaceNsbWithReallink 无 expected 时兼容旧调用（不做完整性校验）', () => {
    const store = useResultsStore()
    store.append('nsb', nsb('old'))

    expect(store.replaceNsbWithReallink()).toBe(true)

    expect(store.nsb).toHaveLength(0)
    expect(store.reallink).toHaveLength(0)
  })

  it('同一 ip:port 双命中以 speedOwner 优先，未命中回退发起页', () => {
    const store = useResultsStore()
    store.append('officialTest', test('9.9.9.9', 443))
    store.append('nsb', { ip: '9.9.9.9', port: '443' })

    store.setSpeedOwner('nsb')
    expect(store.appendSpeed(test('9.9.9.9', 443))).toBe('nsb')
    store.setSpeedOwner('official')
    expect(store.appendSpeed(test('9.9.9.9', 443))).toBe('official')

    // 目标不在任一结果集：回退到最近发起页；无记录时默认官方。
    store.setSpeedOwner('nsb')
    expect(store.appendSpeed(test('7.7.7.7', 443))).toBe('nsb')
    store.setSpeedOwner(null)
    expect(store.appendSpeed(test('8.8.8.8', 443))).toBe('official')
  })

  it('restoreOfficial 整体替换扫描/测试、清空官方测速并记录模式', () => {
    const store = useResultsStore()
    store.append('officialScan', scan('old-scan'))
    store.append('officialTest', test('old-test'))
    store.append('officialSpeed', test('old-speed'))
    store.append('compact', scan('old-compact'))
    store.append('nsb', nsb('keep-nsb'))
    store.append('nsbSpeed', test('keep-nsb-speed'))
    store.append('reallink', nsb('keep-reallink'))
    store.setCsv({
      headers: ['IP地址'],
      rows: [['1.1.1.1']],
      file: 'old-official.csv',
      status: 'success',
      message: '',
      qualifiedCount: 1,
    })

    store.restoreOfficial({
      scans: [scan('1.1.1.1')],
      tests: [test('2.2.2.2')],
      scanMode: 'httping',
      testMode: 'tcping',
    })

    expect(store.officialScan.map((item) => item.ip)).toEqual(['1.1.1.1'])
    expect(store.officialTest.map((item) => item.ip)).toEqual(['2.2.2.2'])
    expect(store.officialSpeed).toHaveLength(0)
    expect(store.compact).toHaveLength(0)
    expect(store.officialScanMode).toBe('httping')
    expect(store.officialTestMode).toBe('tcping')
    // 官方恢复不应影响非标集合。
    expect(store.nsb.map((item) => item.ip)).toEqual(['keep-nsb'])
    expect(store.nsbSpeed.map((item) => item.ip)).toEqual(['keep-nsb-speed'])
    expect(store.reallink.map((item) => item.ip)).toEqual(['keep-reallink'])
    // 属于官方的最近 CSV 被清空，避免结果表已替换却仍展示旧 CSV。
    expect(store.lastCsv).toBeNull()
  })

  it('restoreOfficial 在模式缺失时置空模式记录', () => {
    const store = useResultsStore()
    store.setOfficialScanMode('httping')
    store.setOfficialTestMode('httping')

    store.restoreOfficial({ scans: [], tests: [] })

    expect(store.officialScanMode).toBeNull()
    expect(store.officialTestMode).toBeNull()
  })

  it('restoreNSB 整体替换非标并清空测速与复验残留', () => {
    const store = useResultsStore()
    store.append('nsb', nsb('old'))
    store.append('nsbSpeed', test('old-speed'))
    store.append('reallink', nsb('old-reallink'))
    // 官方集合不应被非标恢复影响。
    store.append('officialScan', scan('keep'))
    store.append('officialSpeed', test('keep-official-speed'))
    store.setCsv({
      headers: ['IP地址'],
      rows: [['9.9.9.9']],
      file: 'old-nsb.csv',
      status: 'success',
      message: '',
      qualifiedCount: 1,
    })

    store.restoreNSB({ results: [nsb('9.9.9.9')] })

    expect(store.nsb.map((item) => item.ip)).toEqual(['9.9.9.9'])
    expect(store.nsbSpeed).toHaveLength(0)
    expect(store.reallink).toHaveLength(0)
    expect(store.officialScan.map((item) => item.ip)).toEqual(['keep'])
    expect(store.officialSpeed.map((item) => item.ip)).toEqual(['keep-official-speed'])
    // 属于非标的最近 CSV 被清空。
    expect(store.lastCsv).toBeNull()
  })
})
