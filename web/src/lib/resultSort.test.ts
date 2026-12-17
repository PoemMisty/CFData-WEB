import { describe, expect, it } from 'vitest'
import {
  compareSortFields,
  normalizeSortPriorities,
  nsbSortFields,
  sortNSBResultsByPriorities,
  sortTestResultsByPriorities,
  testSortFields,
} from './resultSort'
import type { NSBResult, TestResult } from './ws/protocol'

/** 构造官方测试行。 */
function test(part: Partial<TestResult>): TestResult {
  return {
    ip: '1.1.1.1',
    port: 443,
    dc: '',
    dcCountry: '',
    region: '',
    city: '',
    minLatency: '10ms',
    maxLatency: '20ms',
    avgLatency: '15ms',
    lossRate: 0,
    speed: '',
    ...part,
  }
}

/** 构造非标结果行。 */
function nsb(part: Partial<NSBResult>): NSBResult {
  return {
    ip: '1.1.1.1',
    port: '443',
    lossRate: '0%',
    latency: '10ms',
    speed: '',
    ...part,
  }
}

describe('normalizeSortPriorities', () => {
  it('过滤非法值并按首次出现去重', () => {
    expect(normalizeSortPriorities(['speed', 'loss', 'speed', 'bad', 'latency', 'loss'])).toEqual([
      'speed',
      'loss',
      'latency',
    ])
  })
})

describe('sortTestResultsByPriorities', () => {
  it('丢包率升序，等值保持原始顺序', () => {
    const rows = [
      test({ ip: 'a', lossRate: 0.2 }),
      test({ ip: 'b', lossRate: 0 }),
      test({ ip: 'c', lossRate: 0.2 }),
    ]
    expect(sortTestResultsByPriorities(rows, ['loss']).map((row) => row.ip)).toEqual(['b', 'a', 'c'])
  })

  it('官方延迟按 [min,max,avg] 逐分量升序', () => {
    const rows = [
      test({ ip: 'slow', minLatency: '30ms', maxLatency: '40ms', avgLatency: '35ms' }),
      test({ ip: 'fast', minLatency: '10ms', maxLatency: '90ms', avgLatency: '50ms' }),
    ]
    expect(sortTestResultsByPriorities(rows, ['latency']).map((row) => row.ip)).toEqual([
      'fast',
      'slow',
    ])
  })

  it('网速降序，未测速排在测速失败之前', () => {
    const rows = [
      test({ ip: 'failed', speed: 'N/A' }),
      test({ ip: 'untested', speed: '未测速' }),
      test({ ip: 'slow', speed: '5.00MB/s' }),
      test({ ip: 'fast', speed: '20.00MB/s' }),
    ]
    expect(sortTestResultsByPriorities(rows, ['speed']).map((row) => row.ip)).toEqual([
      'fast',
      'slow',
      'untested',
      'failed',
    ])
  })

  it('多级优先级按顺序生效', () => {
    const rows = [
      test({ ip: 'a', lossRate: 0.1, speed: '5.00MB/s' }),
      test({ ip: 'b', lossRate: 0, speed: '5.00MB/s' }),
      test({ ip: 'c', lossRate: 0, speed: '10.00MB/s' }),
    ]
    expect(sortTestResultsByPriorities(rows, ['loss', 'speed']).map((row) => row.ip)).toEqual([
      'c',
      'b',
      'a',
    ])
  })
})

describe('sortNSBResultsByPriorities', () => {
  it('按丢包/延迟/网速组合排序', () => {
    const rows = [
      nsb({ ip: 'a', lossRate: '10%', latency: '5ms' }),
      nsb({ ip: 'b', lossRate: '0%', latency: '30ms' }),
      nsb({ ip: 'c', lossRate: '0%', latency: '20ms' }),
    ]
    expect(sortNSBResultsByPriorities(rows, ['loss', 'latency']).map((row) => row.ip)).toEqual([
      'c',
      'b',
      'a',
    ])
  })

  it('缺少字段排到末尾', () => {
    const rows = [nsb({ ip: 'missing', latency: '' }), nsb({ ip: 'ok', latency: '10ms' })]
    expect(sortNSBResultsByPriorities(rows, ['latency']).map((row) => row.ip)).toEqual([
      'ok',
      'missing',
    ])
  })
})

describe('compareSortFields', () => {
  it('空优先级视为相等', () => {
    expect(compareSortFields(testSortFields(test({})), testSortFields(test({})), [])).toBe(0)
  })

  it('非标字段标准化', () => {
    expect(nsbSortFields(nsb({}))).toEqual({ lossRate: '0%', latency: '10ms', speed: '' })
  })
})
