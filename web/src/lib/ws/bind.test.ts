import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { WsClient } from './client'
import { FakeWebSocket } from './testing'
import { bindRealtime, type RealtimeNotifyTone } from './bind'
import { useLogsStore } from '../../stores/logs'
import { useTaskStore } from '../../stores/task'
import { useConfigStore } from '../../stores/config'
import { useResultsStore } from '../../stores/results'
import { useProgressStore } from '../../stores/progress'
import { useProxyCountryStore } from '../../stores/proxyCountry'
import type { ConfigFile, NSBResult, ScanResult, TaskSnapshot, TestResult } from './protocol'

/** 构造任务快照。 */
function snapshot(overrides: Partial<TaskSnapshot> = {}): TaskSnapshot {
  return {
    label: '官方扫描',
    mode: 'official',
    phase: '',
    message: '',
    current: 0,
    total: 0,
    percent: 0,
    resultCount: 0,
    speedCount: 0,
    scanTotal: 0,
    scanSuccess: 0,
    scanFailed: 0,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: 0,
    running: true,
    startedAt: 't',
    updatedAt: '',
    ...overrides,
  }
}

/** 构造扫描结果。 */
function scan(ip: string): ScanResult {
  return { ip, port: 443, dc: '', dcCountry: '', region: '', city: '', latencyStr: '' }
}

/** 构造测速结果。 */
function speedResult(ip: string, port = 443): TestResult {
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

/** 建立客户端、真实 store 与绑定；notify 可选注入用于观察链路复验结束提示。 */
function setup(notify?: (message: string, tone: RealtimeNotifyTone) => void) {
  const client = new WsClient({
    url: 'ws://test/ws',
    factory: (url) => new FakeWebSocket(url).asWebSocket(),
    reconnect: { enabled: false },
  })
  client.connect()
  const socket = FakeWebSocket.latest()
  socket.emitOpen()

  const logs = useLogsStore()
  const task = useTaskStore()
  const config = useConfigStore()
  const results = useResultsStore()
  const progress = useProgressStore()
  const proxyCountry = useProxyCountryStore()
  const off = bindRealtime(client, {
    logs,
    task,
    config,
    proxyCountry,
    results,
    reallinkProgress: progress,
    ...(notify ? { notify } : {}),
  })
  return { client, socket, logs, task, config, results, progress, proxyCountry, off }
}

beforeEach(() => {
  setActivePinia(createPinia())
  FakeWebSocket.reset()
})

describe('bindRealtime', () => {
  it('路由日志、任务、配置与快照事件', () => {
    const { client, socket, logs, task, config, off } = setup()

    socket.emitMessage({ v: 2, type: 'system/log', data: { time: 't', level: 'info', message: 'hello' } })
    socket.emitMessage({ v: 2, type: 'system/error', data: { message: '失败' } })
    socket.emitMessage({ v: 2, type: 'official/progress', data: { snapshot: snapshot({ percent: 20 }) } })
    socket.emitMessage({ v: 2, type: 'config/data', data: { config: { schema: 2 } as ConfigFile } })
    socket.emitMessage({ v: 2, type: 'task/snapshot', data: { snapshot: snapshot({ percent: 55 }) } })
    socket.emitMessage({ v: 2, type: 'task/background', data: { snapshot: null } })
    socket.emitMessage({
      v: 2,
      type: 'task/ended',
      data: { outcome: 'complete', snapshot: snapshot({ running: false, percent: 55 }) },
    })

    expect(logs.entries).toHaveLength(2)
    expect(logs.entries[1].level).toBe('error')
    expect(task.current?.percent).toBe(55)
    expect(task.lastEnded?.outcome).toBe('complete')
    expect(task.background).toBeNull()
    expect(config.config?.schema).toBe(2)

    off()
    socket.emitMessage({ v: 2, type: 'system/log', data: { time: 't', level: 'info', message: 'more' } })
    expect(logs.entries).toHaveLength(2)
    client.dispose()
  })

  it('system/proxy_country 主动下发结果写入 region store', () => {
    const { client, socket, proxyCountry, off } = setup()

    socket.emitMessage({
      v: 2,
      type: 'system/proxy_country',
      data: { cfCountry: 'HK', proxyWarning: true, geoCheckOK: true },
    })
    expect(proxyCountry.last).toEqual({ cfCountry: 'HK', proxyWarning: true, geoCheckOK: true })

    off()
    client.dispose()
  })

  it('system/log 与 system/error 入日志前脱敏代理 userinfo（含密码含 @）', () => {
    const { client, socket, logs, off } = setup()

    socket.emitMessage({
      v: 2,
      type: 'system/log',
      data: { time: 't', level: 'info', message: '连接 socks5://user:p@ss@host:1080' },
    })
    socket.emitMessage({
      v: 2,
      type: 'system/error',
      data: { message: '失败 socks5://user:p@ss@host:1080' },
    })

    expect(logs.entries[0].message).toBe('连接 socks5://****@host:1080')
    expect(logs.entries[1].message).toBe('失败 socks5://****@host:1080')
    expect(JSON.stringify(logs.entries)).not.toContain('p@ss')

    off()
    client.dispose()
  })

  it('system/log 的 scope 与 message 均脱敏，且 scope 非字符串时原样透传', () => {
    const { client, socket, logs, off } = setup()

    socket.emitMessage({
      v: 2,
      type: 'system/log',
      data: {
        time: 't',
        level: 'info',
        scope: 'socks5://user:p@ss@host:1080',
        message: '连接 socks5://user:p@ss@host:1080',
      },
    })
    // scope 缺省时不应被强行补成字符串，保持类型安全。
    socket.emitMessage({
      v: 2,
      type: 'system/log',
      data: { time: 't', level: 'info', message: '无 scope' },
    })

    expect(logs.entries[0].scope).toBe('socks5://****@host:1080')
    expect(logs.entries[0].message).toBe('连接 socks5://****@host:1080')
    expect(logs.entries[0].scope).not.toContain('p@ss')
    expect(logs.entries[0].message).not.toContain('p@ss')
    expect(logs.entries[1].scope).toBeUndefined()
    expect(JSON.stringify(logs.entries)).not.toContain('p@ss')

    off()
    client.dispose()
  })

  it('system/log 句中无 scheme 的代理 userinfo 脱敏且邮箱不误伤', () => {
    const { client, socket, logs, off } = setup()

    socket.emitMessage({
      v: 2,
      type: 'system/log',
      data: { time: 't', level: 'warn', message: '代理 user:p@ss@host:1080 失败' },
    })
    socket.emitMessage({
      v: 2,
      type: 'system/log',
      data: { time: 't', level: 'info', message: '联系 a@b.com 或 mailto:a@b' },
    })

    expect(logs.entries[0].message).toBe('代理 ****@host:1080 失败')
    expect(logs.entries[1].message).toBe('联系 a@b.com 或 mailto:a@b')
    expect(JSON.stringify(logs.entries)).not.toContain('p@ss')

    off()
    client.dispose()
  })

  it('system/log 中句末英文/中文句号的代理 userinfo 也脱敏', () => {
    const { client, socket, logs, off } = setup()

    socket.emitMessage({
      v: 2,
      type: 'system/log',
      data: { time: 't', level: 'error', message: 'failed user:p@ss@host:1080.' },
    })
    socket.emitMessage({
      v: 2,
      type: 'system/log',
      data: { time: 't', level: 'warn', message: '代理 user:pass@host:8080。' },
    })

    expect(logs.entries[0].message).toBe('failed ****@host:1080.')
    expect(logs.entries[1].message).toBe('代理 ****@host:8080。')
    expect(JSON.stringify(logs.entries)).not.toContain('p@ss')

    off()
    client.dispose()
  })

  it('路由结果集合与辅助事件', () => {
    const { client, socket, results } = setup()

    socket.emitMessage({ v: 2, type: 'official/result', data: { result: scan('1') } })
    socket.emitMessage({ v: 2, type: 'official/test_result', data: { result: speedResult('2') } })
    socket.emitMessage({ v: 2, type: 'nsb/result', data: { result: nsb('3') } })
    socket.emitMessage({ v: 2, type: 'compact/hit', data: { result: scan('4') } })
    socket.emitMessage({ v: 2, type: 'reallink/result', data: { result: nsb('5') } })
    socket.emitMessage({ v: 2, type: 'speed/result', data: { result: speedResult('6') } })
    socket.emitMessage({ v: 2, type: 'speed/url_status', data: { ready: true, urls: [] } })
    socket.emitMessage({ v: 2, type: 'remote/result', data: { target: 'github', success: true, message: 'ok' } })
    socket.emitMessage({ v: 2, type: 'nsb/csv_header', data: { headers: ['ip'], rows: [], file: 'a.csv' } })
    socket.emitMessage({
      v: 2,
      type: 'nsb/csv_complete',
      data: { headers: ['ip'], rows: [], file: 'a.csv', status: 'success', message: 'ok', qualifiedCount: 0 },
    })

    expect(results.officialScan).toHaveLength(1)
    expect(results.officialTest).toHaveLength(1)
    expect(results.nsb).toHaveLength(1)
    expect(results.compact).toHaveLength(1)
    expect(results.reallink).toHaveLength(1)
    expect(results.officialSpeed).toHaveLength(1)
    expect(results.speedUrl?.ready).toBe(true)
    expect(results.lastRemote?.target).toBe('github')
    expect(results.lastCsvHeader?.file).toBe('a.csv')
    expect(results.lastCsv?.status).toBe('success')
    client.dispose()
  })

  it('reallink/complete 成功（complete+链路复验完成）时替换并提示成功且标记已应用', () => {
    const notify = vi.fn()
    const { client, socket, results, progress, task } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('kept'))

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验完成',
          running: false,
          percent: 100,
          resultCount: 1,
          startedAt: 'r-success',
        }),
      },
    })

    expect(results.nsb.map((item) => item.ip)).toEqual(['kept'])
    expect(results.reallink).toHaveLength(0)
    expect(progress.nsbReallinkApplied).toBe(true)
    expect(task.lastEnded?.outcome).toBe('complete')
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith('链路复验完成', 'success')
    client.dispose()
  })

  it('reallink/complete 业务失败（complete+链路复验失败）不替换且提示错误', () => {
    const notify = vi.fn()
    const { client, socket, results, task } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('partial'))

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验失败',
          running: false,
          percent: 100,
          resultCount: 0,
          startedAt: 'r-fail',
        }),
      },
    })

    // 失败只应用结束状态，不得用空/部分保留项清空原表。
    expect(results.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['partial'])
    expect(task.lastEnded?.outcome).toBe('complete')
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith('链路复验失败，请查看服务端日志', 'error')
    client.dispose()
  })

  it('reallink/complete 限流提前停止展示后端安全限流消息并脱敏', () => {
    const notify = vi.fn()
    const { client, socket, results, task } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('partial'))

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验失败',
          message:
            '链路复验触发速率限制，已停止，请稍后重试或更换网络环境（代理 user:p@ss@host:1080）',
          running: false,
          percent: 100,
          resultCount: 0,
          startedAt: 'r-limit',
        }),
      },
    })

    expect(results.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['partial'])
    expect(task.lastEnded?.outcome).toBe('complete')
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith(
      '链路复验触发速率限制，已停止，请稍后重试或更换网络环境（代理 ****@host:1080）',
      'error',
    )
    client.dispose()
  })

  it('reallink/complete 失败消息为空时回退固定失败文案', () => {
    const notify = vi.fn()
    const { client, socket } = setup(notify)

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验失败',
          message: '   ',
          running: false,
          percent: 100,
          resultCount: 0,
          startedAt: 'r-fail-empty',
        }),
      },
    })

    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith('链路复验失败，请查看服务端日志', 'error')
    client.dispose()
  })

  it('reallink/complete 取消/panic 应用结束但不替换并分别提示', () => {
    const notify = vi.fn()
    const { client, socket, results, task } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('kept'))

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'stopped',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验完成',
          running: false,
          percent: 50,
          resultCount: 1,
          startedAt: 'r-stopped',
        }),
      },
    })
    // stopped 即 phase 被误写为完成也不替换。
    expect(results.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['kept'])
    expect(task.lastEnded?.outcome).toBe('stopped')
    expect(notify).toHaveBeenLastCalledWith('链路复验已停止', 'info')

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'panic',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验完成',
          running: false,
          percent: 100,
          resultCount: 1,
          startedAt: 'r-panic',
        }),
      },
    })
    expect(results.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['kept'])
    expect(task.lastEnded?.outcome).toBe('panic')
    expect(notify).toHaveBeenLastCalledWith('任务异常结束', 'error')
    client.dispose()
  })

  it('reallink/complete 未知 phase 的 complete 不替换且提示异常', () => {
    const notify = vi.fn()
    const { client, socket, results } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('kept'))

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '未知阶段',
          running: false,
          percent: 100,
          resultCount: 1,
          startedAt: 'r-unknown',
        }),
      },
    })

    expect(results.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['kept'])
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith('任务异常结束', 'error')
    client.dispose()
  })

  it('重复 reallink/complete 不二次替换/清空或重复提示（独立 startedAt 去重）', () => {
    const notify = vi.fn()
    const { client, socket, results } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('kept'))

    const frame = {
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验完成',
          running: false,
          percent: 100,
          resultCount: 1,
          startedAt: 'r-dup',
        }),
      },
    }
    socket.emitMessage(frame)
    expect(results.nsb.map((item) => item.ip)).toEqual(['kept'])
    expect(results.reallink).toHaveLength(0)
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith('链路复验完成', 'success')

    // 若去重失效，重复事件会在 resultCount 匹配时把新到项再次覆盖到非标表。
    results.append('reallink', nsb('late'))
    socket.emitMessage(frame)
    expect(results.nsb.map((item) => item.ip)).toEqual(['kept'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['late'])
    expect(notify).toHaveBeenCalledTimes(1)
    client.dispose()
  })

  it('重复非成功终态（失败/stopped/panic）也只提示一次', () => {
    const notify = vi.fn()
    const { client, socket } = setup(notify)

    const emitTwice = (payload: {
      outcome: 'complete' | 'stopped' | 'panic'
      phase: string
      startedAt: string
    }) => {
      const frame = {
        v: 2,
        type: 'reallink/complete',
        data: {
          outcome: payload.outcome,
          snapshot: snapshot({
            mode: 'reallink',
            phase: payload.phase,
            running: false,
            percent: 100,
            resultCount: 0,
            startedAt: payload.startedAt,
          }),
        },
      }
      socket.emitMessage(frame)
      socket.emitMessage(frame)
    }

    emitTwice({ outcome: 'complete', phase: '链路复验失败', startedAt: 'r-dup-fail' })
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenLastCalledWith('链路复验失败，请查看服务端日志', 'error')

    emitTwice({ outcome: 'stopped', phase: '已停止', startedAt: 'r-dup-stop' })
    expect(notify).toHaveBeenCalledTimes(2)
    expect(notify).toHaveBeenLastCalledWith('链路复验已停止', 'info')

    emitTwice({ outcome: 'panic', phase: '链路复验完成', startedAt: 'r-dup-panic' })
    expect(notify).toHaveBeenCalledTimes(3)
    expect(notify).toHaveBeenLastCalledWith('任务异常结束', 'error')
    client.dispose()
  })

  it('task/ended 先于 reallink/complete 时仍只替换并提示一次', () => {
    const notify = vi.fn()
    const { client, socket, results, task } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('kept'))

    const snap = snapshot({
      mode: 'reallink',
      phase: '链路复验完成',
      running: false,
      percent: 100,
      resultCount: 1,
      startedAt: 'r-ended-first',
    })
    // 后端顺序：task/ended 先、reallink/complete 后，二者 startedAt|outcome 相同。
    socket.emitMessage({ v: 2, type: 'task/ended', data: { outcome: 'complete', snapshot: snap } })
    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: { outcome: 'complete', snapshot: snap },
    })

    expect(results.nsb.map((item) => item.ip)).toEqual(['kept'])
    expect(results.reallink).toHaveLength(0)
    // applyEnded 已去重，lastEnded 仍为首次事件。
    expect(task.lastEnded?.snapshot.startedAt).toBe('r-ended-first')
    // reallink/complete 仍由其处理器集中提示一次（task/ended 不负责提示）。
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith('链路复验完成', 'success')
    client.dispose()
  })

  it('resultCount 与已收 reallink 数不符（断线漏收）时不替换', () => {
    const { client, socket, results } = setup()
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('kept'))

    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验完成',
          running: false,
          percent: 100,
          resultCount: 2,
          startedAt: 'r-short',
        }),
      },
    })

    // 只收到 1 条但快照声称保留 2 条：保留原表，避免不完整覆盖。
    expect(results.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['kept'])
    client.dispose()
  })

  it('完整性守卫失败提示错误且不替换并清除已应用标记，随后成功再提示成功', () => {
    const notify = vi.fn()
    const { client, socket, results, progress } = setup(notify)
    results.append('nsb', nsb('old'))
    results.append('reallink', nsb('kept'))
    // 模拟上一轮已应用，守卫失败必须把标记清为未应用。
    progress.setNsbReallinkApplied(true)

    // 只收 1 条但快照声称 2 条：守卫失败，提示用户并保留原表。
    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验完成',
          running: false,
          percent: 100,
          resultCount: 2,
          startedAt: 'r-short',
        }),
      },
    })
    expect(results.nsb.map((item) => item.ip)).toEqual(['old'])
    expect(results.reallink.map((item) => item.ip)).toEqual(['kept'])
    expect(progress.nsbReallinkApplied).toBe(false)
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith(
      '链路复验结果不完整，复验结果未应用，已保留原结果',
      'error',
    )

    // 条数匹配：正常替换并提示成功。
    socket.emitMessage({
      v: 2,
      type: 'reallink/complete',
      data: {
        outcome: 'complete',
        snapshot: snapshot({
          mode: 'reallink',
          phase: '链路复验完成',
          running: false,
          percent: 100,
          resultCount: 1,
          startedAt: 'r-ok',
        }),
      },
    })
    expect(results.nsb.map((item) => item.ip)).toEqual(['kept'])
    expect(results.reallink).toHaveLength(0)
    expect(progress.nsbReallinkApplied).toBe(true)
    expect(notify).toHaveBeenCalledTimes(2)
    expect(notify).toHaveBeenLastCalledWith('链路复验完成', 'success')
    client.dispose()
  })

  it('speed/result 按目标归属分桶并回退发起页', () => {
    const { client, socket, results } = setup()

    socket.emitMessage({ v: 2, type: 'official/test_result', data: { result: speedResult('1.1.1.1') } })
    socket.emitMessage({ v: 2, type: 'nsb/result', data: { result: nsb('2.2.2.2') } })
    socket.emitMessage({ v: 2, type: 'speed/result', data: { result: speedResult('1.1.1.1') } })
    socket.emitMessage({ v: 2, type: 'speed/result', data: { result: speedResult('2.2.2.2') } })
    socket.emitMessage({ v: 2, type: 'speed/result', data: { result: speedResult('1.1.1.1') } })

    expect(results.officialSpeed).toHaveLength(2)
    expect(results.nsbSpeed).toHaveLength(1)

    // 目标均未命中：回退到最近发起的页面；默认官方。
    socket.emitMessage({ v: 2, type: 'speed/result', data: { result: speedResult('3.3.3.3') } })
    expect(results.officialSpeed).toHaveLength(3)
    results.setSpeedOwner('nsb')
    socket.emitMessage({ v: 2, type: 'speed/result', data: { result: speedResult('4.4.4.4') } })
    expect(results.nsbSpeed).toHaveLength(2)
    client.dispose()
  })

  it('路由 config/saved 与 config/reset_result', () => {
    const { client, socket, config } = setup()

    socket.emitMessage({ v: 2, type: 'config/data', data: { config: { schema: 2 } as ConfigFile } })
    socket.emitMessage({ v: 2, type: 'config/saved', data: { success: true, message: 'ok' } })
    expect(config.lastMessage).toBe('ok')

    socket.emitMessage({
      v: 2,
      type: 'config/reset_result',
      data: { success: true, deleted: [], missing: [], failed: [], reminder: '已重置' },
    })
    expect(config.lastReset?.reminder).toBe('已重置')
    expect(config.config).toBeNull()
    client.dispose()
  })

  it('config/init 在脏状态下保留编辑，config/data 仍覆盖', () => {
    const { client, socket, config } = setup()

    socket.emitMessage({
      v: 2,
      type: 'config/data',
      data: { config: { schema: 2, mode: 'official' } as ConfigFile },
    })
    config.update({ mode: 'nsb' })
    expect(config.dirty).toBe(true)

    // 重连主动下发：不得覆盖未保存编辑。
    socket.emitMessage({
      v: 2,
      type: 'config/init',
      data: { config: { schema: 2, mode: 'official' } as ConfigFile },
    })
    expect(config.config?.mode).toBe('nsb')
    expect(config.dirty).toBe(true)
    expect(config.initNotice).toContain('已保留当前编辑')

    // 显式请求响应：允许覆盖并清除脏标记与提示。
    socket.emitMessage({
      v: 2,
      type: 'config/data',
      data: { config: { schema: 2, mode: 'official' } as ConfigFile },
    })
    expect(config.config?.mode).toBe('official')
    expect(config.dirty).toBe(false)
    expect(config.initNotice).toBeNull()
    client.dispose()
  })

  it('非脏状态下的 config/init 正常应用服务端配置并同步日志路径', () => {
    const { client, socket, config } = setup()

    socket.emitMessage({
      v: 2,
      type: 'config/init',
      data: {
        config: { schema: 2, mode: 'nsb' } as ConfigFile,
        debugLogPath: '/var/lib/cfdata-debug.log',
      },
    })
    expect(config.config?.mode).toBe('nsb')
    expect(config.debugLogPath).toBe('/var/lib/cfdata-debug.log')
    expect(config.dirty).toBe(false)
    expect(config.initNotice).toBeNull()
    client.dispose()
  })
})
