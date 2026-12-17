import { afterEach, describe, expect, it, vi } from 'vitest'
import { installDiagnostics } from './diagnostics'
import type { LogEntry } from './ws/protocol'

/** 记录 push 的假 sink。 */
function createSink(): { entries: LogEntry[]; push: (entry: LogEntry) => void } {
  const entries: LogEntry[] = []
  return { entries, push: (entry) => entries.push(entry) }
}

let uninstall: (() => void) | null = null

afterEach(() => {
  uninstall?.()
  uninstall = null
  vi.restoreAllMocks()
})

describe('installDiagnostics', () => {
  it('捕获 window error 并写入 web/error 日志', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    window.dispatchEvent(new ErrorEvent('error', { message: '脚本崩溃' }))

    expect(sink.entries).toHaveLength(1)
    expect(sink.entries[0]).toMatchObject({
      level: 'error',
      scope: 'web',
      message: '脚本崩溃',
    })
    expect(sink.entries[0].time).toMatch(/^\d{4}-\d{2}-\d{2}T/)
  })

  it('捕获 unhandledrejection 的 Error 消息', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    const event = new Event('unhandledrejection') as Event & { reason?: unknown }
    event.reason = new Error('Promise 炸了')
    window.dispatchEvent(event)

    expect(sink.entries).toHaveLength(1)
    expect(sink.entries[0].message).toBe('Promise 炸了')
  })

  it('非 Error/字符串的拒绝原因不序列化对象', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    const event = new Event('unhandledrejection') as Event & { reason?: unknown }
    event.reason = { token: 'super-secret' }
    window.dispatchEvent(event)

    expect(sink.entries).toHaveLength(1)
    expect(sink.entries[0].message).toBe('未处理的 Promise 拒绝')
    expect(JSON.stringify(sink.entries)).not.toContain('super-secret')
  })

  it('消息中的代理 userinfo 被脱敏', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    window.dispatchEvent(
      new ErrorEvent('error', { message: '连接 socks5://user:pass@127.0.0.1 失败' }),
    )

    expect(sink.entries[0].message).toContain('****@')
    expect(sink.entries[0].message).not.toContain('pass')
  })

  it('句中无 scheme 的代理 userinfo 脱敏且邮箱不误伤', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    window.dispatchEvent(
      new ErrorEvent('error', { message: '代理 user:p@ss@host:1080 失败' }),
    )
    window.dispatchEvent(
      new ErrorEvent('error', { message: '联系 a@b.com 或 mailto:a@b' }),
    )

    expect(sink.entries[0].message).toBe('代理 ****@host:1080 失败')
    expect(sink.entries[1].message).toBe('联系 a@b.com 或 mailto:a@b')
  })

  it('句中代理 userinfo 带句末英文/中文句号时也脱敏', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    window.dispatchEvent(
      new ErrorEvent('error', { message: 'failed user:p@ss@host:1080.' }),
    )
    window.dispatchEvent(
      new ErrorEvent('error', { message: '代理 user:pass@host:8080。' }),
    )

    expect(sink.entries[0].message).toBe('failed ****@host:1080.')
    expect(sink.entries[1].message).toBe('代理 ****@host:8080。')
    expect(JSON.stringify(sink.entries)).not.toContain('p@ss')
  })

  it('密码含未编码 @ 的代理 userinfo 也完整脱敏', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    window.dispatchEvent(
      new ErrorEvent('error', { message: '连接 socks5://user:p@ss@127.0.0.1 失败' }),
    )

    expect(sink.entries[0].message).toBe('连接 socks5://****@127.0.0.1 失败')
    expect(sink.entries[0].message).not.toContain('p@ss')
    expect(sink.entries[0].message).not.toContain('ss@127')
  })

  it('抑制窗口内连续相同错误只记录一次，窗口过后再次记录', () => {
    const now = vi.spyOn(Date, 'now').mockReturnValue(1_000)
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    window.dispatchEvent(new ErrorEvent('error', { message: '重复崩溃' }))
    window.dispatchEvent(new ErrorEvent('error', { message: '重复崩溃' }))
    expect(sink.entries).toHaveLength(1)

    // 窗口内出现不同错误会各自记录，并中断连续段。
    window.dispatchEvent(new ErrorEvent('error', { message: '另一条' }))
    expect(sink.entries).toHaveLength(2)

    // 超过抑制窗口后，相同消息视为新的连续段再次记录。
    now.mockReturnValue(3_000)
    window.dispatchEvent(new ErrorEvent('error', { message: '重复崩溃' }))
    expect(sink.entries).toHaveLength(3)
  })

  it('仅推进时间而无其它消息时，窗口起点不滑动', () => {
    const now = vi.spyOn(Date, 'now').mockReturnValue(1_000)
    const sink = createSink()
    uninstall = installDiagnostics(sink)

    // 记录 A 后只推进时间（不插入其它消息），窗口起点应保持首次记录时刻。
    window.dispatchEvent(new ErrorEvent('error', { message: '窗口起点' }))
    expect(sink.entries).toHaveLength(1)

    now.mockReturnValue(2_500)
    window.dispatchEvent(new ErrorEvent('error', { message: '窗口起点' }))
    expect(sink.entries).toHaveLength(2)
  })

  it('重复安装不重复上报，卸载后停止', () => {
    const sink = createSink()
    uninstall = installDiagnostics(sink)
    // 第二次安装应为空操作，不新增监听。
    const second = installDiagnostics(sink)
    second()

    window.dispatchEvent(new ErrorEvent('error', { message: '一次' }))
    expect(sink.entries).toHaveLength(1)

    uninstall()
    uninstall = null
    window.dispatchEvent(new ErrorEvent('error', { message: '卸载后' }))
    expect(sink.entries).toHaveLength(1)
  })
})
