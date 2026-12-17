import { describe, expect, it } from 'vitest'
import { redactProxyUserinfo } from './proxy'

describe('redactProxyUserinfo', () => {
  it('替换 scheme:// 下的普通 userinfo', () => {
    expect(redactProxyUserinfo('socks5://user:secret@127.0.0.1:1080')).toBe(
      'socks5://****@127.0.0.1:1080',
    )
  })

  it('密码含未编码 @ 时替换到最后一个 @，不泄露后半段', () => {
    const redacted = redactProxyUserinfo('socks5://user:p@ss@host:1080')
    expect(redacted).toBe('socks5://****@host:1080')
    expect(redacted).not.toContain('p@ss')
    expect(redacted).not.toContain('ss@host')
  })

  it('密码含 @ 且带路径时保留路径', () => {
    expect(redactProxyUserinfo('socks5://user:p@ss@host:1080/x')).toBe(
      'socks5://****@host:1080/x',
    )
  })

  it('字符串开头无 scheme 的 userinfo 也会替换', () => {
    expect(redactProxyUserinfo('user:p@ss@host:1080')).toBe('****@host:1080')
  })

  it('嵌在句中的无 scheme userinfo 被替换且保留前后文', () => {
    expect(redactProxyUserinfo('代理 user:p@ss@host:1080 失败')).toBe(
      '代理 ****@host:1080 失败',
    )
  })

  it('句末英文句号不再阻止无 scheme 脱敏', () => {
    expect(redactProxyUserinfo('failed user:p@ss@host:1080.')).toBe(
      'failed ****@host:1080.',
    )
  })

  it('路径斜杠后的无 scheme userinfo 整段脱敏并保留路径', () => {
    expect(redactProxyUserinfo('user:pass@host:1080/path')).toBe('****@host:1080/path')
  })

  it('片段井号后的无 scheme userinfo 整段脱敏并保留片段', () => {
    expect(redactProxyUserinfo('user:pass@host:1080#frag')).toBe('****@host:1080#frag')
  })

  it('查询分隔 & 后的无 scheme userinfo 整段脱敏并保留后缀', () => {
    expect(redactProxyUserinfo('user:pass@host:1080&x=y')).toBe('****@host:1080&x=y')
  })

  it('等号收尾的无 scheme userinfo 整段脱敏并保留等号后缀', () => {
    expect(redactProxyUserinfo('user:pass@host:1080=x')).toBe('****@host:1080=x')
  })

  it('句中带路径斜杠的无 scheme userinfo 脱敏且保留上下文', () => {
    expect(redactProxyUserinfo('proxy user:pass@host:1080/path failed')).toBe(
      'proxy ****@host:1080/path failed',
    )
  })

  it('行首无 scheme 带句末英文句号仍脱敏', () => {
    expect(redactProxyUserinfo('user:p@ss@host:1080.')).toBe('****@host:1080.')
  })

  it('中文句号收尾的无 scheme userinfo 脱敏', () => {
    expect(redactProxyUserinfo('代理 user:pass@host:8080。')).toBe(
      '代理 ****@host:8080。',
    )
  })

  it('紧随字母数字时不把 host:port 部分误切', () => {
    // `host:1080abc` 中 `abc` 紧跟端口，属部分匹配风险，应整体保留而不脱敏。
    expect(redactProxyUserinfo('user:pass@host:1080abc')).toBe('user:pass@host:1080abc')
  })

  it('不误伤纯邮箱与 mailto 协议', () => {
    expect(redactProxyUserinfo('a@b.com')).toBe('a@b.com')
    expect(redactProxyUserinfo('mailto:a@b')).toBe('mailto:a@b')
    expect(redactProxyUserinfo('联系 a@b.com 获取')).toBe('联系 a@b.com 获取')
  })

  it('IPv6 主机在有无 userinfo 时均正确处理', () => {
    expect(redactProxyUserinfo('socks5://[::1]:1080')).toBe('socks5://[::1]:1080')
    expect(redactProxyUserinfo('socks5://user:pass@[::1]:1080')).toBe(
      'socks5://****@[::1]:1080',
    )
  })

  it('无 userinfo 或无 scheme 的普通文本原样透传', () => {
    expect(redactProxyUserinfo('socks5://host:1080')).toBe('socks5://host:1080')
    expect(redactProxyUserinfo('')).toBe('')
    expect(redactProxyUserinfo('plain text no url')).toBe('plain text no url')
  })

  it('文本中间的代理 URL 被替换且保留前后文', () => {
    expect(redactProxyUserinfo('读取失败 socks5://user:secret@127.0.0.1:1080')).toBe(
      '读取失败 socks5://****@127.0.0.1:1080',
    )
  })

  it('路径中的 @ 不被当作用户信息', () => {
    expect(redactProxyUserinfo('socks5://host:1080/path@x')).toBe(
      'socks5://host:1080/path@x',
    )
  })

  it('无 scheme 且 host 无端口/点/括号时按接受限制保留', () => {
    expect(redactProxyUserinfo('user:pass@host')).toBe('user:pass@host')
  })

  it('无 scheme 且端口为非数字时按接受限制保留不脱敏', () => {
    // 锁定已知接受限制：`:\d+` 不匹配非数字端口，无法与普通文本可靠区分，故原样保留。
    expect(redactProxyUserinfo('user:pass@host:port')).toBe('user:pass@host:port')
  })
})
