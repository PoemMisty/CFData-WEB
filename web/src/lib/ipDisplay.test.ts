import { describe, expect, it } from 'vitest'
import { formatCopyIpPort, ipDetailUrl, sourceDomainLabel } from './ipDisplay'

describe('formatCopyIpPort', () => {
  it('IPv4 输出 ip:port', () => {
    expect(formatCopyIpPort('104.16.0.1', 443)).toBe('104.16.0.1:443')
    expect(formatCopyIpPort(' 104.16.0.1 ', '8443')).toBe('104.16.0.1:8443')
  })

  it('IPv6 输出 [ip]:port', () => {
    expect(formatCopyIpPort('2001:db8::1', 443)).toBe('[2001:db8::1]:443')
    expect(formatCopyIpPort('2001:db8::1', '8443')).toBe('[2001:db8::1]:8443')
  })

  it('端口为空或缺失时回退纯 IP，不输出尾部冒号', () => {
    expect(formatCopyIpPort('1.1.1.1', '')).toBe('1.1.1.1')
    expect(formatCopyIpPort('1.1.1.1', '   ')).toBe('1.1.1.1')
    expect(formatCopyIpPort('1.1.1.1', null)).toBe('1.1.1.1')
    expect(formatCopyIpPort('1.1.1.1', undefined)).toBe('1.1.1.1')
    expect(formatCopyIpPort('2001:db8::1', undefined)).toBe('2001:db8::1')
  })

  it('IP 为空时返回空串', () => {
    expect(formatCopyIpPort('', 443)).toBe('')
    expect(formatCopyIpPort(null, '443')).toBe('')
    expect(formatCopyIpPort(undefined, undefined)).toBe('')
  })
})

describe('ipDetailUrl', () => {
  it('IPv4 与 IPv6 均经 encodeURIComponent 安全编码', () => {
    expect(ipDetailUrl('104.16.0.1')).toBe('https://ippure.com/?ip=104.16.0.1')
    expect(ipDetailUrl('2001:db8::1')).toBe(
      'https://ippure.com/?ip=2001%3Adb8%3A%3A1',
    )
  })
})

describe('sourceDomainLabel', () => {
  it('来源含字母且不同于解析 IP 时返回来源文本', () => {
    expect(sourceDomainLabel('example.com', '104.16.0.1')).toBe('example.com')
    expect(sourceDomainLabel(' sub.example.com ', '104.16.0.1')).toBe('sub.example.com')
  })

  it('来源为空、等于解析 IP 或不含字母时返回 null', () => {
    expect(sourceDomainLabel('', '104.16.0.1')).toBeNull()
    expect(sourceDomainLabel(undefined, '104.16.0.1')).toBeNull()
    expect(sourceDomainLabel('104.16.0.1', '104.16.0.1')).toBeNull()
    expect(sourceDomainLabel('1.1.1.1:443', '104.16.0.1')).toBeNull()
  })
})
