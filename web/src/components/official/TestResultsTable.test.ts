import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import TestResultsTable from './TestResultsTable.vue'
import UiTable from '../ui/UiTable.vue'
import type { TestResult } from '../../lib/ws/protocol'

/** 官方详细测试结果夹具。 */
function row(part: Partial<TestResult> = {}): TestResult {
  return {
    ip: '104.16.0.1',
    port: 443,
    dc: 'HKG',
    dcCountry: 'HK',
    region: 'HK',
    city: 'HK',
    minLatency: '10ms',
    maxLatency: '20ms',
    avgLatency: '15ms',
    lossRate: 0,
    speed: '',
    ...part,
  }
}

/** 挂载组件，默认提供最小必需 props。 */
function factory(rows: TestResult[]) {
  return mount(TestResultsTable, {
    props: {
      rows,
      minMb: 0.1,
      filter: 'all',
      dcFilter: 'all',
      dcOptions: [{ value: 'all', label: '全部数据中心' }],
      speedDisabled: false,
    },
  })
}

describe('TestResultsTable 整行蒙版', () => {
  it('合格/不合格行带 row-* class 与 data-quality，未测速行无蒙版', () => {
    const wrapper = factory([
      row({ ip: '104.16.0.1', speed: '5.00MB/s' }),
      row({ ip: '104.16.0.2', speed: '0.05MB/s' }),
      row({ ip: '2001:db8::1', speed: '' }),
    ])
    const rows = wrapper.findAll('tbody tr')
    expect(rows).toHaveLength(3)

    expect(rows[0].classes()).toContain('row-qualified')
    expect(rows[0].attributes('data-quality')).toBe('qualified')
    expect(rows[1].classes()).toContain('row-unqualified')
    expect(rows[1].attributes('data-quality')).toBe('unqualified')
    expect(rows[2].classes()).not.toContain('row-qualified')
    expect(rows[2].classes()).not.toContain('row-unqualified')
    expect(rows[2].attributes('data-quality')).toBe('untested')
  })

  it('保留现有状态列徽标，不新增额外文字徽标', () => {
    const wrapper = factory([row({ speed: '5.00MB/s' })])
    // 每行仅状态列一个既有 UiBadge（合格/不合格/未测速由它表达）。
    expect(wrapper.findAll('tbody tr .ui-badge')).toHaveLength(1)
    const cells = wrapper.findAll('tbody tr td')
    // 表头 8 列 + 操作列无新增：行单元格数量保持现有列数。
    expect(cells).toHaveLength(8)
  })
})

describe('TestResultsTable IP 标记与复制', () => {
  it('官方详细测试表仅渲染 ⓘ 链接，安全编码 IPv6 且带完整安全属性', () => {
    const wrapper = factory([
      row({ ip: '104.16.0.1' }),
      row({ ip: '2001:db8::1', port: 8443 }),
    ])
    const links = wrapper.findAll('.ip-detail-link')
    expect(links).toHaveLength(2)
    expect(wrapper.findAll('.ip-origin-marker')).toHaveLength(0)

    const v4 = links[0]
    expect(v4.text()).toBe('ⓘ')
    expect(v4.attributes('href')).toBe('https://ippure.com/?ip=104.16.0.1')
    expect(v4.attributes('target')).toBe('_blank')
    expect(v4.attributes('rel')).toBe('noopener noreferrer')
    expect(v4.attributes('title')).toBe('前往 ippure.com 查看 IP 详情')
    expect(v4.attributes('aria-label')).toBe('前往 ippure.com 查看 IP 详情')

    const v6 = links[1]
    expect(v6.attributes('href')).toBe('https://ippure.com/?ip=2001%3Adb8%3A%3A1')
  })

  it('点击 IP 复制 ip:port / [ip]:port 并同步按钮 title', async () => {
    const wrapper = factory([
      row({ ip: '104.16.0.1', port: 443 }),
      row({ ip: '2001:db8::1', port: 8443 }),
    ])
    const buttons = wrapper.findAll('.official-ip')
    expect(buttons[0].attributes('title')).toBe('复制 104.16.0.1:443')
    expect(buttons[1].attributes('title')).toBe('复制 [2001:db8::1]:8443')

    await buttons[0].trigger('click')
    await buttons[1].trigger('click')
    expect(wrapper.emitted('copy')).toEqual([['104.16.0.1:443'], ['[2001:db8::1]:8443']])
  })

  it('点击 ⓘ 不触发复制；测速按钮仍正常触发 speed', async () => {
    const target = row({ ip: '104.16.0.1', speed: '5.00MB/s' })
    const wrapper = factory([target])

    await wrapper.get('.ip-detail-link').trigger('click')
    expect(wrapper.emitted('copy')).toBeUndefined()
    // 详情链接点击 stopPropagation，不触发行点击。
    expect(wrapper.findComponent(UiTable).emitted('row-click')).toBeUndefined()

    const speedButtons = wrapper.findAll('.test-results__speed-btn')
    expect(speedButtons).toHaveLength(1)
    await speedButtons[0].trigger('click')
    expect(wrapper.emitted('speed')).toHaveLength(1)
    expect(wrapper.emitted('speed')?.[0][0]).toMatchObject({ ip: target.ip, port: target.port })
  })
})
