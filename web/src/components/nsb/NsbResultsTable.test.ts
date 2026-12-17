import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import NsbResultsTable from './NsbResultsTable.vue'
import UiTable from '../ui/UiTable.vue'
import type { NSBResult } from '../../lib/ws/protocol'

/** 非标结果夹具。 */
function row(part: Partial<NSBResult> = {}): NSBResult {
  return {
    ip: '104.16.0.1',
    port: '443',
    latency: '10ms',
    speed: '',
    ...part,
  }
}

/** 挂载组件，默认提供最小必需 props。 */
function factory(rows: NSBResult[], minMb = 0.1) {
  return mount(NsbResultsTable, {
    props: {
      rows,
      compact: true,
      ipTypeFilter: 'all',
      qualifiedFilter: 'all',
      speedDisabled: false,
      minMb,
    },
  })
}

describe('NsbResultsTable 整行蒙版', () => {
  it('合格/不合格行带 row-* class 与 data-quality，未测速行无蒙版', () => {
    const wrapper = factory([
      row({ ip: '104.16.0.1', speed: '5.00MB/s' }),
      row({ ip: '104.16.0.2', speed: '0.05MB/s' }),
      row({ ip: '104.16.0.3', speed: '' }),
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
    // 非标表不新增“合格/不合格”文字徽标。
    expect(wrapper.get('table').text()).not.toContain('合格')
    expect(wrapper.get('table').text()).not.toContain('不合格')
    expect(wrapper.findAll('.ui-badge')).toHaveLength(0)
  })

  it('优先采用后端 speedQualified，否则按 minMb 阈值判定', () => {
    const wrapper = factory(
      [
        // 后端标记合格优先于文本阈值。
        row({ ip: '104.16.0.1', speed: '0.05MB/s', speedQualified: true }),
        // 文本低于 minMb → 不合格。
        row({ ip: '104.16.0.2', speed: '0.50MB/s' }),
      ],
      1,
    )
    const rows = wrapper.findAll('tbody tr')
    expect(rows[0].classes()).toContain('row-qualified')
    expect(rows[1].classes()).toContain('row-unqualified')
  })
})

describe('NsbResultsTable IP 标记与复制', () => {
  it('渲染 ⓘ 与条件 ⓗ，带安全编码与完整属性', () => {
    const wrapper = factory([
      row({ ip: '104.16.0.1', originalInput: 'example.com' }),
      row({ ip: '2001:db8::1', port: '8443', originalInput: '104.16.0.1' }),
      row({ ip: '104.16.0.3', originalInput: '1.1.1.1:443' }),
    ])

    const links = wrapper.findAll('.ip-detail-link')
    expect(links).toHaveLength(3)
    expect(links[0].attributes('href')).toBe('https://ippure.com/?ip=104.16.0.1')
    expect(links[0].attributes('target')).toBe('_blank')
    expect(links[0].attributes('rel')).toBe('noopener noreferrer')
    expect(links[0].attributes('title')).toBe('前往 ippure.com 查看 IP 详情')
    expect(links[0].attributes('aria-label')).toBe('前往 ippure.com 查看 IP 详情')
    expect(links[1].attributes('href')).toBe('https://ippure.com/?ip=2001%3Adb8%3A%3A1')

    const markers = wrapper.findAll('.ip-origin-marker')
    expect(markers).toHaveLength(1)
    expect(markers[0].text()).toBe('ⓗ')
    expect(markers[0].attributes('title')).toBe('来源域名: example.com')
    expect(markers[0].attributes('aria-label')).toBe('来源域名: example.com')
    expect(markers[0].attributes('tabindex')).toBe('0')
  })

  it('点击 IP 复制 ip:port / [ip]:port，title 同步', async () => {
    const wrapper = factory([
      row({ ip: '104.16.0.1', port: '443' }),
      row({ ip: '2001:db8::1', port: '8443' }),
    ])
    const buttons = wrapper.findAll('.nsb-ip')
    expect(buttons[0].attributes('title')).toBe('复制 104.16.0.1:443')
    expect(buttons[1].attributes('title')).toBe('复制 [2001:db8::1]:8443')

    await buttons[0].trigger('click')
    await buttons[1].trigger('click')
    expect(wrapper.emitted('copy')).toEqual([['104.16.0.1:443'], ['[2001:db8::1]:8443']])
  })

  it('点击 ⓘ/ⓗ 不触发复制；测速按钮仍触发 speed', async () => {
    const target = row({
      ip: '104.16.0.1',
      port: '8443',
      speed: '5.00MB/s',
      originalInput: 'example.com',
    })
    const wrapper = factory([target])

    await wrapper.get('.ip-detail-link').trigger('click')
    await wrapper.get('.ip-origin-marker').trigger('click')
    expect(wrapper.emitted('copy')).toBeUndefined()
    // ⓘ/ⓗ 点击 stopPropagation，均不触发行点击。
    expect(wrapper.findComponent(UiTable).emitted('row-click')).toBeUndefined()

    const speedButtons = wrapper.findAll('.nsb-results__speed-btn')
    expect(speedButtons).toHaveLength(1)
    await speedButtons[0].trigger('click')
    expect(wrapper.emitted('speed')).toHaveLength(1)
    expect(wrapper.emitted('speed')?.[0][0]).toMatchObject({ ip: target.ip, port: target.port })
  })
})
