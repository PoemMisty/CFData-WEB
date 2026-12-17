import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import DataCenterSummary from './DataCenterSummary.vue'
import type { DataCenterSummary as SummaryRow } from '../../lib/official'

/** 构造汇总行夹具。 */
function row(overrides: Partial<SummaryRow> = {}): SummaryRow {
  return {
    dc: 'HKG',
    dcCountry: 'HK',
    city: 'Hong Kong',
    ipCount: 2,
    minLatencyMs: 20,
    minLatencyStr: '20ms',
    ips: ['1.1.1.1', '2.2.2.2'],
    ...overrides,
  }
}

/** 以默认可用状态挂载组件，按需覆盖 props。 */
function factory(props: Record<string, unknown> = {}) {
  return mount(DataCenterSummary, {
    props: {
      rows: [row()],
      canTest: true,
      canSpeed: true,
      speedableDcs: ['HKG'],
      ...props,
    },
  })
}

describe('DataCenterSummary', () => {
  it('渲染数据中心、延迟与 IP 数，空 dc 显示未知', () => {
    const wrapper = factory({
      speedableDcs: [],
      rows: [
        row(),
        row({
          dc: '',
          dcCountry: '',
          city: '',
          ipCount: 1,
          minLatencyMs: null,
          minLatencyStr: '-',
          ips: ['9.9.9.9'],
        }),
      ],
    })

    expect(wrapper.findAll('tbody tr')).toHaveLength(2)
    const hkg = wrapper.get('[data-dc="HKG"]')
    expect(hkg.findAll('td')[0].text()).toBe('HKG')
    expect(hkg.findAll('td')[3].text()).toBe('20ms')
    expect(hkg.findAll('td')[4].text()).toBe('2')
    expect(hkg.get('.dc-summary__test').attributes('aria-label')).toBe('测试数据中心 HKG')

    const unknown = wrapper.get('[data-dc=""]')
    expect(unknown.findAll('td')[0].text()).toBe('未知')
    expect(unknown.findAll('td')[1].text()).toBe('-')
    expect(unknown.get('.dc-summary__test').attributes('aria-label')).toBe('测试数据中心 未知')
  })

  it('未测速阶段每行只渲染“测试”按钮', () => {
    const wrapper = factory({ speedableDcs: [] })
    const hkg = wrapper.get('[data-dc="HKG"]')

    expect(hkg.findAll('.dc-summary__test')).toHaveLength(1)
    expect(hkg.find('.dc-summary__speed').exists()).toBe(false)
  })

  it('已测速阶段每行只渲染“测速”按钮并保留 aria-label', () => {
    const wrapper = factory({ speedableDcs: ['HKG'] })
    const hkg = wrapper.get('[data-dc="HKG"]')

    expect(hkg.find('.dc-summary__test').exists()).toBe(false)
    expect(hkg.get('.dc-summary__speed').attributes('aria-label')).toBe('测速数据中心 HKG')
  })

  it('点击测试/测速分别抛出归一化 DC', async () => {
    const testing = factory({ speedableDcs: [] })
    await testing.get('.dc-summary__test').trigger('click')
    expect(testing.emitted('test')).toEqual([['HKG']])

    const speed = factory()
    await speed.get('.dc-summary__speed').trigger('click')
    expect(speed.emitted('speed')).toEqual([['HKG']])
  })

  it('canTest 控制“测试”禁用态', () => {
    const noTest = factory({ canTest: false, speedableDcs: [] })
    expect(noTest.get('.dc-summary__test').attributes('disabled')).toBeDefined()
  })

  it('canSpeed 控制“测速”禁用态与提示', () => {
    const noSpeed = factory({ canSpeed: false })
    const speedBtn = noSpeed.get('.dc-summary__speed')
    expect(speedBtn.attributes('disabled')).toBeDefined()
    expect(speedBtn.attributes('title')).toBe('当前不可测速')

    const available = factory({ canSpeed: true })
    expect(available.get('.dc-summary__speed').attributes('disabled')).toBeUndefined()
    expect(available.get('.dc-summary__speed').attributes('title')).toBeUndefined()
  })
})
