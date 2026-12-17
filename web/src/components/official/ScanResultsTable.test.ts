import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import ScanResultsTable from './ScanResultsTable.vue'
import NumberField from '../settings/NumberField.vue'
import type { ScanResult } from '../../lib/ws/protocol'

/** 扫描结果夹具。 */
function scan(part: Partial<ScanResult> = {}): ScanResult {
  return {
    ip: '1.1.1.1',
    port: 443,
    dc: 'SJC',
    dcCountry: 'US',
    region: 'CA',
    city: 'SJ',
    latencyStr: '10ms',
    ...part,
  }
}

/** 挂载组件并传入扫描结果与已选列表。 */
function factory(results: ScanResult[], selected: string[] = []) {
  return mount(ScanResultsTable, { props: { results, selected } })
}

describe('ScanResultsTable 全选与本地过滤', () => {
  it('无过滤时按钮为“全选”，点击选中全部结果', async () => {
    const wrapper = factory([
      scan(),
      scan({ ip: '2.2.2.2', latencyStr: '30ms' }),
    ])
    const button = wrapper.get('.scan-results__toggle')
    expect(button.text()).toBe('全选')
    await button.trigger('click')
    expect(wrapper.emitted('update:selected')?.[0]).toEqual([['1.1.1.1', '2.2.2.2']])
  })

  it('过滤生效时只选中可见行，隐藏行不进入测试目标', async () => {
    const results = [scan(), scan({ ip: '2.2.2.2', latencyStr: '30ms' })]
    const wrapper = factory(results)

    wrapper.findComponent(NumberField).vm.$emit('update:modelValue', 20)
    await wrapper.vm.$nextTick()

    const button = wrapper.get('.scan-results__toggle')
    expect(button.text()).toBe('全选')
    await button.trigger('click')
    // 2.2.2.2 被延迟过滤隐藏，不应进入全选结果（隐藏行不进入测试目标）。
    expect(wrapper.emitted('update:selected')?.[0]).toEqual([['1.1.1.1']])
  })

  it('过滤生效且可见行已全选时按钮为“清空选择”，点击清空', async () => {
    // 可见行 1.1.1.1 已选，隐藏行 2.2.2.2 也已选：过滤变化先把隐藏行移出选中。
    const wrapper = factory(
      [scan(), scan({ ip: '2.2.2.2', latencyStr: '30ms' })],
      ['1.1.1.1', '2.2.2.2'],
    )

    wrapper.findComponent(NumberField).vm.$emit('update:modelValue', 20)
    await wrapper.vm.$nextTick()

    // 收敛事件只保留可见行。
    expect(wrapper.emitted('update:selected')?.[0]).toEqual([['1.1.1.1']])

    const button = wrapper.get('.scan-results__toggle')
    expect(button.text()).toBe('清空选择')
    await button.trigger('click')
    expect(wrapper.emitted('update:selected')?.[1]).toEqual([[]])
  })

  it('先全选再过滤时把隐藏行移出选中，只保留可见行', async () => {
    const wrapper = factory([
      scan(),
      scan({ ip: '2.2.2.2', latencyStr: '30ms' }),
      scan({ ip: '3.3.3.3', latencyStr: '40ms' }),
    ])

    // 无过滤时全选三行。
    await wrapper.get('.scan-results__toggle').trigger('click')
    expect(wrapper.emitted('update:selected')?.[0]).toEqual([
      ['1.1.1.1', '2.2.2.2', '3.3.3.3'],
    ])

    // 模拟父组件回写 v-model:selected。
    await wrapper.setProps({ selected: ['1.1.1.1', '2.2.2.2', '3.3.3.3'] })

    // 延迟上限 20ms：仅 1.1.1.1 可见，隐藏行必须移出选中，否则会进入测试目标。
    wrapper.findComponent(NumberField).vm.$emit('update:modelValue', 20)
    await wrapper.vm.$nextTick()
    expect(wrapper.emitted('update:selected')?.[1]).toEqual([['1.1.1.1']])
  })

  it('过滤隐藏全部行时按钮仍可点击并清空残留选中', async () => {
    const wrapper = factory([scan({ latencyStr: '30ms' })], ['1.1.1.1'])

    // 延迟严格小于 10ms 不含 30ms 行 → 无可见行；按钮不应因“无可见行”禁用。
    wrapper.findComponent(NumberField).vm.$emit('update:modelValue', 10)
    await wrapper.vm.$nextTick()

    const button = wrapper.get('.scan-results__toggle')
    expect(button.attributes('disabled')).toBeUndefined()
    expect(button.text()).toBe('全选')
    await button.trigger('click')
    expect(wrapper.emitted('update:selected')).toContainEqual([[]])
  })

  it('全部已选时按钮为“清空选择”，点击清空', async () => {
    const wrapper = factory(
      [scan(), scan({ ip: '2.2.2.2', latencyStr: '30ms' })],
      ['1.1.1.1', '2.2.2.2'],
    )
    const button = wrapper.get('.scan-results__toggle')
    expect(button.text()).toBe('清空选择')
    await button.trigger('click')
    expect(wrapper.emitted('update:selected')?.[0]).toEqual([[]])
  })

  it('扫描结果被替换/裁剪时移除已不存在的 IP', async () => {
    const wrapper = factory(
      [scan(), scan({ ip: '2.2.2.2', latencyStr: '30ms' })],
      ['1.1.1.1', '2.2.2.2'],
    )
    // 初始选中均为现存 IP，不应触发收敛。
    expect(wrapper.emitted('update:selected')).toBeUndefined()

    // 结果被替换为仅保留 2.2.2.2：1.1.1.1 已不存在，应收敛移除。
    await wrapper.setProps({ results: [scan({ ip: '2.2.2.2', latencyStr: '30ms' })] })
    expect(wrapper.emitted('update:selected')?.[0]).toEqual([['2.2.2.2']])
  })
})

describe('ScanResultsTable IP 复制', () => {
  it('点击 IP 复制 ip:port / [ip]:port，title 同步且不切换勾选', async () => {
    const wrapper = factory([
      scan({ ip: '1.1.1.1', port: 443 }),
      scan({ ip: '2001:db8::1', port: 8443, latencyStr: '20ms' }),
    ])
    const buttons = wrapper.findAll('.official-ip')
    expect(buttons[0].attributes('title')).toBe('复制 1.1.1.1:443')
    expect(buttons[1].attributes('title')).toBe('复制 [2001:db8::1]:8443')

    await buttons[0].trigger('click')
    await buttons[1].trigger('click')
    expect(wrapper.emitted('copy')).toEqual([['1.1.1.1:443'], ['[2001:db8::1]:8443']])
    // 复制按钮使用 click.stop，不触发整行点击切换勾选。
    expect(wrapper.emitted('update:selected')).toBeUndefined()
  })

  it('端口缺失时回退纯 IP', async () => {
    const wrapper = factory([{ ...scan(), port: undefined as unknown as number }])
    const button = wrapper.get('.official-ip')
    expect(button.attributes('title')).toBe('复制 1.1.1.1')
    await button.trigger('click')
    expect(wrapper.emitted('copy')).toEqual([['1.1.1.1']])
  })
})
