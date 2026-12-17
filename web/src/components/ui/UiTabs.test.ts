import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import UiTabs from './UiTabs.vue'

const items = [
  { label: '基础', value: 'basic' },
  { label: '官方', value: 'official' },
  { label: '网络', value: 'network' },
]

describe('UiTabs', () => {
  it('按 idPrefix 生成 tab id 与 aria-controls，并只让活动 tab 可聚焦', () => {
    const wrapper = mount(UiTabs, {
      props: { items, modelValue: 'official', idPrefix: 'settings-tabs' },
    })
    const tabs = wrapper.findAll('.ui-tabs__tab')

    expect(tabs[0].attributes('id')).toBe('settings-tabs-tab-basic')
    expect(tabs[0].attributes('aria-controls')).toBe('settings-tabs-panel-basic')
    expect(tabs[0].attributes('tabindex')).toBe('-1')
    expect(tabs[0].attributes('aria-selected')).toBe('false')

    expect(tabs[1].attributes('id')).toBe('settings-tabs-tab-official')
    expect(tabs[1].attributes('aria-controls')).toBe('settings-tabs-panel-official')
    expect(tabs[1].attributes('tabindex')).toBe('0')
    expect(tabs[1].attributes('aria-selected')).toBe('true')
  })

  it('方向键在标签间移动并选中', async () => {
    const wrapper = mount(UiTabs, {
      props: { items, modelValue: 'basic', idPrefix: 'x' },
    })
    const tabs = wrapper.findAll('.ui-tabs__tab')
    await tabs[0].trigger('keydown', { key: 'ArrowRight' })
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual(['official'])

    await tabs[0].trigger('keydown', { key: 'ArrowLeft' })
    // 从首个向左应回绕到最后一个。
    expect(wrapper.emitted('update:modelValue')?.[1]).toEqual(['network'])
  })
})
