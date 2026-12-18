import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import UiSelect from './UiSelect.vue'

/** 最小下拉选项，用于验证匹配与兜底渲染。 */
const OPTIONS = [
  { label: '443 (HTTPS，默认)', value: '443' },
  { label: '80 (HTTP)', value: '80' },
]

describe('UiSelect', () => {
  it('匹配选项时不渲染兜底项，值保持选中', () => {
    const wrapper = mount(UiSelect, {
      props: { modelValue: '443', options: OPTIONS, label: '端口' },
    })
    const select = wrapper.get('select').element as HTMLSelectElement
    expect(select.value).toBe('443')
    expect(wrapper.findAll('option')).toHaveLength(2)
    expect(wrapper.text()).not.toContain('不支持的选项')
  })

  it('非空不匹配值渲染禁用兜底项并保留原值，避免静默落空', () => {
    const wrapper = mount(UiSelect, {
      props: { modelValue: '1234', options: OPTIONS, label: '端口' },
    })
    const select = wrapper.get('select').element as HTMLSelectElement
    expect(select.value).toBe('1234')
    const options = wrapper.findAll('option')
    expect(options).toHaveLength(3)
    const fallback = options.find((option) => option.text() === '不支持的选项：1234')
    expect(fallback?.exists()).toBe(true)
    expect(fallback?.attributes('disabled')).toBeDefined()
    expect(select.options[select.selectedIndex]?.text).toBe('不支持的选项：1234')
  })

  it('支持自定义兜底文案', () => {
    const wrapper = mount(UiSelect, {
      props: {
        modelValue: '1234',
        options: OPTIONS,
        fallbackLabel: (value: string) => `不支持的端口 ${value}`,
      },
    })
    expect(wrapper.get('select').element.value).toBe('1234')
    expect(wrapper.findAll('option').map((option) => option.text())).toContain('不支持的端口 1234')
  })

  it('空值配合 placeholder 时不追加兜底项', () => {
    const wrapper = mount(UiSelect, {
      props: { modelValue: '', options: OPTIONS, placeholder: '未指定' },
    })
    expect(wrapper.findAll('option')).toHaveLength(3)
    expect(wrapper.findAll('option').map((option) => option.text())).toContain('未指定')
    expect(wrapper.text()).not.toContain('不支持的选项')
  })

  it('用户选择合法选项时抛出更新事件', async () => {
    const wrapper = mount(UiSelect, {
      props: { modelValue: '1234', options: OPTIONS },
    })
    await wrapper.get('select').setValue('80')
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual(['80'])
  })
})
