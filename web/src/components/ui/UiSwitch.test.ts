import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import UiSwitch from './UiSwitch.vue'

describe('UiSwitch', () => {
  it('关闭时点击请求开启', async () => {
    const wrapper = mount(UiSwitch, { props: { modelValue: false, label: '后台任务' } })
    const button = wrapper.get('button')
    expect(button.attributes('aria-checked')).toBe('false')
    await button.trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual([true])
  })

  it('开启时点击请求关闭', async () => {
    const wrapper = mount(UiSwitch, { props: { modelValue: true } })
    const button = wrapper.get('button')
    expect(button.attributes('aria-checked')).toBe('true')
    await button.trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual([false])
  })

  it('disabled 时不抛事件', async () => {
    const wrapper = mount(UiSwitch, { props: { modelValue: false, disabled: true } })
    await wrapper.get('button').trigger('click')
    expect(wrapper.emitted('update:modelValue')).toBeUndefined()
  })

  it('点击标签同样切换，且只触发一次', async () => {
    const wrapper = mount(UiSwitch, { props: { modelValue: false, label: '后台任务' } })
    await wrapper.get('.ui-switch__label').trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([[true]])
  })

  it('disabled 时点击标签不触发', async () => {
    const wrapper = mount(UiSwitch, {
      props: { modelValue: false, label: '后台任务', disabled: true },
    })
    await wrapper.get('.ui-switch__label').trigger('click')
    expect(wrapper.emitted('update:modelValue')).toBeUndefined()
  })

  it('渲染 hint 并与开关建立 aria-describedby 关联', () => {
    const wrapper = mount(UiSwitch, {
      props: { modelValue: false, label: '后台任务', hint: '开启后任务在后台运行。' },
    })
    const hint = wrapper.get('.ui-switch__hint')
    expect(hint.text()).toBe('开启后任务在后台运行。')
    expect(wrapper.get('button').attributes('aria-describedby')).toBe(hint.attributes('id'))
  })
})
