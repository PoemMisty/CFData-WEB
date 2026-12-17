import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import UiSwitchField from './UiSwitchField.vue'

describe('UiSwitchField', () => {
  it('双段文案为“关闭/开启”，点击在两种状态间切换', async () => {
    const wrapper = mount(UiSwitchField, { props: { modelValue: false, label: '启用 TLS' } })
    const button = wrapper.get('button')
    expect(button.attributes('aria-checked')).toBe('false')
    expect(wrapper.get('.ui-switch-field__segment--off').text()).toBe('关闭')
    expect(wrapper.get('.ui-switch-field__segment--on').text()).toBe('开启')
    // 关闭态：关闭段高亮，滑块未位移。
    expect(wrapper.get('.ui-switch-field__segment--off').classes()).toContain('is-active')
    expect(wrapper.get('.ui-switch-field__segment--on').classes()).not.toContain('is-active')
    expect(button.classes()).not.toContain('is-checked')

    await button.trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual([true])

    await wrapper.setProps({ modelValue: true })
    expect(wrapper.get('button').attributes('aria-checked')).toBe('true')
    expect(wrapper.get('button').classes()).toContain('is-checked')
    expect(wrapper.get('.ui-switch-field__segment--on').classes()).toContain('is-active')
    expect(wrapper.get('.ui-switch-field__segment--off').classes()).not.toContain('is-active')
    await wrapper.get('button').trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[1]).toEqual([false])
  })

  it('点击字段名同样切换；disabled 时字段名与按钮都不触发', async () => {
    const wrapper = mount(UiSwitchField, { props: { modelValue: false, label: '启用 TLS' } })
    await wrapper.get('.ui-switch-field__label').trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([[true]])

    const disabled = mount(UiSwitchField, {
      props: { modelValue: false, label: '启用 TLS', disabled: true },
    })
    await disabled.get('.ui-switch-field__label').trigger('click')
    await disabled.get('button').trigger('click')
    expect(disabled.emitted('update:modelValue')).toBeUndefined()
    expect(disabled.get('button').attributes('disabled')).toBeDefined()
    // 根节点带 is-disabled，用于把字段名降为禁用色并切换光标。
    expect(disabled.classes()).toContain('is-disabled')
  })

  it('role/aria 关联字段名与提示，提示位于控件之后', () => {
    const wrapper = mount(UiSwitchField, {
      props: { modelValue: true, label: '精简表格', hint: '仅影响结果表列显示。' },
    })
    const button = wrapper.get('button')
    const label = wrapper.get('.ui-switch-field__label')
    const hint = wrapper.get('.ui-switch-field__hint')
    expect(button.attributes('role')).toBe('switch')
    expect(button.element.tagName).toBe('BUTTON')
    expect(button.attributes('aria-checked')).toBe('true')
    expect(button.attributes('aria-labelledby')).toBe(label.attributes('id'))
    expect(button.attributes('aria-describedby')).toBe(hint.attributes('id'))
    expect(label.text()).toBe('精简表格')
    expect(hint.text()).toBe('仅影响结果表列显示。')
    const children = Array.from(wrapper.element.children)
    expect(children.indexOf(button.element)).toBeLessThan(children.indexOf(hint.element))
  })

  it('无 hint 时省略 aria-describedby 与提示节点', () => {
    const wrapper = mount(UiSwitchField, { props: { modelValue: false, label: '启用 TLS' } })
    expect(wrapper.get('button').attributes('aria-describedby')).toBeUndefined()
    expect(wrapper.find('.ui-switch-field__hint').exists()).toBe(false)
  })
})
