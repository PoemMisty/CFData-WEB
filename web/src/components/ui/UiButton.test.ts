import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import UiButton from './UiButton.vue'

/** 借临时可聚焦元素把焦点交给 body，模拟禁用按钮失去焦点。 */
function focusToBody(): void {
  const scratch = document.createElement('button')
  document.body.appendChild(scratch)
  scratch.focus()
  scratch.blur()
  scratch.remove()
}

describe('UiButton', () => {
  it('渲染默认主按钮与插槽内容', () => {
    const wrapper = mount(UiButton, { slots: { default: '开始扫描' } })
    const button = wrapper.get('button')
    expect(button.classes()).toContain('ui-button--primary')
    expect(button.classes()).toContain('ui-button--md')
    expect(button.text()).toContain('开始扫描')
    expect(button.attributes('type')).toBe('button')
  })

  it('点击后抛出 click 事件', async () => {
    const wrapper = mount(UiButton)
    await wrapper.get('button').trigger('click')
    expect(wrapper.emitted('click')).toHaveLength(1)
  })

  it('loading 时禁用、显示指示器且不抛事件', async () => {
    const wrapper = mount(UiButton, { props: { loading: true }, slots: { default: '提交' } })
    const button = wrapper.get('button')
    expect(button.attributes('disabled')).toBeDefined()
    expect(button.attributes('aria-busy')).toBe('true')
    expect(wrapper.find('.ui-spinner').exists()).toBe(true)
    await button.trigger('click')
    expect(wrapper.emitted('click')).toBeUndefined()
  })

  it('键盘激活后 loading 结束恢复被移走的焦点', async () => {
    const wrapper = mount(UiButton, { attachTo: document.body, slots: { default: '提交' } })
    const element = wrapper.get('button').element as HTMLButtonElement
    element.focus()
    // 键盘（Enter/Space）激活的 click.detail===0，才允许结束后回焦。
    element.dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 0 }))
    await nextTick()

    await wrapper.setProps({ loading: true })
    focusToBody()
    expect(document.activeElement).toBe(document.body)

    await wrapper.setProps({ loading: false })
    await flushPromises()
    expect(document.activeElement).toBe(element)
    wrapper.unmount()
  })

  it('loading 中焦点移到其它元素后不夺回', async () => {
    const wrapper = mount(UiButton, { attachTo: document.body, slots: { default: '提交' } })
    const element = wrapper.get('button').element as HTMLButtonElement
    const other = document.createElement('button')
    document.body.appendChild(other)
    element.focus()
    element.dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 0 }))
    await nextTick()

    await wrapper.setProps({ loading: true })
    other.focus()
    await wrapper.setProps({ loading: false })
    await flushPromises()
    expect(document.activeElement).toBe(other)
    other.remove()
    wrapper.unmount()
  })

  it('loading 中点击背景后不夺回焦点', async () => {
    const wrapper = mount(UiButton, { attachTo: document.body, slots: { default: '提交' } })
    const element = wrapper.get('button').element as HTMLButtonElement
    element.focus()
    element.dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 0 }))
    await nextTick()

    await wrapper.setProps({ loading: true })
    // 按钮外 pointerdown（点击背景）后焦点落到 body，结束后不得抢回。
    document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }))
    focusToBody()
    expect(document.activeElement).toBe(document.body)

    await wrapper.setProps({ loading: false })
    await flushPromises()
    expect(document.activeElement).not.toBe(element)
    wrapper.unmount()
  })

  it('卸载时移除 loading 期间挂载的 pointerdown 监听', async () => {
    const wrapper = mount(UiButton, { attachTo: document.body, slots: { default: '提交' } })
    const addSpy = vi.spyOn(document, 'addEventListener')
    const removeSpy = vi.spyOn(document, 'removeEventListener')
    try {
      await wrapper.setProps({ loading: true })
      const added = addSpy.mock.calls.find(([type]) => type === 'pointerdown')
      expect(added).toBeDefined()
      const handler = added?.[1]
      // loading 未结束（监听仍挂载）时卸载，应按同一函数引用与捕获标志移除监听。
      wrapper.unmount()
      const removed = removeSpy.mock.calls.find(
        ([type, listener]) => type === 'pointerdown' && listener === handler,
      )
      expect(removed).toBeDefined()
      expect(removed?.[2]).toBe(true)
    } finally {
      addSpy.mockRestore()
      removeSpy.mockRestore()
    }
  })

  it('disabled 时不抛事件', async () => {
    const wrapper = mount(UiButton, { props: { disabled: true } })
    await wrapper.get('button').trigger('click')
    expect(wrapper.emitted('click')).toBeUndefined()
  })
})
