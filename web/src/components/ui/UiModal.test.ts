import { afterEach, describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { h, nextTick } from 'vue'
import UiModal from './UiModal.vue'
import { registerOverlay } from '../../lib/overlay'
import { lockScroll } from '../../lib/scrollLock'

afterEach(() => {
  document.body.innerHTML = ''
  document.body.style.overflow = ''
})

describe('UiModal', () => {
  it('打开时通过 Teleport 渲染对话框', async () => {
    const wrapper = mount(UiModal, {
      props: { open: true, title: '确认操作' },
      attachTo: document.body,
    })
    await nextTick()
    const dialog = document.body.querySelector('[role="dialog"]')
    expect(dialog).not.toBeNull()
    expect(dialog?.getAttribute('aria-label')).toBe('确认操作')
    wrapper.unmount()
  })

  it('按下 Esc 触发 close', async () => {
    const wrapper = mount(UiModal, { props: { open: true }, attachTo: document.body })
    await nextTick()
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
  })

  it('点击遮罩触发 close，点击面板不触发', async () => {
    const wrapper = mount(UiModal, { props: { open: true }, attachTo: document.body })
    await nextTick()
    const overlay = document.body.querySelector('.ui-modal') as HTMLElement
    const panel = document.body.querySelector('.ui-modal__panel') as HTMLElement
    panel.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    expect(wrapper.emitted('close')).toBeUndefined()
    overlay.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
  })

  it('关闭时恢复 body 滚动状态', async () => {
    const wrapper = mount(UiModal, { props: { open: true }, attachTo: document.body })
    await nextTick()
    expect(document.body.style.overflow).toBe('hidden')
    await wrapper.setProps({ open: false })
    await nextTick()
    expect(document.body.style.overflow).toBe('')
    wrapper.unmount()
  })

  it('打开后焦点在面板内，关闭后回到触发元素', async () => {
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()
    expect(document.activeElement).toBe(trigger)

    const wrapper = mount(UiModal, { props: { open: true }, attachTo: document.body })
    await nextTick()
    await nextTick()
    const panel = document.body.querySelector('.ui-modal__panel') as HTMLElement
    expect(panel.contains(document.activeElement)).toBe(true)

    await wrapper.setProps({ open: false })
    await nextTick()
    expect(document.activeElement).toBe(trigger)
    wrapper.unmount()
  })

  it('Tab/Shift+Tab 在面板内循环', async () => {
    const wrapper = mount(UiModal, {
      props: { open: true },
      attachTo: document.body,
      slots: { default: () => h('button', { class: 'custom-focus' }, '确定') },
    })
    await nextTick()

    const close = document.body.querySelector('.ui-modal__close') as HTMLElement
    const custom = document.body.querySelector('.custom-focus') as HTMLElement
    expect(close).not.toBeNull()
    expect(custom).not.toBeNull()

    // 最后一个元素继续 Tab 应回到第一个。
    custom.focus()
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab' }))
    expect(document.activeElement).toBe(close)

    // 第一个元素 Shift+Tab 应回到最后一个。
    close.focus()
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true }))
    expect(document.activeElement).toBe(custom)

    wrapper.unmount()
  })

  it('开放状态下卸载会恢复滚动并归还焦点', async () => {
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()

    const wrapper = mount(UiModal, { props: { open: true }, attachTo: document.body })
    await nextTick()
    await nextTick()
    expect(document.body.style.overflow).toBe('hidden')
    expect(document.activeElement).not.toBe(trigger)

    wrapper.unmount()
    expect(document.body.style.overflow).toBe('')
    expect(document.activeElement).toBe(trigger)
  })

  it('与下层抽屉覆盖层叠加时 Esc 只关闭模态，下层随后接管', async () => {
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()

    // 模拟已打开的抽屉：注册下层覆盖层并持有一把滚动锁。
    const lowerEscape = vi.fn()
    const offLower = registerOverlay({ onEscape: lowerEscape })
    const releaseLowerLock = lockScroll()
    const wrapper = mount(UiModal, { props: { open: true }, attachTo: document.body })
    await nextTick()

    // 模态位于栈顶：Esc 只触发模态关闭，下层保持打开。
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(wrapper.emitted('close')).toHaveLength(1)
    expect(lowerEscape).not.toHaveBeenCalled()

    // 父组件关闭模态后：焦点归还，抽屉仍持有滚动锁，下层恢复栈顶。
    await wrapper.setProps({ open: false })
    await nextTick()
    expect(document.body.style.overflow).toBe('hidden')
    expect(document.activeElement).toBe(trigger)

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(lowerEscape).toHaveBeenCalledTimes(1)
    expect(wrapper.emitted('close')).toHaveLength(1)

    releaseLowerLock()
    expect(document.body.style.overflow).toBe('')
    offLower()
    wrapper.unmount()
  })
})
