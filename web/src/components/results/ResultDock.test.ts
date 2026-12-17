import { afterEach, describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import ResultDock from './ResultDock.vue'

const wrappers: ReturnType<typeof mount>[] = []

afterEach(() => {
  for (const wrapper of wrappers.splice(0)) {
    wrapper.unmount()
  }
})

function mountDock(props: { visible: boolean; label?: string }, slot = '<button type="button">清空结果</button>') {
  const view = mount(ResultDock, {
    props,
    slots: { default: slot },
    attachTo: document.body,
  })
  wrappers.push(view)
  return view
}

describe('ResultDock', () => {
  it('visible 为 false 时不渲染悬浮按钮', () => {
    const view = mountDock({ visible: false })

    expect(view.find('.result-dock').exists()).toBe(false)
    expect(view.find('.result-dock__fab').exists()).toBe(false)
  })

  it('visible 为 true 时只显示圆形按钮，操作菜单默认收起', () => {
    const view = mountDock({ visible: true })

    const fab = view.get('.result-dock__fab')
    expect(fab.attributes('aria-label')).toBe('结果操作')
    expect(fab.attributes('aria-expanded')).toBe('false')
    expect(view.find('.result-dock__menu').exists()).toBe(false)
  })

  it('点击圆形按钮展开操作菜单并渲染插槽按钮', async () => {
    const view = mountDock({ visible: true })

    await view.get('.result-dock__fab').trigger('click')

    const fab = view.get('.result-dock__fab')
    expect(fab.attributes('aria-expanded')).toBe('true')
    const menu = view.get('.result-dock__menu')
    expect(menu.attributes('role')).toBe('group')
    expect(menu.text()).toContain('清空结果')
  })

  it('点击菜单内操作后自动收起并同步把焦点还给圆形按钮', async () => {
    const view = mountDock({ visible: true })
    await view.get('.result-dock__fab').trigger('click')

    await view.get('.result-dock__menu button').trigger('click')

    expect(view.find('.result-dock__menu').exists()).toBe(false)
    expect(view.get('.result-dock__fab').attributes('aria-expanded')).toBe('false')
    // 菜单项随收起卸载前先归还 FAB 焦点，供后续弹窗记录有效归还目标。
    expect(document.activeElement).toBe(view.get('.result-dock__fab').element)
  })

  it('按 Esc 收起菜单并把焦点还给圆形按钮', async () => {
    const view = mountDock({ visible: true })
    await view.get('.result-dock__fab').trigger('click')
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await view.vm.$nextTick()

    expect(view.find('.result-dock__menu').exists()).toBe(false)
    expect(document.activeElement).toBe(view.get('.result-dock__fab').element)
  })

  it('点击外部区域收起菜单', async () => {
    const view = mountDock({ visible: true })
    await view.get('.result-dock__fab').trigger('click')

    document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }))
    await view.vm.$nextTick()

    expect(view.find('.result-dock__menu').exists()).toBe(false)
  })

  it('visible 由 true 变 false 时收起菜单', async () => {
    const view = mountDock({ visible: true })
    await view.get('.result-dock__fab').trigger('click')

    await view.setProps({ visible: false })

    expect(view.find('.result-dock').exists()).toBe(false)
  })

  it('自定义 label 同时用于按钮与菜单的无障碍标签', async () => {
    const view = mountDock({ visible: true, label: '非标结果操作' })
    await view.get('.result-dock__fab').trigger('click')

    expect(view.get('.result-dock__fab').attributes('aria-label')).toBe('非标结果操作')
    expect(view.get('.result-dock__menu').attributes('aria-label')).toBe('非标结果操作')
  })
})
