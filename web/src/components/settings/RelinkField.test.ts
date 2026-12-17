import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import RelinkField from './RelinkField.vue'
import { AUTO_RELINK_HOST, DEFAULT_RELINK_HOST } from '../../lib/nsb'

/** 挂载链路复验控件。 */
function mountField(relink: boolean, relinkHost: string) {
  return mount(RelinkField, { props: { relink, relinkHost } })
}

/** 读取最后一次 change 事件负载。 */
function lastChange(wrapper: ReturnType<typeof mountField>) {
  const events = wrapper.emitted('change') ?? []
  if (events.length === 0) {
    return undefined
  }
  return events[events.length - 1][0] as { relink: boolean; relinkHost: string }
}

describe('RelinkField', () => {
  it('启用且域名为代号 auto 时显示内置', () => {
    const wrapper = mountField(true, AUTO_RELINK_HOST)
    expect((wrapper.find('select').element as HTMLSelectElement).value).toBe('builtin')
    expect(wrapper.find('input').exists()).toBe(false)
  })

  it('启用且域名为旧字面内置域名时兼容显示内置', () => {
    const wrapper = mountField(true, DEFAULT_RELINK_HOST)
    expect((wrapper.find('select').element as HTMLSelectElement).value).toBe('builtin')
    expect(wrapper.find('input').exists()).toBe(false)
  })

  it('启用但域名为空时按内置展示', () => {
    const wrapper = mountField(true, '   ')
    expect((wrapper.find('select').element as HTMLSelectElement).value).toBe('builtin')
    expect(wrapper.find('input').exists()).toBe(false)
  })

  it('关闭状态显示关闭且切到内置写代号 auto', async () => {
    const wrapper = mountField(false, DEFAULT_RELINK_HOST)
    expect((wrapper.find('select').element as HTMLSelectElement).value).toBe('off')
    await wrapper.find('select').setValue('builtin')
    expect(lastChange(wrapper)).toEqual({ relink: true, relinkHost: AUTO_RELINK_HOST })
  })

  it('切到手动输入进入手动模式并上报空域名', async () => {
    const wrapper = mountField(true, AUTO_RELINK_HOST)
    await wrapper.find('select').setValue('manual')
    expect(lastChange(wrapper)).toEqual({ relink: true, relinkHost: '' })
    // 父组件回写空域名后仍保持手动模式（空值不即时改写）。
    await wrapper.setProps({ relinkHost: '' })
    expect((wrapper.find('select').element as HTMLSelectElement).value).toBe('manual')
    expect(wrapper.find('input').exists()).toBe(true)
  })

  it('手动输入值原样上报，输入清空后保持手动且域名为空', async () => {
    const wrapper = mountField(true, 'probe.custom')
    const input = wrapper.find('input')
    expect((input.element as HTMLInputElement).value).toBe('probe.custom')

    await input.setValue('probe.next')
    expect(lastChange(wrapper)).toEqual({ relink: true, relinkHost: 'probe.next' })

    await input.setValue('')
    expect(lastChange(wrapper)).toEqual({ relink: true, relinkHost: '' })
    // 编辑期不改写为空默认值，输入框仍可见。
    await wrapper.setProps({ relinkHost: '' })
    expect(wrapper.find('input').exists()).toBe(true)
  })

  it('手动输入 placeholder 为真实内置域名，避免误导', () => {
    const wrapper = mountField(true, 'probe.custom')
    const input = wrapper.find('input')
    expect((input.element as HTMLInputElement).placeholder).toBe(DEFAULT_RELINK_HOST)
  })

  it('关闭时保留当前域名', async () => {
    const wrapper = mountField(true, 'probe.custom')
    await wrapper.find('select').setValue('off')
    expect(lastChange(wrapper)).toEqual({ relink: false, relinkHost: 'probe.custom' })
  })

  it('重置按钮恢复内置代号 auto', async () => {
    const wrapper = mountField(false, 'probe.custom')
    await wrapper.find('.relink-field__reset').trigger('click')
    expect(lastChange(wrapper)).toEqual({ relink: true, relinkHost: AUTO_RELINK_HOST })
  })

  it('内置 hint 展示实际内置域名且文案不出现“公共探针”', () => {
    const wrapper = mountField(true, AUTO_RELINK_HOST)
    expect(wrapper.text()).toContain(DEFAULT_RELINK_HOST)
    expect(wrapper.text()).not.toContain(DEFAULT_RELINK_HOST + ' 之外')
    expect(wrapper.text()).not.toContain('公共探针')
  })
})
