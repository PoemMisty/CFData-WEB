import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import UiTextarea from './UiTextarea.vue'

describe('UiTextarea', () => {
  it('错误态渲染内联错误并用 aria-invalid/aria-describedby 关联，错误顶替 hint', () => {
    const wrapper = mount(UiTextarea, {
      props: {
        modelValue: '1.1.1.1',
        label: '混合输入',
        hint: '每行一个目标',
        error: '混合输入超过 8 MiB 上限',
      },
    })
    const textarea = wrapper.get('textarea')
    expect(textarea.attributes('aria-invalid')).toBe('true')
    const describedBy = textarea.attributes('aria-describedby')
    expect(describedBy).toBeTruthy()
    const message = wrapper.get(`#${describedBy}`)
    expect(message.text()).toBe('混合输入超过 8 MiB 上限')
    expect(wrapper.text()).not.toContain('每行一个目标')
    expect(wrapper.classes()).toContain('ui-textarea--invalid')
  })

  it('无错误时提示经 aria-describedby 关联且 aria-invalid=false', () => {
    const wrapper = mount(UiTextarea, {
      props: { modelValue: '', label: '混合输入', hint: '每行一个目标' },
    })
    const textarea = wrapper.get('textarea')
    expect(textarea.attributes('aria-invalid')).toBe('false')
    const describedBy = textarea.attributes('aria-describedby')
    expect(wrapper.get(`#${describedBy}`).text()).toBe('每行一个目标')
  })

  it('组件 attrs 透传到单根容器（供 data-path 定位）且输入触发更新事件', async () => {
    const wrapper = mount(UiTextarea, {
      props: { modelValue: '' },
      attrs: { 'data-path': 'nsb.mixed' },
    })
    expect(wrapper.attributes('data-path')).toBe('nsb.mixed')
    await wrapper.get('textarea').setValue('2.2.2.2')
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual(['2.2.2.2'])
  })
})
