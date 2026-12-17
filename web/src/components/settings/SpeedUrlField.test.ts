import { beforeEach, describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import SpeedUrlField from './SpeedUrlField.vue'
import { useResultsStore } from '../../stores/results'
import { SPEED_URL_AUTO, SPEED_URL_BUILTIN, SPEED_URL_CF } from '../../lib/speed'

/** 挂载组件并返回工厂；每个用例独立 pinia。 */
function mountField(modelValue: string) {
  const pinia = createPinia()
  setActivePinia(pinia)
  const wrapper = mount(SpeedUrlField, {
    props: { modelValue },
    global: { plugins: [pinia] },
  })
  return { wrapper, results: useResultsStore() }
}

/** 读取下拉全部选项文案。 */
function optionLabels(wrapper: ReturnType<typeof mountField>['wrapper']): string[] {
  return wrapper.findAll('option').map((option) => option.text())
}

describe('SpeedUrlField', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  it('自动地址显示自动选择且不展示自定义输入', () => {
    const { wrapper } = mountField('auto')
    expect((wrapper.find('select').element as HTMLSelectElement).value).toBe('auto')
    expect(wrapper.find('input').exists()).toBe(false)
    expect(optionLabels(wrapper)).toEqual(['自动选择', 'CF', '内置', '手动输入'])
  })

  it('选中 CF/内置 时上报固定地址，手动输入时上报空串', async () => {
    const { wrapper } = mountField('auto')
    await wrapper.find('select').setValue('cf')
    await wrapper.find('select').setValue('builtin')
    await wrapper.find('select').setValue('custom')

    const emitted = wrapper.emitted('update:modelValue') ?? []
    expect(emitted.map((entry) => entry[0])).toEqual([SPEED_URL_CF, SPEED_URL_BUILTIN, ''])
  })

  it('手动输入展示输入框并上报输入值', async () => {
    const { wrapper } = mountField('custom.example/x')
    const input = wrapper.find('input')
    expect(input.exists()).toBe(true)
    expect((input.element as HTMLInputElement).value).toBe('custom.example/x')

    await input.setValue('new.example/y')
    const emitted = wrapper.emitted('update:modelValue') ?? []
    expect(emitted[emitted.length - 1]?.[0]).toBe('new.example/y')
  })

  it('从内置切到手动输入时保持手动模式并展示空输入框', async () => {
    const { wrapper } = mountField(SPEED_URL_BUILTIN)
    const select = wrapper.find('select')
    await select.setValue('custom')
    // 即便上报空串，下拉仍保持手动输入且输入框可见。
    expect((select.element as HTMLSelectElement).value).toBe('custom')
    expect(wrapper.find('input').exists()).toBe(true)
    const emitted = wrapper.emitted('update:modelValue') ?? []
    expect(emitted[emitted.length - 1]?.[0]).toBe('')
  })

  it('重置按钮恢复自动选择', async () => {
    const { wrapper } = mountField(SPEED_URL_CF)
    const reset = wrapper.find('.speed-url-field__reset')
    await reset.trigger('click')
    const emitted = wrapper.emitted('update:modelValue') ?? []
    expect(emitted[emitted.length - 1]?.[0]).toBe(SPEED_URL_AUTO)
  })

  it('↺ 位于控件同行并由隐藏标签占位，切到手动模式仍保留', async () => {
    const { wrapper } = mountField(SPEED_URL_CF)
    const row = wrapper.find('.speed-url-field__row')
    const action = row.find('.speed-url-field__action')
    expect(row.find('.speed-url-field__select select').exists()).toBe(true)
    expect(action.find('.speed-url-field__action-label').attributes('aria-hidden')).toBe('true')
    expect(action.find('.speed-url-field__reset').exists()).toBe(true)

    // 手动模式：输入框在行下方渲染，行内 ↺ 与占位结构保持不变。
    await wrapper.find('select').setValue('custom')
    expect(wrapper.find('.speed-url-field__row .speed-url-field__reset').exists()).toBe(true)
    expect(wrapper.find('input').exists()).toBe(true)
  })

  it('已测不可用的内置项追加（不可用）后缀', async () => {
    const { wrapper, results } = mountField('auto')
    results.setSpeedUrl({
      ready: true,
      urls: [
        { url: SPEED_URL_CF, label: 'CF', available: false, tested: true },
        { url: SPEED_URL_BUILTIN, label: '内置', available: true, tested: true },
      ],
    })
    await wrapper.vm.$nextTick()
    const labels = optionLabels(wrapper)
    expect(labels[1]).toBe('CF（不可用）')
    expect(labels[2]).toBe('内置')
  })
})
