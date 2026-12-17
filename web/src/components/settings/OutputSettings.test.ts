import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import OutputSettings from './OutputSettings.vue'
import NumberField from './NumberField.vue'
import type { ConfigFile } from '../../lib/ws/protocol'

/** 构造仅 output 参与本组件行为的完整配置。 */
function makeConfig(): ConfigFile {
  return {
    schema: 2,
    mode: 'official',
    cli: false,
    scan: { mode: 'tcping' },
    official: {
      ipType: 4,
      threads: 100,
      port: 443,
      delay: 500,
      dc: '',
      speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
    },
    nsb: {
      file: '',
      sourceURL: '',
      mixed: '',
      fallbackPort: 0,
      threads: 100,
      delay: 0,
      dc: '',
      tls: true,
      compact: true,
      relink: true,
      relinkHost: '',
      resultLimit: 1000,
      speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
    },
    compact: { enabled: false },
    runtime: { debug: 'false', progress: true, noColor: false, skipGeo: false },
    output: {
      export: {
        file: '',
        format: 'txt',
        fields: '',
        custom: '',
        ipType: 'all',
        qualified: 'all',
        v6Bracket: false,
        separator: '-',
        startRow: 1,
        endRow: 0,
        latencyMax: null,
        lossMax: null,
        speedMin: null,
      },
      github: {
        enabled: false,
        repo: '',
        branch: '',
        path: '',
        message: '',
        token: '',
        tokenFile: '',
        upload: '',
      },
      edgeTunnel: { enabled: false, host: '', password: '', mode: 'overwrite' },
    },
    network: { dns: '', dnsForced: false, proxy: '' },
  }
}

/** 按 data-path 找到对应 NumberField 组件。 */
function fieldByPath(wrapper: ReturnType<typeof mount>, path: string) {
  const field = wrapper
    .findAllComponents(NumberField)
    .find((item) => item.props('path') === path)
  if (!field) {
    throw new Error(`未找到 NumberField: ${path}`)
  }
  return field
}

describe('OutputSettings 数值筛选三键', () => {
  it('空输入回写 null，0 与正数原样回写', async () => {
    const wrapper = mount(OutputSettings, {
      props: { config: makeConfig(), errors: {} },
    })

    fieldByPath(wrapper, 'output.export.latencyMax').vm.$emit('update:modelValue', null)
    fieldByPath(wrapper, 'output.export.lossMax').vm.$emit('update:modelValue', 0)
    fieldByPath(wrapper, 'output.export.speedMin').vm.$emit('update:modelValue', 2.5)
    await wrapper.vm.$nextTick()

    const updates = wrapper.emitted('update') ?? []
    expect(updates).toContainEqual(['output.export.latencyMax', null])
    expect(updates).toContainEqual(['output.export.lossMax', 0])
    expect(updates).toContainEqual(['output.export.speedMin', 2.5])
  })

  it('用配置值回显三键输入框', async () => {
    const config = makeConfig()
    config.output.export.latencyMax = 120
    config.output.export.lossMax = 10
    config.output.export.speedMin = 1.5
    const wrapper = mount(OutputSettings, { props: { config, errors: {} } })
    await wrapper.vm.$nextTick()

    const value = (path: string): string =>
      (
        wrapper
          .find(`[data-path="${path}"] input`)
          .element as HTMLInputElement
      ).value
    expect(value('output.export.latencyMax')).toBe('120')
    expect(value('output.export.lossMax')).toBe('10')
    expect(value('output.export.speedMin')).toBe('1.5')

    // 外部回写 null 时清空输入。
    const next = makeConfig()
    await wrapper.setProps({ config: next })
    await wrapper.vm.$nextTick()
    expect(value('output.export.latencyMax')).toBe('')
    expect(value('output.export.lossMax')).toBe('')
    expect(value('output.export.speedMin')).toBe('')
  })

  it('展示校验错误文案', () => {
    const errors = {
      'output.export.latencyMax': '延迟上限必须为非负整数（留空或 0 表示关闭）',
      'output.export.lossMax': '丢包上限必须在 0 到 100 之间（留空表示关闭）',
      'output.export.speedMin': '网速下限必须为非负数（留空表示关闭）',
    }
    const wrapper = mount(OutputSettings, { props: { config: makeConfig(), errors } })

    expect(wrapper.text()).toContain(errors['output.export.latencyMax'])
    expect(wrapper.text()).toContain(errors['output.export.lossMax'])
    expect(wrapper.text()).toContain(errors['output.export.speedMin'])
  })
})
