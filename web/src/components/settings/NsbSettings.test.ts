import { describe, expect, it, beforeEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import NsbSettings from './NsbSettings.vue'
import type { ConfigFile } from '../../lib/ws/protocol'

/** 构造完整配置，供非标设置组件读取 nsb 分节。 */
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
      relinkHost: 'auto',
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

describe('NsbSettings', () => {
  let pinia: ReturnType<typeof createPinia>

  beforeEach(() => {
    pinia = createPinia()
    setActivePinia(pinia)
  })

  it('nsb.mixed 字段带 data-path 与内联错误、aria 关联，可定位聚焦', () => {
    const wrapper = mount(NsbSettings, {
      props: {
        config: makeConfig(),
        errors: { 'nsb.mixed': '混合输入超过 8 MiB 上限' },
      },
      global: { plugins: [pinia] },
      attachTo: document.body,
    })
    const field = wrapper.get('[data-path="nsb.mixed"]')
    const textarea = field.get('textarea')
    expect(textarea.attributes('aria-invalid')).toBe('true')
    const describedBy = textarea.attributes('aria-describedby')
    expect(field.get(`#${describedBy}`).text()).toBe('混合输入超过 8 MiB 上限')

    // 模拟保存失败后的聚焦路径：data-path 容器内的原生控件可被直接聚焦。
    const element = textarea.element as HTMLTextAreaElement
    element.focus()
    expect(document.activeElement).toBe(element)
    wrapper.unmount()
  })

  it('编辑混合输入时向上抛出 nsb.mixed 更新路径', async () => {
    const wrapper = mount(NsbSettings, {
      props: { config: makeConfig(), errors: {} },
      global: { plugins: [pinia] },
    })
    const textarea = wrapper.get('[data-path="nsb.mixed"] textarea')
    await textarea.setValue('1.1.1.1:443')
    expect(wrapper.emitted('update')?.[0]).toEqual(['nsb.mixed', '1.1.1.1:443'])
  })
})
