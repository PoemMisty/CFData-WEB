import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import BasicSettings from './BasicSettings.vue'
import type { ConfigFile } from '../../lib/ws/protocol'

/** 构造仅基础分节参与本组件行为的完整配置。 */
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
        branch: 'main',
        path: '',
        message: '',
        token: '',
        tokenFile: '',
        upload: '',
      },
      edgeTunnel: { enabled: false, host: '', password: '', mode: 'overwrite' },
    },
    network: { dns: '223.5.5.5,8.8.8.8', dnsForced: false, proxy: '' },
  }
}

describe('BasicSettings', () => {
  it('展示调试日志路径并区分 error 与 all 语义', () => {
    const wrapper = mount(BasicSettings, {
      props: {
        config: makeConfig(),
        errors: {},
        debugLogPath: '/opt/cfdata/cfdata-debug.log',
      },
    })
    expect(wrapper.get('[data-testid="debug-log-path"]').text()).toContain(
      '调试日志路径（启用后写入）',
    )
    expect(wrapper.get('[data-testid="debug-log-path"]').text()).toContain(
      '/opt/cfdata/cfdata-debug.log',
    )
    const text = wrapper.text()
    expect(text).toContain('默认（关闭）')
    expect(text).toContain('仅错误/警告 (error)')
    expect(text).toContain('全部 (all)')
    expect(text).toContain('error 仅记录错误/警告')
    expect(text).toContain('all 记录全部日志')
    expect(text).toContain('空值按关闭处理并归一为 false')
  })

  it('未提供路径时不渲染路径行', () => {
    const wrapper = mount(BasicSettings, {
      props: { config: makeConfig(), errors: {} },
    })
    expect(wrapper.find('[data-testid="debug-log-path"]').exists()).toBe(false)
  })
})
