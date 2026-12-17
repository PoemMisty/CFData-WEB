import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import NetworkSettings from './NetworkSettings.vue'
import { useConnectionStore } from '../../stores/connection'
import { useProxyStore } from '../../stores/proxy'
import type { WsClient } from '../../lib/ws/client'
import type { ConfigFile } from '../../lib/ws/protocol'

/** 仅 network 字段参与本组件行为，其余字段填充默认值以满足类型。 */
function makeConfig(proxy = ''): ConfigFile {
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
    network: { dns: '', dnsForced: false, proxy },
  }
}

/** 构造带可控 request 的假客户端。 */
function fakeClient(request: (type: string, data?: unknown) => Promise<unknown>): WsClient {
  return { request } as unknown as WsClient
}

let pinia: Pinia

beforeEach(() => {
  pinia = createPinia()
  setActivePinia(pinia)
})

/** 挂载网络设置组件（默认已连接）。 */
function mountView(config = makeConfig()) {
  return mount(NetworkSettings, {
    props: { config, errors: {} },
    global: { plugins: [pinia] },
  })
}

describe('NetworkSettings', () => {
  it('读取当前代理显示生效值、脱敏 userinfo 并给出 role=status 反馈', async () => {
    useConnectionStore().status = 'open'
    const request = vi.fn(async () => ({ proxy: 'socks5://user:secret@127.0.0.1:1080' }))
    useProxyStore().setClient(fakeClient(request))

    const wrapper = mountView()
    await wrapper.get('.network-proxy__read').trigger('click')
    await flushPromises()

    expect(request).toHaveBeenCalledWith('proxy/get')
    expect(wrapper.text()).toContain('socks5://****@127.0.0.1:1080')
    expect(wrapper.text()).not.toContain('secret')
    expect(wrapper.get('[role="status"]').text()).toContain('已读取当前代理')
    wrapper.unmount()
  })

  it('读取进行中读取按钮 loading、应用按钮禁用但不转 spinner', async () => {
    useConnectionStore().status = 'open'
    let release: (value: unknown) => void = () => {}
    useProxyStore().setClient(
      fakeClient(
        () =>
          new Promise((resolve) => {
            release = resolve
          }),
      ),
    )

    const wrapper = mountView()
    await wrapper.get('.network-proxy__read').trigger('click')
    await flushPromises()

    expect(wrapper.get('.network-proxy__read').attributes('aria-busy')).toBe('true')
    expect(wrapper.get('.network-proxy__apply').attributes('aria-busy')).toBe('false')
    expect(
      (wrapper.get('.network-proxy__apply').element as HTMLButtonElement).disabled,
    ).toBe(true)

    release({ proxy: '' })
    await flushPromises()
    expect(wrapper.get('.network-proxy__read').attributes('aria-busy')).toBe('false')
    expect(
      (wrapper.get('.network-proxy__apply').element as HTMLButtonElement).disabled,
    ).toBe(false)
    wrapper.unmount()
  })

  it('应用进行中应用按钮 loading、读取按钮禁用但不转 spinner', async () => {
    useConnectionStore().status = 'open'
    let release: (value: unknown) => void = () => {}
    useProxyStore().setClient(
      fakeClient(
        () =>
          new Promise((resolve) => {
            release = resolve
          }),
      ),
    )

    const wrapper = mountView(makeConfig('socks5://10.0.0.1:1080'))
    await wrapper.get('.network-proxy__apply').trigger('click')
    await flushPromises()

    expect(wrapper.get('.network-proxy__apply').attributes('aria-busy')).toBe('true')
    expect(wrapper.get('.network-proxy__read').attributes('aria-busy')).toBe('false')
    expect(
      (wrapper.get('.network-proxy__read').element as HTMLButtonElement).disabled,
    ).toBe(true)

    release({ success: true })
    await flushPromises()
    expect(wrapper.get('.network-proxy__apply').attributes('aria-busy')).toBe('false')
    expect(
      (wrapper.get('.network-proxy__read').element as HTMLButtonElement).disabled,
    ).toBe(false)
    wrapper.unmount()
  })

  it('应用当前输入并展示成功回执', async () => {
    useConnectionStore().status = 'open'
    const request = vi.fn(async () => ({ success: true, message: '已应用' }))
    useProxyStore().setClient(fakeClient(request))

    const wrapper = mountView(makeConfig('socks5://10.0.0.1:1080'))
    await wrapper.get('.network-proxy__apply').trigger('click')
    await flushPromises()

    expect(request).toHaveBeenCalledWith('proxy/set', { proxy: 'socks5://10.0.0.1:1080' })
    expect(wrapper.get('.network-proxy__status').text()).toContain('代理已应用')
    expect(wrapper.text()).toContain('socks5://10.0.0.1:1080')
    wrapper.unmount()
  })

  it('应用成功后再读取展示读取反馈且保留应用回执', async () => {
    useConnectionStore().status = 'open'
    const request = vi.fn(async (type: string) => {
      if (type === 'proxy/get') {
        return { proxy: 'socks5://10.0.0.1:1080' }
      }
      return { success: true, message: '已应用' }
    })
    useProxyStore().setClient(fakeClient(request))

    const wrapper = mountView(makeConfig('socks5://10.0.0.1:1080'))
    await wrapper.get('.network-proxy__apply').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role="status"]').text()).toContain('代理已应用')

    await wrapper.get('.network-proxy__read').trigger('click')
    await flushPromises()

    expect(wrapper.get('[role="status"]').text()).toContain('已读取当前代理')
    expect(useProxyStore().lastSaved).toEqual({ success: true, message: '已应用' })
    wrapper.unmount()
  })

  it('应用失败展示 role=alert 错误', async () => {
    useConnectionStore().status = 'open'
    const request = vi.fn(async () => ({ success: false, message: '代理不可用' }))
    useProxyStore().setClient(fakeClient(request))

    const wrapper = mountView(makeConfig('socks5://10.0.0.1:1080'))
    await wrapper.get('.network-proxy__apply').trigger('click')
    await flushPromises()

    const alert = wrapper.get('[role="alert"]')
    expect(alert.text()).toContain('应用失败')
    expect(alert.text()).toContain('代理不可用')
    wrapper.unmount()
  })

  it('读取异常展示错误文本', async () => {
    useConnectionStore().status = 'open'
    const request = vi.fn(async () => {
      throw new Error('读取超时')
    })
    useProxyStore().setClient(fakeClient(request))

    const wrapper = mountView()
    await wrapper.get('.network-proxy__read').trigger('click')
    await flushPromises()

    expect(wrapper.get('[role="alert"]').text()).toContain('读取超时')
    wrapper.unmount()
  })

  it('读取失败后应用进行中不显示“已读取当前代理”成功态', async () => {
    useConnectionStore().status = 'open'
    let release: (value: unknown) => void = () => {}
    useProxyStore().setClient(
      fakeClient((type) => {
        if (type === 'proxy/get') {
          return Promise.reject(new Error('读取超时'))
        }
        return new Promise((resolve) => {
          release = resolve
        })
      }),
    )

    const wrapper = mountView(makeConfig('socks5://10.0.0.1:1080'))
    await wrapper.get('.network-proxy__read').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('读取超时')

    await wrapper.get('.network-proxy__apply').trigger('click')
    await flushPromises()
    // 应用进行中不得把上一次读取失败掩盖为“已读取当前代理”成功态。
    expect(wrapper.text()).not.toContain('已读取当前代理')
    expect(wrapper.find('.network-proxy__status').exists()).toBe(false)

    release({ success: true })
    await flushPromises()
    wrapper.unmount()
  })

  it('强制 DNS 开关为只读兼容项，不再暗示回退系统', async () => {
    const wrapper = mountView(makeConfig())

    const toggle = wrapper.get('[role="switch"]')
    expect((toggle.element as HTMLButtonElement).disabled).toBe(true)
    const text = wrapper.text()
    expect(text).toContain('强制使用自定义 DNS（兼容项）')
    expect(text).toContain('全平台始终强制使用配置 DNS')
    expect(text).not.toContain('回退系统')

    // 点击禁用开关不应触发 update，避免死绑定改变 dnsForced。
    await toggle.trigger('click')
    expect(wrapper.emitted('update')).toBeUndefined()
    wrapper.unmount()
  })

  it('未连接时禁用并提示', () => {
    useConnectionStore().status = 'idle'
    const wrapper = mountView()

    expect((wrapper.get('.network-proxy__read').element as HTMLButtonElement).disabled).toBe(true)
    expect((wrapper.get('.network-proxy__apply').element as HTMLButtonElement).disabled).toBe(true)
    expect(wrapper.text()).toContain('未连接')
    wrapper.unmount()
  })
})
