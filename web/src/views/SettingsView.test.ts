import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { defineComponent, h } from 'vue'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { routes } from '../router'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useToastStore } from '../stores/toast'
import type { WsClient } from '../lib/ws/client'
import { NSB_UPLOAD_MAX_BYTES } from '../lib/nsbFile'
import type { ConfigFile } from '../lib/ws/protocol'

/** 与后端默认值一致的完整配置。 */
function fullConfig(): ConfigFile {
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
        file: 'cfdata-results',
        format: 'txt',
        fields: 'compact',
        custom: '',
        ipType: 'all',
        qualified: 'all',
        v6Bracket: true,
        separator: '-',
        startRow: 1,
        endRow: 20,
        latencyMax: null,
        lossMax: null,
        speedMin: null,
      },
      github: {
        enabled: false,
        repo: '',
        branch: 'main',
        path: '',
        message: 'update cfdata results',
        token: '',
        tokenFile: '',
        upload: '',
      },
      edgeTunnel: { enabled: false, host: '', password: '', mode: 'overwrite' },
    },
    network: { dns: '223.5.5.5,8.8.8.8', dnsForced: false, proxy: '' },
  }
}

/** 记录请求并回放响应的假客户端。 */
function createFakeClient(options: { versionError?: boolean } = {}): {
  client: WsClient
  request: ReturnType<typeof vi.fn>
  saved: ConfigFile[]
} {
  const saved: ConfigFile[] = []
  const request = vi.fn(async (type: string, data?: unknown) => {
    if (type === 'config/get') {
      return { config: fullConfig() }
    }
    if (type === 'config/save') {
      saved.push((data as { config: ConfigFile }).config)
      return { success: true, message: '已保存' }
    }
    if (type === 'config/reset') {
      return { success: true, deleted: ['cfdata-config.json'], missing: [], failed: [], reminder: '已重置' }
    }
    if (type === 'cache/clear') {
      return {
        success: true,
        deleted: ['ips-v4.txt'],
        missing: ['ips-v6.txt'],
        failed: [],
        reminder: '本地缓存已清理',
      }
    }
    if (type === 'system/version_check') {
      if (options.versionError) {
        // 模拟底层错误携带 URL/token，用于验证前端不展示内部细节。
        throw new Error('https://api.github.com/repos?token=topsecret')
      }
      return {
        current: 'v1.0.0',
        latest: 'v1.2.0',
        hasUpdate: true,
        url: 'https://github.com/PoemMisty/CFData-WEB/releases/tag/v1.2.0',
      }
    }
    return {}
  })
  // 提供连接 store 所需的生命周期最小契约，便于将 request 注入 connection.ensureClient()。
  const client = {
    request,
    onStatus: () => () => {},
    onProtocolError: () => () => {},
    status: 'idle',
    attempt: 0,
  } as unknown as WsClient
  return { client, request, saved }
}

let pinia: Pinia
let router: Router

beforeEach(async () => {
  pinia = createPinia()
  setActivePinia(pinia)
  router = createRouter({ history: createMemoryHistory(), routes })
  await router.push('/settings')
  await router.isReady()
})

afterEach(() => {
  document.body.innerHTML = ''
  document.body.style.overflow = ''
})

/**
 * 通过 RouterView 挂载设置页。
 *
 * 直接用 mount(SettingsView) 会因缺少活动路由记录而让 onBeforeRouteLeave 警告；
 * 这里渲染真实的 RouterView，保证离开守卫注册到正确实例。
 */
async function mountLoaded(options: { versionError?: boolean } = {}): Promise<{
  wrapper: VueWrapper
  configStore: ReturnType<typeof useConfigStore>
  request: ReturnType<typeof vi.fn>
  saved: ConfigFile[]
}> {
  const fake = createFakeClient(options)
  const configStore = useConfigStore()
  configStore.setClient(fake.client)
  // 注入连接 store，使 VersionSettings 的 ensureClient() 返回同一假客户端。
  useConnectionStore().setClient(fake.client)
  await configStore.load()

  const Host = defineComponent({ render: () => h(RouterView) })
  const wrapper = mount(Host, {
    global: { plugins: [pinia, router] },
    attachTo: document.body,
  })
  await flushPromises()
  return { wrapper, configStore, request: fake.request, saved: fake.saved }
}

// 本文件用例会加载完整设置页表单（多分页常驻 DOM）并挂载真实 RouterView；
// 在并行重负载/CI 下偶发超过 Vitest 默认 5s 超时（单跑 17/17 通过）。仅对本文件
// 套件放宽到 20s，避免全局提高 testTimeout 掩盖其他用例的性能退化。
describe('SettingsView', { timeout: 20000 }, () => {
  it('加载后渲染基础设置并回显官方端口', async () => {
    const { wrapper } = await mountLoaded()
    expect(wrapper.text()).toContain('基础设置')

    await wrapper.findAll('.ui-tabs__tab').find((tab) => tab.text() === '官方')!.trigger('click')
    await flushPromises()

    const port = wrapper.find('[data-path="official.port"] select').element as HTMLSelectElement
    expect(port.value).toBe('443')
    wrapper.unmount()
  })

  it('非法端口阻止保存、切到官方页并聚焦首个无效字段，同时展示页面级错误', async () => {
    const { wrapper, configStore, request } = await mountLoaded()
    configStore.updatePath('official.port', 0)

    await wrapper.get('.settings__save').trigger('click')
    await flushPromises()

    expect(request).not.toHaveBeenCalledWith('config/save', expect.anything())
    const alert = wrapper.find('[role="alert"]')
    expect(alert.exists()).toBe(true)
    expect(alert.text()).toContain('需要修正')
    const active = document.activeElement as HTMLElement | null
    expect(active?.tagName).toBe('SELECT')
    expect(active?.closest('[data-path]')?.getAttribute('data-path')).toBe('official.port')
    wrapper.unmount()
  })

  it('nsb.mixed 超 8 MiB 阻止保存、切到非标页并聚焦 textarea 展示内联错误', async () => {
    const { wrapper, configStore, request } = await mountLoaded()
    configStore.updatePath('nsb.mixed', 'a'.repeat(NSB_UPLOAD_MAX_BYTES + 1))

    await wrapper.get('.settings__save').trigger('click')
    await flushPromises()

    expect(request).not.toHaveBeenCalledWith('config/save', expect.anything())
    const alert = wrapper.find('[role="alert"]')
    expect(alert.exists()).toBe(true)
    expect(alert.text()).toContain('混合输入超过 8 MiB 上限')
    const nsbTab = wrapper
      .findAll('.ui-tabs__tab')
      .find((tab) => tab.text() === '非标')
    expect(nsbTab?.attributes('aria-selected')).toBe('true')
    const field = wrapper.get('[data-path="nsb.mixed"]')
    const textarea = field.get('textarea')
    expect(textarea.attributes('aria-invalid')).toBe('true')
    expect(field.text()).toContain('混合输入超过 8 MiB 上限')
    expect(document.activeElement).toBe(textarea.element)
    wrapper.unmount()
  })

  it('不支持的端口值保留并展示禁用兜底选项，不静默变成首项', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.updatePath('official.port', 1234)
    await wrapper.findAll('.ui-tabs__tab').find((tab) => tab.text() === '官方')!.trigger('click')
    await flushPromises()

    const select = wrapper.find('[data-path="official.port"] select').element as HTMLSelectElement
    expect(select.value).toBe('1234')
    const selected = select.options[select.selectedIndex]
    expect(selected?.text).toBe('不支持的端口 1234')
    expect(selected?.disabled).toBe(true)
    wrapper.unmount()
  })

  it('修正后保存调用 config/save 并清除脏标记', async () => {
    const { wrapper, configStore, saved } = await mountLoaded()
    configStore.updatePath('official.port', 8443)
    expect(configStore.dirty).toBe(true)

    await wrapper.get('.settings__save').trigger('click')
    await flushPromises()

    expect(saved).toHaveLength(1)
    expect(saved[0].official.port).toBe(8443)
    expect(configStore.dirty).toBe(false)
    wrapper.unmount()
  })

  it('重置需二次确认，确认后进入“配置已重置”空状态并聚焦重新加载', async () => {
    const { wrapper, configStore, request } = await mountLoaded()
    // 空状态的“重新加载”按钮在未连接时禁用；置为 open 以便断言焦点。
    useConnectionStore().status = 'open'

    await wrapper.get('.settings__reset').trigger('click')
    await flushPromises()
    expect(request).not.toHaveBeenCalledWith('config/reset', expect.anything())

    const confirm = document.body.querySelector<HTMLButtonElement>('[data-confirm-reset]')
    expect(confirm).not.toBeNull()
    confirm!.click()
    await flushPromises()

    expect(request).toHaveBeenCalledWith('config/reset')
    expect(configStore.config).toBeNull()
    expect(wrapper.text()).toContain('配置已重置')
    // 空状态替换表单后，焦点应落在“重新加载”而非 body。
    const reload = document.body.querySelector<HTMLButtonElement>('.settings__reload')
    expect(reload).not.toBeNull()
    expect(document.activeElement).toBe(reload)
    wrapper.unmount()
  })

  it('清理本地缓存需二次确认，确认后调用 cache/clear 并记录结果', async () => {
    const { wrapper, configStore, request } = await mountLoaded()

    await wrapper.get('[data-clear-cache]').trigger('click')
    await flushPromises()
    expect(request).not.toHaveBeenCalledWith('cache/clear', expect.anything())

    const modalText = document.body.textContent ?? ''
    expect(modalText).toContain('运行基准目录')
    expect(modalText).not.toContain('工作目录')

    const confirm = document.body.querySelector<HTMLButtonElement>('[data-confirm-cache-clear]')
    expect(confirm).not.toBeNull()
    confirm!.click()
    await flushPromises()

    expect(request).toHaveBeenCalledWith('cache/clear')
    expect(configStore.lastCacheClear?.success).toBe(true)
    expect(configStore.lastCacheClear?.deleted).toEqual(['ips-v4.txt'])
    // 清理缓存不应改变当前配置。
    expect(configStore.config).not.toBeNull()
    wrapper.unmount()
  })

  it('重连 init 保留脏编辑并显示提示', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.updatePath('official.port', 8443)

    // 模拟重连时服务端主动下发的旧配置。
    configStore.applyInit(fullConfig())
    await flushPromises()

    expect(configStore.config?.official.port).toBe(8443)
    expect(configStore.dirty).toBe(true)
    expect(wrapper.text()).toContain('已保留当前编辑')
    wrapper.unmount()
  })

  it('重连提示可手动关闭，且继续编辑会清除', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.updatePath('official.port', 8443)
    configStore.applyInit(fullConfig())
    await flushPromises()

    const dismiss = wrapper.findAll('button').find((button) => button.text() === '知道了')
    expect(dismiss).toBeTruthy()
    await dismiss!.trigger('click')
    await flushPromises()

    expect(configStore.initNotice).toBeNull()
    expect(wrapper.find('.settings__notice').exists()).toBe(false)
    // 横幅按钮卸载后焦点落在页面标题，而非 body。
    expect(document.activeElement).toBe(wrapper.get('h1').element)

    // 再次出现提示后，继续编辑应自动清除，避免旧提示滞留。
    configStore.applyInit(fullConfig())
    expect(configStore.initNotice).not.toBeNull()
    configStore.updatePath('official.port', 8444)
    expect(configStore.initNotice).toBeNull()
    wrapper.unmount()
  })

  it('已加载后重新加载失败也显示错误横幅', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.setClient({
      request: vi.fn(async (type: string) => {
        if (type === 'config/get') {
          throw new Error('网络中断')
        }
        return {}
      }),
    } as unknown as WsClient)

    const reload = wrapper.findAll('button').find((button) => button.text() === '重新加载')
    expect(reload).toBeTruthy()
    await reload!.trigger('click')
    await flushPromises()

    expect(configStore.loaded).toBe(true)
    expect(configStore.lastError).toBe('网络中断')
    expect(wrapper.text()).toContain('操作失败')
    expect(wrapper.text()).toContain('网络中断')
    wrapper.unmount()
  })

  it('错误横幅关闭清除 lastError 并聚焦标题', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.setClient({
      request: vi.fn(async (type: string) => {
        if (type === 'config/get') {
          throw new Error('网络中断')
        }
        return {}
      }),
    } as unknown as WsClient)

    const reload = wrapper.findAll('button').find((button) => button.text() === '重新加载')
    await reload!.trigger('click')
    await flushPromises()
    expect(wrapper.find('.settings__error-banner').exists()).toBe(true)

    const close = wrapper.findAll('button').find((button) => button.text() === '关闭')
    expect(close).toBeTruthy()
    await close!.trigger('click')
    await flushPromises()

    expect(configStore.lastError).toBeNull()
    expect(wrapper.find('.settings__error-banner').exists()).toBe(false)
    expect(document.activeElement).toBe(wrapper.get('h1').element)
    wrapper.unmount()
  })

  it('空 qualified 下拉显示可见的“未指定”选项', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.updatePath('output.export.qualified', '')

    await wrapper.findAll('.ui-tabs__tab').find((tab) => tab.text() === '输出')!.trigger('click')
    await flushPromises()

    const emptySelect = wrapper
      .findAll('select')
      .find((select) => (select.element as HTMLSelectElement).value === '')
    expect(emptySelect).toBeTruthy()
    const element = emptySelect!.element as HTMLSelectElement
    expect(element.options[element.selectedIndex].text).toBe('未指定')
    wrapper.unmount()
  })

  it('tabs 与面板建立 aria 关联，面板名来自中文标签', async () => {
    const { wrapper } = await mountLoaded()

    const activeTab = wrapper.find('#settings-tabs-tab-basic')
    expect(activeTab.attributes('aria-controls')).toBe('settings-tabs-panel-basic')
    expect(activeTab.attributes('tabindex')).toBe('0')

    const inactiveTab = wrapper.find('#settings-tabs-tab-official')
    expect(inactiveTab.attributes('tabindex')).toBe('-1')

    const panel = wrapper.find('#settings-tabs-panel-basic')
    expect(panel.attributes('role')).toBe('tabpanel')
    expect(panel.attributes('aria-labelledby')).toBe('settings-tabs-tab-basic')
    expect(panel.attributes('aria-label')).toBeUndefined()
    wrapper.unmount()
  })

  it('保存失败展示后端消息且保留脏标记', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.setClient({
      request: vi.fn(async (type: string) => {
        if (type === 'config/save') {
          return { success: false, message: '保存被拒绝' }
        }
        return {}
      }),
    } as unknown as WsClient)
    configStore.updatePath('official.port', 8443)

    await wrapper.get('.settings__save').trigger('click')
    await flushPromises()

    expect(configStore.lastError).toBe('保存被拒绝')
    expect(configStore.dirty).toBe(true)
    expect(wrapper.text()).toContain('保存被拒绝')
    wrapper.unmount()
  })

  it('重置失败保留当前配置并展示错误', async () => {
    const { wrapper, configStore } = await mountLoaded()
    configStore.setClient({
      request: vi.fn(async (type: string) => {
        if (type === 'config/reset') {
          return { success: false, deleted: [], missing: [], failed: [], reminder: '重置失败' }
        }
        return {}
      }),
    } as unknown as WsClient)

    await wrapper.get('.settings__reset').trigger('click')
    await flushPromises()
    const confirm = document.body.querySelector<HTMLButtonElement>('[data-confirm-reset]')
    confirm!.click()
    await flushPromises()

    expect(configStore.config).not.toBeNull()
    expect(configStore.lastError).toBe('重置失败')
    expect(wrapper.text()).toContain('重置失败')
    wrapper.unmount()
  })

  it('五个分页的每个表单字段都渲染中文 hint', async () => {
    const { wrapper } = await mountLoaded()

    // 所有分页用 v-show 常驻 DOM，可一次断言全部字段；错误态默认不存在，
    // 因此每个控件都应渲染 hint 节点（而非错误文本顶替）。
    const fields = wrapper.findAll(
      '.ui-input, .ui-select, .ui-textarea, .ui-switch',
    )
    expect(fields.length).toBeGreaterThan(30)
    for (const field of fields) {
      const hint = field.find(
        '.ui-input__message, .ui-select__message, .ui-textarea__message, .ui-switch__hint',
      )
      expect(hint.exists(), `字段缺少 hint: ${field.html()}`).toBe(true)
      expect(hint.text().trim().length).toBeGreaterThan(0)
    }
    wrapper.unmount()
  })

  it('显示 meta 注入的当前版本', async () => {
    const meta = document.createElement('meta')
    meta.setAttribute('name', 'cfdata-version')
    meta.setAttribute('content', 'v1.0.0')
    document.head.appendChild(meta)

    const { wrapper } = await mountLoaded()
    expect(wrapper.text()).toContain('当前版本')
    expect(wrapper.text()).toContain('v1.0.0')
    wrapper.unmount()
    meta.remove()
  })

  it('检查更新成功显示最新版本、更新提示与 release 链接', async () => {
    const { wrapper, request } = await mountLoaded()
    useConnectionStore().status = 'open'
    await flushPromises()

    const button = wrapper.findAll('button').find((item) => item.text() === '检查更新')
    expect(button).toBeTruthy()
    await button!.trigger('click')
    await flushPromises()

    expect(request).toHaveBeenCalledWith('system/version_check')
    expect(wrapper.text()).toContain('有可用更新')
    expect(wrapper.text()).toContain('v1.2.0')
    const link = wrapper.get('.version-settings__link')
    expect(link.attributes('href')).toContain('releases/tag/v1.2.0')
    wrapper.unmount()
  })

  it('检查更新失败只提示通用文案，不泄露内部 URL/token', async () => {
    const { wrapper } = await mountLoaded({ versionError: true })
    useConnectionStore().status = 'open'
    await flushPromises()
    const toastStore = useToastStore()

    const button = wrapper.findAll('button').find((item) => item.text() === '检查更新')
    expect(button).toBeTruthy()
    await button!.trigger('click')
    await flushPromises()

    expect(wrapper.text()).not.toContain('topsecret')
    expect(wrapper.text()).not.toContain('api.github.com')
    expect(wrapper.find('.version-settings__status').exists()).toBe(false)
    expect(
      toastStore.items.some((item) => item.message === '检查更新失败，请稍后重试'),
    ).toBe(true)
    toastStore.clear()
    wrapper.unmount()
  })
})
