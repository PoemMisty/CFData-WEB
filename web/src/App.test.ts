import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'
import { createMemoryHistory, createRouter, type Router } from 'vue-router'
import App from './App.vue'
import { routes } from './router'
import { useConnectionStore } from './stores/connection'
import { useProxyCountryStore } from './stores/proxyCountry'
import { useVersionStore } from './stores/version'
import type { WsClient } from './lib/ws/client'

/** 设置 cfdata-version meta；不传 content 表示移除，模拟无注入场景。 */
function setVersionMeta(content?: string): void {
  document.querySelector('meta[name="cfdata-version"]')?.remove()
  if (content === undefined) {
    return
  }
  const meta = document.createElement('meta')
  meta.setAttribute('name', 'cfdata-version')
  meta.setAttribute('content', content)
  document.head.appendChild(meta)
}

/** 挂载带路由与 Pinia 的 App 外壳。 */
async function mountApp(): Promise<VueWrapper> {
  const router: Router = createRouter({ history: createMemoryHistory(), routes })
  await router.push('/')
  await router.isReady()
  return mount(App, { global: { plugins: [createPinia(), router] } })
}

afterEach(() => {
  document.body.innerHTML = ''
  setVersionMeta()
})

describe('App 外壳', () => {
  it('渲染品牌、导航与当前视图', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/')
    await router.isReady()

    const wrapper = mount(App, {
      global: { plugins: [createPinia(), router] },
    })

    expect(wrapper.text()).toContain('CFData-Web')
    expect(wrapper.text()).toContain('官方优选')
    expect(wrapper.text()).toContain('非标优选')
    expect(wrapper.text()).toContain('设置')
    expect(wrapper.text()).toContain('日志')
    expect(wrapper.text()).toContain('官方参数')
    expect(wrapper.find('.app-nav__link.router-link-exact-active').text()).toContain('官方优选')

    wrapper.unmount()
  })

  it('未知路径重定向首页', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/unknown/path')
    await router.isReady()
    expect(router.currentRoute.value.path).toBe('/')
  })

  it('meta 注入正式版本时在品牌标题旁显示版本', async () => {
    setVersionMeta('v1.2.3')
    const wrapper = await mountApp()

    const version = wrapper.get('.brand__title-row .brand__version')
    expect(version.text()).toBe('v1.2.3')
    wrapper.unmount()
  })

  it('meta 缺失或为占位符时不显示版本', async () => {
    setVersionMeta()
    let wrapper = await mountApp()
    expect(wrapper.find('.brand__version').exists()).toBe(false)
    wrapper.unmount()

    setVersionMeta('__CFDATA_VERSION__')
    wrapper = await mountApp()
    expect(wrapper.find('.brand__version').exists()).toBe(false)
    wrapper.unmount()
  })

  it('检测到更新时在品牌标题旁显示升级提醒链接', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/')
    await router.isReady()
    const wrapper = mount(App, { global: { plugins: [pinia, router] } })

    const version = useVersionStore()
    version.hasUpdate = true
    version.latest = 'v1.9.0'
    version.url = 'https://example.com/release'
    await nextTick()

    const update = wrapper.get('.brand__update')
    expect(update.text()).toBe('↑')
    expect(update.attributes('href')).toBe('https://example.com/release')
    expect(update.attributes('target')).toBe('_blank')
    expect(update.attributes('title')).toContain('v1.9.0')
    // 升级链接不能嵌套在品牌首页锚点内，否则点击会被路由拦截。
    expect(wrapper.find('.brand a a').exists()).toBe(false)
    expect(update.element.closest('a')).toBe(update.element)
    wrapper.unmount()
  })

  it('连接建立后自动检查版本，无更新时不显示升级提醒', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const request = vi.fn(async () => ({
      current: '1.0.0',
      latest: 'v1.0.0',
      hasUpdate: false,
      url: '',
    }))
    useConnectionStore().setClient({
      status: 'open',
      attempt: 0,
      onStatus: () => () => {},
      onProtocolError: () => () => {},
      onOpen: () => () => {},
      send: () => {},
      request,
    } as unknown as WsClient)
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/')
    await router.isReady()
    const wrapper = mount(App, { global: { plugins: [pinia, router] } })
    await flushPromises()

    expect(request).toHaveBeenCalledWith('system/version_check')
    expect(wrapper.find('.brand__update').exists()).toBe(false)
    wrapper.unmount()
  })

  it('自动版本检查失败时静默且不显示升级提醒', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const request = vi.fn(async () => {
      throw new Error('network down')
    })
    useConnectionStore().setClient({
      status: 'open',
      attempt: 0,
      onStatus: () => () => {},
      onProtocolError: () => () => {},
      onOpen: () => () => {},
      send: () => {},
      request,
    } as unknown as WsClient)
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/')
    await router.isReady()
    const wrapper = mount(App, { global: { plugins: [pinia, router] } })
    await flushPromises()

    expect(request).toHaveBeenCalledWith('system/version_check')
    expect(wrapper.find('.brand__update').exists()).toBe(false)
    expect(useVersionStore().hasUpdate).toBe(false)
    wrapper.unmount()
  })

  it('连接从 open 离开时集中取消一次代理守卫', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const connection = useConnectionStore()
    connection.setClient({
      status: 'open',
      attempt: 0,
      onStatus: () => () => {},
      onProtocolError: () => () => {},
      onOpen: () => () => {},
      send: () => {},
      request: vi.fn(async () => {
        throw new Error('network down')
      }),
    } as unknown as WsClient)
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/')
    await router.isReady()
    const proxy = useProxyCountryStore()
    const cancel = vi.spyOn(proxy, 'cancel')
    const wrapper = mount(App, { global: { plugins: [pinia, router] } })
    await flushPromises()

    // 初始 open（idle→open）不取消。
    expect(cancel).not.toHaveBeenCalled()
    connection.status = 'closed'
    await nextTick()
    expect(cancel).toHaveBeenCalledTimes(1)
    // 非 open→非 open 的后续变化不重复取消。
    connection.status = 'reconnecting'
    await nextTick()
    expect(cancel).toHaveBeenCalledTimes(1)
    wrapper.unmount()
  })

  it('页脚提供指向仓库的 GitHub 链接', async () => {
    const wrapper = await mountApp()
    const link = wrapper.get('.app-footer__link')
    expect(link.attributes('href')).toBe('https://github.com/PoemMisty/CFData-WEB')
    expect(link.attributes('target')).toBe('_blank')
    expect(link.attributes('rel')).toContain('noopener')
    expect(link.attributes('rel')).toContain('noreferrer')
    expect(link.attributes('aria-label')).toBeTruthy()
    expect(link.find('svg').exists()).toBe(true)
    wrapper.unmount()
  })

  it('品牌标题为 CFData-Web 且无障碍标签同步', async () => {
    const wrapper = await mountApp()
    expect(wrapper.get('.brand__name').text()).toBe('CFData-Web')
    expect(wrapper.get('.brand__home').attributes('aria-label')).toBe('CFData-Web 首页')
    wrapper.unmount()
  })
})
