import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import LogsView from './LogsView.vue'
import { triggerUrlDownload } from '../lib/download'
import { useConnectionStore } from '../stores/connection'
import { useLogsStore } from '../stores/logs'
import type { WsClient } from '../lib/ws/client'
import type { LogEntry, LogLevel } from '../lib/ws/protocol'

/** 替换原生下载触发，避免 jsdom 真正导航并便于断言。 */
vi.mock('../lib/download', () => ({
  triggerUrlDownload: vi.fn(),
}))

/** 假客户端：报告 open 状态并按注入函数响应请求。 */
function fakeClient(
  request: (type: string, data?: unknown) => Promise<unknown>,
): WsClient {
  const client = {
    status: 'open',
    attempt: 0,
    send: vi.fn(() => true),
    request: vi.fn(request),
    onStatus: vi.fn((handler: (next: string) => void) => {
      handler('open')
      return () => {}
    }),
    onOpen: vi.fn(() => () => {}),
    onProtocolError: vi.fn(() => () => {}),
    on: vi.fn(() => () => {}),
    connect: vi.fn(),
    disconnect: vi.fn(),
    dispose: vi.fn(),
  }
  return client as unknown as WsClient
}

/** 构造一条本地时间日志，确保 `HH:mm:ss` 断言不受时区影响。 */
function entry(level: LogLevel, message: string, scope?: string, time?: string): LogEntry {
  return {
    time: time ?? new Date(2026, 0, 1, 8, 9, 10).toISOString(),
    level,
    scope,
    message,
  }
}

let pinia: Pinia
const writeText = vi.fn(async (text: string) => {
  void text
})

beforeEach(() => {
  pinia = createPinia()
  setActivePinia(pinia)
  writeText.mockClear()
  vi.clearAllMocks()
  Object.defineProperty(navigator, 'clipboard', {
    value: { writeText },
    configurable: true,
  })
})

/** 挂载日志页。 */
function mountView() {
  return mount(LogsView, { global: { plugins: [pinia] } })
}

describe('LogsView', () => {
  it('渲染时间、级别、scope 与消息', async () => {
    const store = useLogsStore()
    store.push(entry('info', '任务已启动', 'task'))
    const wrapper = mountView()
    await flushPromises()

    const row = wrapper.get('.logs__row')
    expect(row.text()).toContain('08:09:10')
    expect(row.text()).toContain('info')
    expect(row.text()).toContain('task')
    expect(row.text()).toContain('任务已启动')
    expect(wrapper.text()).toContain('已显示 1 / 共 1（上限 1000）')
    wrapper.unmount()
  })

  it('解析失败的时间回退原始文本', async () => {
    const store = useLogsStore()
    store.push(entry('warn', '原始时间', 'web', 'not-a-date'))
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.get('.logs__time').text()).toBe('not-a-date')
    wrapper.unmount()
  })

  it('按级别过滤并更新计数', async () => {
    const store = useLogsStore()
    store.push(entry('info', '信息日志'))
    store.push(entry('error', '错误日志'))
    const wrapper = mountView()
    await flushPromises()

    await wrapper.get('.logs__level select').setValue('error')
    await flushPromises()

    expect(store.level).toBe('error')
    expect(wrapper.findAll('.logs__row')).toHaveLength(1)
    expect(wrapper.get('.logs__row').text()).toContain('错误日志')
    expect(wrapper.text()).toContain('已显示 1 / 共 2')
    wrapper.unmount()
  })

  it('清空日志后显示空态', async () => {
    const store = useLogsStore()
    store.push(entry('info', '将被清空'))
    const wrapper = mountView()
    await flushPromises()

    await wrapper.get('.logs__clear').trigger('click')
    await flushPromises()

    expect(store.entries).toHaveLength(0)
    expect(wrapper.text()).toContain('暂无日志')
    expect(wrapper.find('.logs__list').exists()).toBe(false)
    wrapper.unmount()
  })

  it('复制当前过滤结果为逐行纯文本', async () => {
    const store = useLogsStore()
    store.push(entry('info', '第一条', 'task'))
    store.push(entry('error', '第二条', 'web'))
    const wrapper = mountView()
    await flushPromises()

    await wrapper.get('.logs__copy').trigger('click')
    await flushPromises()

    expect(writeText).toHaveBeenCalledTimes(1)
    const text = writeText.mock.calls[0][0] as string
    expect(text.split('\n')).toEqual([
      '[08:09:10] info task 第一条',
      '[08:09:10] error web 第二条',
    ])
    wrapper.unmount()
  })

  it('新增日志自动滚底，暂停后保持位置，继续回到底部', async () => {
    const store = useLogsStore()
    store.push(entry('info', '初始'))
    const wrapper = mountView()
    await flushPromises()

    const list = wrapper.get('.logs__list').element as HTMLElement
    let scrollTop = 0
    Object.defineProperty(list, 'scrollHeight', { configurable: true, value: 500 })
    Object.defineProperty(list, 'scrollTop', {
      configurable: true,
      get: () => scrollTop,
      set: (value: number) => {
        scrollTop = value
      },
    })

    store.push(entry('info', '新增'))
    await flushPromises()
    expect(scrollTop).toBe(500)

    await wrapper.get('.logs__pause').trigger('click')
    expect(wrapper.text()).toContain('继续自动滚动')
    scrollTop = 120
    store.push(entry('info', '暂停期间'))
    await flushPromises()
    expect(scrollTop).toBe(120)

    await wrapper.get('.logs__pause').trigger('click')
    await flushPromises()
    expect(scrollTop).toBe(500)
    wrapper.unmount()
  })

  it('卸载后追加日志不产生 DOM 或滚动副作用', async () => {
    const store = useLogsStore()
    store.push(entry('info', '初始'))
    const host = document.createElement('div')
    document.body.appendChild(host)
    const wrapper = mount(LogsView, { global: { plugins: [pinia] }, attachTo: host })
    await flushPromises()

    const list = wrapper.get('.logs__list').element as HTMLElement
    const scrollSpy = vi.fn()
    Object.defineProperty(list, 'scrollHeight', { configurable: true, value: 500 })
    Object.defineProperty(list, 'scrollTop', {
      configurable: true,
      get: () => 0,
      set: (value: number) => {
        scrollSpy(value)
      },
    })

    wrapper.unmount()
    scrollSpy.mockClear()

    store.push(entry('info', '卸载后'))
    await flushPromises()

    expect(scrollSpy).not.toHaveBeenCalled()
    expect(host.querySelector('.logs__row')).toBeNull()
    expect(host.innerHTML).toBe('')
    expect(store.entries).toHaveLength(2)
    host.remove()
  })

  it('工具栏存在下载服务端日志按钮，点击后触发受认证 HTTP 下载', async () => {
    const request = vi.fn(async () => ({ available: true, size: 42 }))
    useConnectionStore().setClient(fakeClient(request))
    const wrapper = mountView()
    await flushPromises()

    const button = wrapper.get('.logs__download')
    expect(button.text()).toContain('下载服务端日志')

    await button.trigger('click')
    await flushPromises()

    expect(request).toHaveBeenCalledWith('system/log_download')
    expect(triggerUrlDownload).toHaveBeenCalledWith(
      '/logs/debug',
      expect.stringMatching(/^cfdata-debug_\d{8}_\d{6}\.log$/),
    )
    wrapper.unmount()
  })

  it('下载 loading 期间按钮禁用并显示 spinner，结束后恢复', async () => {
    let resolve: (value: unknown) => void = () => {}
    const pending = new Promise<unknown>((done) => {
      resolve = done
    })
    useConnectionStore().setClient(fakeClient(() => pending))
    const wrapper = mountView()
    await flushPromises()

    const button = wrapper.get('.logs__download')
    const element = button.element as HTMLButtonElement
    await button.trigger('click')
    await flushPromises()

    expect(element.disabled).toBe(true)
    expect(button.find('.ui-button__spinner').exists()).toBe(true)

    resolve({ available: true, size: 1 })
    await flushPromises()

    expect(element.disabled).toBe(false)
    expect(button.find('.ui-button__spinner').exists()).toBe(false)
    wrapper.unmount()
  })

  it('有日志但当前级别为空时提示', async () => {
    const store = useLogsStore()
    store.push(entry('info', '仅信息'))
    store.setLevel('error')
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).toContain('当前级别无日志')
    expect(wrapper.find('.logs__list').exists()).toBe(false)
    wrapper.unmount()
  })
})
