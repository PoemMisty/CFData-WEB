import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useServerLogDownload } from './useServerLogDownload'
import { triggerUrlDownload } from '../lib/download'
import { useConnectionStore } from '../stores/connection'
import { useToastStore } from '../stores/toast'
import { WsRequestError } from '../lib/ws/client'
import type { WsClient } from '../lib/ws/client'

/** 替换原生下载触发，仅记录调用参数。 */
vi.mock('../lib/download', () => ({
  triggerUrlDownload: vi.fn(),
}))

/** 假客户端：可按需返回请求结果或抛错，并报告 open 状态。 */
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

beforeEach(() => {
  setActivePinia(createPinia())
  vi.clearAllMocks()
})

describe('useServerLogDownload', () => {
  it('未连接时提示且不发请求/不下载', async () => {
    const api = useServerLogDownload()
    const toast = useToastStore()

    await api.downloadServerLog()

    expect(api.loading.value).toBe(false)
    expect(triggerUrlDownload).not.toHaveBeenCalled()
    expect(toast.items.some((item) => item.message.includes('未连接'))).toBe(true)
  })

  it('预检成功时按时间戳文件名触发 HTTP 下载', async () => {
    const request = vi.fn(async () => ({ available: true, size: 42 }))
    useConnectionStore().setClient(fakeClient(request))
    const api = useServerLogDownload()
    const toast = useToastStore()

    await api.downloadServerLog()

    expect(request).toHaveBeenCalledWith('system/log_download')
    expect(triggerUrlDownload).toHaveBeenCalledTimes(1)
    const [url, filename] = vi.mocked(triggerUrlDownload).mock.calls[0]
    expect(url).toBe('/logs/debug')
    expect(filename).toMatch(/^cfdata-debug_\d{8}_\d{6}\.log$/)
    expect(api.loading.value).toBe(false)
    expect(
      toast.items.some((item) => item.tone === 'success' && item.message.includes('已开始下载')),
    ).toBe(true)
  })

  it('预检请求失败时展示后端错误原文且不下载', async () => {
    const message = '调试日志未开启，请在设置中开启后重试'
    const request = vi.fn(async () => {
      throw new Error(message)
    })
    useConnectionStore().setClient(fakeClient(request))
    const api = useServerLogDownload()
    const toast = useToastStore()

    await api.downloadServerLog()

    expect(triggerUrlDownload).not.toHaveBeenCalled()
    expect(
      toast.items.some((item) => item.tone === 'error' && item.message === message),
    ).toBe(true)
  })

  it('后端 server 错误原文仍原样展示', async () => {
    const message = '调试日志未开启，请在设置中开启后重试'
    useConnectionStore().setClient(
      fakeClient(async () => {
        throw new WsRequestError(message, 'server')
      }),
    )
    const api = useServerLogDownload()
    const toast = useToastStore()

    await api.downloadServerLog()

    expect(triggerUrlDownload).not.toHaveBeenCalled()
    expect(
      toast.items.some((item) => item.tone === 'error' && item.message === message),
    ).toBe(true)
  })

  it('传输错误统一提示稍后重试且不泄露内部文案', async () => {
    useConnectionStore().setClient(
      fakeClient(async () => {
        throw new WsRequestError('请求超时: system/log_download', 'transport')
      }),
    )
    const api = useServerLogDownload()
    const toast = useToastStore()

    await api.downloadServerLog()

    expect(triggerUrlDownload).not.toHaveBeenCalled()
    const error = toast.items.find((item) => item.tone === 'error')
    expect(error?.message).toBe('下载服务端日志失败，请稍后重试')
    expect(error?.message).not.toContain('请求超时')
  })

  it('预检 payload 不可用时提示且不下载', async () => {
    useConnectionStore().setClient(fakeClient(async () => ({ available: false })))
    const api = useServerLogDownload()
    const toast = useToastStore()

    await api.downloadServerLog()

    expect(triggerUrlDownload).not.toHaveBeenCalled()
    expect(
      toast.items.some((item) => item.tone === 'error' && item.message.includes('服务端日志不可用')),
    ).toBe(true)
  })

  it('loading 在预检期间为 true，结束后复位', async () => {
    let resolve: (value: unknown) => void = () => {}
    const pending = new Promise<unknown>((done) => {
      resolve = done
    })
    useConnectionStore().setClient(fakeClient(() => pending))
    const api = useServerLogDownload()

    const task = api.downloadServerLog()
    expect(api.loading.value).toBe(true)

    resolve({ available: true, size: 1 })
    await task
    expect(api.loading.value).toBe(false)
  })

  it('非 Error 的异常使用兜底提示', async () => {
    useConnectionStore().setClient(
      fakeClient(async () => {
        throw 'boom'
      }),
    )
    const api = useServerLogDownload()
    const toast = useToastStore()

    await api.downloadServerLog()

    expect(
      toast.items.some((item) => item.tone === 'error' && item.message.includes('下载服务端日志失败')),
    ).toBe(true)
  })
})
