import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import type { ConfigDataPayload, ConfigFile, ConfigSavedPayload, ResetConfigResult } from '../lib/ws/protocol'
import { AUTO_RELINK_HOST } from '../lib/nsb'
import { useConfigStore } from './config'

/** 最小可用配置对象（仅用于行为断言）。 */
function sampleConfig(): ConfigFile {
  return { schema: 2, mode: 'official' } as ConfigFile
}

/** 构造带可控 request 的假客户端。 */
function fakeClient(request: (type: string, data?: unknown) => Promise<unknown>): WsClient {
  return { request } as unknown as WsClient
}

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('config store', () => {
  it('load 应用 config/data 并清除脏标记', async () => {
    const store = useConfigStore()
    const data = {
      config: sampleConfig(),
      debugLogPath: '/opt/cfdata/cfdata-debug.log',
    } as ConfigDataPayload
    store.setClient(fakeClient(async () => data))

    await expect(store.load()).resolves.toBe(true)
    expect(store.config).toEqual(sampleConfig())
    expect(store.debugLogPath).toBe('/opt/cfdata/cfdata-debug.log')
    expect(store.loaded).toBe(true)
    expect(store.dirty).toBe(false)
  })

  it('config/init 脏状态下仍更新日志路径但保留编辑', () => {
    const store = useConfigStore()
    store.applyConfig(sampleConfig())
    store.update({ mode: 'nsb' })
    store.applyInit(sampleConfig(), '/tmp/cfdata-debug.log')
    expect(store.config?.mode).toBe('nsb')
    expect(store.dirty).toBe(true)
    expect(store.debugLogPath).toBe('/tmp/cfdata-debug.log')
  })

  it('config/init 省略 debugLogPath 时清空旧路径', () => {
    const store = useConfigStore()
    store.applyConfig(sampleConfig(), '/old/cfdata-debug.log')
    expect(store.debugLogPath).toBe('/old/cfdata-debug.log')

    store.applyInit(sampleConfig())
    expect(store.debugLogPath).toBe('')
  })

  it('config/data 省略 debugLogPath 时清空旧路径', async () => {
    const store = useConfigStore()
    store.applyConfig(sampleConfig(), '/old/cfdata-debug.log')
    store.setClient(fakeClient(async () => ({ config: sampleConfig() })))

    await expect(store.load()).resolves.toBe(true)
    expect(store.debugLogPath).toBe('')
  })

  it('未注入客户端时 load 返回 false 并记录错误', async () => {
    const store = useConfigStore()
    await expect(store.load()).resolves.toBe(false)
    expect(store.lastError).toContain('未注入')
  })

  it('update 标记脏，save 成功后清除脏标记', async () => {
    const store = useConfigStore()
    const saved = { success: true, message: 'ok' } as ConfigSavedPayload
    const request = vi.fn(async (type: string) => {
      if (type === 'config/get') {
        return { config: sampleConfig() }
      }
      return saved
    })
    store.setClient(fakeClient(request))

    await store.load()
    store.update({ mode: 'nsb' })
    expect(store.dirty).toBe(true)
    expect(store.config?.mode).toBe('nsb')

    await expect(store.save()).resolves.toBe(true)
    expect(store.dirty).toBe(false)
    expect(store.lastMessage).toBe('ok')
  })

  it('save 在持久化边界归一化空链路复验域名', async () => {
    const store = useConfigStore()
    const request = vi.fn(async (type: string, _data?: unknown) => {
      if (type === 'config/get') {
        return {
          config: {
            schema: 2,
            mode: 'nsb',
            nsb: { relink: true, relinkHost: '   ' },
          } as ConfigFile,
        }
      }
      return { success: true } as ConfigSavedPayload
    })
    store.setClient(fakeClient(request))

    await store.load()
    await expect(store.save()).resolves.toBe(true)

    const call = request.mock.calls.find(([type]) => type === 'config/save')
    const sent = (call?.[1] as { config: ConfigFile }).config
    expect(sent.nsb.relinkHost).toBe(AUTO_RELINK_HOST)
    // 本地配置同步归一化，避免连续保存重复回退。
    expect(store.config?.nsb.relinkHost).toBe(AUTO_RELINK_HOST)
  })

  it('save 失败时归一化仅用于上行 payload，保留用户编辑', async () => {
    const store = useConfigStore()
    const request = vi.fn(async (type: string, _data?: unknown) => {
      if (type === 'config/get') {
        return {
          config: {
            schema: 2,
            mode: 'nsb',
            nsb: { relink: true, relinkHost: '' },
          } as ConfigFile,
        }
      }
      return { success: false, message: '保存被拒绝' } as ConfigSavedPayload
    })
    store.setClient(fakeClient(request))
    await store.load()

    await expect(store.save()).resolves.toBe(false)

    // 上行 payload 已归一化为内置代号 auto。
    const call = request.mock.calls.find(([type]) => type === 'config/save')
    const sent = (call?.[1] as { config: ConfigFile }).config
    expect(sent.nsb.relinkHost).toBe(AUTO_RELINK_HOST)
    // 保存失败不落内存：用户编辑（空域名）保持原样，便于修正后重试。
    expect(store.config?.nsb.relinkHost).toBe('')
    expect(store.lastError).toBe('保存被拒绝')
  })

  it('save 在未加载配置时返回 false', async () => {
    const store = useConfigStore()
    store.setClient(fakeClient(async () => ({ success: true })))
    await expect(store.save()).resolves.toBe(false)
    expect(store.lastError).toContain('尚未加载')
  })

  it('reset 成功后清空配置并记录提醒', async () => {
    const store = useConfigStore()
    const result: ResetConfigResult = {
      success: true,
      deleted: ['config.json'],
      missing: [],
      failed: [],
      reminder: '已重置',
    }
    store.setClient(fakeClient(async () => result))

    await expect(store.reset()).resolves.toEqual(result)
    expect(store.config).toBeNull()
    expect(store.loaded).toBe(false)
    expect(store.lastMessage).toBe('已重置')
  })

  it('请求异常写入 lastError', async () => {
    const store = useConfigStore()
    store.setClient(fakeClient(async () => Promise.reject(new Error('boom'))))
    await expect(store.load()).resolves.toBe(false)
    expect(store.lastError).toBe('boom')
  })

  it('updatePath 沿路径深拷贝并标记脏，不修改旧对象', () => {
    const store = useConfigStore()
    const base = {
      schema: 2,
      mode: 'official',
      official: { speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 } },
      nsb: {},
    } as unknown as ConfigFile
    store.applyConfig(base)
    const before = store.config!

    store.updatePath('official.speed.url', 'https://speed.example')

    expect(store.dirty).toBe(true)
    expect(store.config).not.toBe(before)
    expect(before.official.speed.url).toBe('auto')
    expect(store.config?.official.speed.url).toBe('https://speed.example')
    // 未触碰的分支保持原引用，符合“沿途浅拷贝”约定。
    expect(store.config?.nsb).toBe(before.nsb)
  })

  it('updatePath 对不存在的中间路径不做修改', () => {
    const store = useConfigStore()
    const base = {
      schema: 2,
      mode: 'official',
      official: {},
      nsb: {},
    } as unknown as ConfigFile
    store.applyConfig(base)
    const before = store.config

    store.updatePath('official.missing.deep', 1)

    expect(store.config).toBe(before)
    expect(store.dirty).toBe(false)
  })

  it('applyInit 在脏状态下保留本地编辑并给出提示', () => {
    const store = useConfigStore()
    const base = { schema: 2, mode: 'official', official: { port: 443 } } as unknown as ConfigFile
    store.applyConfig(base)
    store.updatePath('official.port', 8443)
    expect(store.dirty).toBe(true)

    store.applyInit({ schema: 2, mode: 'official', official: { port: 443 } } as ConfigFile)

    // 重连 init 不得覆盖用户编辑。
    expect(store.config?.official.port).toBe(8443)
    expect(store.dirty).toBe(true)
    expect(store.initNotice).toContain('已保留当前编辑')
  })

  it('applyInit 在非脏状态下应用服务端配置并清除提示', () => {
    const store = useConfigStore()
    store.applyConfig({ schema: 2, mode: 'official' } as ConfigFile)
    store.initNotice = '旧提示'

    store.applyInit({ schema: 2, mode: 'nsb' } as ConfigFile)

    expect(store.config?.mode).toBe('nsb')
    expect(store.dirty).toBe(false)
    expect(store.initNotice).toBeNull()
  })

  it('保存成功清除重连提示', () => {
    const store = useConfigStore()
    store.applyConfig({ schema: 2, mode: 'official' } as ConfigFile)
    store.update({ mode: 'nsb' })
    store.initNotice = '连接已重建'

    store.applySaved({ success: true, message: 'ok' } as ConfigSavedPayload)

    expect(store.initNotice).toBeNull()
    expect(store.dirty).toBe(false)
  })

  it('重置成功清除重连提示', () => {
    const store = useConfigStore()
    store.applyConfig({ schema: 2, mode: 'official' } as ConfigFile)
    store.update({ mode: 'nsb' })
    store.initNotice = '连接已重建'

    store.applyReset({
      success: true,
      deleted: ['cfdata-config.json'],
      missing: [],
      failed: [],
      reminder: '已重置',
    })

    expect(store.initNotice).toBeNull()
    expect(store.config).toBeNull()
  })

  it('再次编辑与 dismissNotice 均清除重连提示', () => {
    const store = useConfigStore()
    store.applyConfig({ schema: 2, mode: 'official', official: { port: 443 } } as ConfigFile)
    store.updatePath('official.port', 8443)
    store.initNotice = '连接已重建'

    // 继续编辑：旧提示立即失效。
    store.updatePath('official.port', 8444)
    expect(store.initNotice).toBeNull()

    store.initNotice = '连接已重建'
    store.dismissNotice()
    expect(store.initNotice).toBeNull()
  })

  it('save 失败写入 lastError 且保留脏标记', async () => {
    const store = useConfigStore()
    const request = vi.fn(async (type: string) => {
      if (type === 'config/get') {
        return { config: sampleConfig() }
      }
      return { success: false, message: '保存被拒绝' } as ConfigSavedPayload
    })
    store.setClient(fakeClient(request))
    await store.load()
    store.update({ mode: 'nsb' })

    await expect(store.save()).resolves.toBe(false)
    expect(store.lastError).toBe('保存被拒绝')
    // 未持久化，不能清除脏标记。
    expect(store.dirty).toBe(true)
  })

  it('reset 失败写入 lastError 且保留当前配置', async () => {
    const store = useConfigStore()
    const result: ResetConfigResult = {
      success: false,
      deleted: [],
      missing: [],
      failed: [],
      reminder: '重置失败',
    }
    store.setClient(fakeClient(async () => result))
    store.applyConfig(sampleConfig())

    await expect(store.reset()).resolves.toEqual(result)
    expect(store.lastError).toBe('重置失败')
    expect(store.config).toEqual(sampleConfig())
    expect(store.loaded).toBe(true)
  })

  it('请求异常中的代理 userinfo 写入 lastError 前脱敏', async () => {
    const store = useConfigStore()
    store.setClient(
      fakeClient(async () => Promise.reject(new Error('socks5://user:p@ss@host:1080 连接失败'))),
    )

    await expect(store.load()).resolves.toBe(false)
    expect(store.lastError).toContain('****@')
    expect(store.lastError).not.toContain('p@ss')
    expect(store.lastError).not.toContain('user')
  })

  it('保存失败回执 message 含 userinfo 时脱敏', () => {
    const store = useConfigStore()
    store.applySaved({
      success: false,
      message: '代理 socks5://user:p@ss@host:1080 无效',
    } as ConfigSavedPayload)

    expect(store.lastError).toContain('****@')
    expect(store.lastError).not.toContain('p@ss')
  })

  it('重置失败回执 reminder 含 userinfo 时脱敏', () => {
    const store = useConfigStore()
    store.applyReset({
      success: false,
      deleted: [],
      missing: [],
      failed: [],
      reminder: '重置失败：socks5://user:p@ss@host:1080',
    })

    expect(store.lastError).toContain('****@')
    expect(store.lastError).not.toContain('p@ss')
  })
})
