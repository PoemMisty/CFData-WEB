import { describe, expect, it } from 'vitest'
import { createMemoryHistory } from 'vue-router'
import { createAppRouter, formatDocumentTitle } from './index'

// jsdom 未实现 window.scrollTo；工厂注册的 scrollBehavior 会调用它，注入空实现避免噪声。
window.scrollTo = () => {}

/**
 * 用生产工厂 + 内存 history 复现默认单例的标题副作用，避免测试污染浏览器 history。
 *
 * 直接调用 `createAppRouter` 而非自行安装 `installDocumentTitle`，从而真正覆盖
 * `index.ts` 的生产 wiring（删除工厂内的安装会使本组用例失败）。
 */
function createTestRouter() {
  return createAppRouter(createMemoryHistory())
}

describe('路由标题', () => {
  it('按各路由 meta.title 设置 document.title', async () => {
    const router = createTestRouter()
    const cases = [
      ['/', '官方优选 · CFData-Web'],
      ['/nsb', '非标优选 · CFData-Web'],
      ['/settings', '设置 · CFData-Web'],
      ['/logs', '日志 · CFData-Web'],
    ] as const

    for (const [path, title] of cases) {
      await router.push(path)
      await router.isReady()
      expect(document.title).toBe(title)
    }
  })

  it('未知路径重定向首页后使用官方标题', async () => {
    const router = createTestRouter()

    await router.push('/unknown/path')
    await router.isReady()

    expect(router.currentRoute.value.path).toBe('/')
    expect(document.title).toBe('官方优选 · CFData-Web')
  })

  it('无 meta.title 时回退纯品牌名', () => {
    expect(formatDocumentTitle({ meta: {} })).toBe('CFData-Web')
  })
})
