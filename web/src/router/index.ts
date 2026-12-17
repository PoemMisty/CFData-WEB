import {
  createRouter,
  createWebHistory,
  type RouteLocationNormalized,
  type RouteRecordRaw,
  type Router,
  type RouterHistory,
} from 'vue-router'
import OfficialView from '../views/OfficialView.vue'
import NSBView from '../views/NSBView.vue'
import SettingsView from '../views/SettingsView.vue'
import LogsView from '../views/LogsView.vue'

/**
 * 扩展 vue-router 的路由元信息类型。
 *
 * 仅声明本应用实际使用的 `title`，避免在消费处做宽泛的类型断言；
 * 其余字段保持 vue-router 默认定义。
 */
declare module 'vue-router' {
  interface RouteMeta {
    /** 页面标题（不含品牌后缀），用于拼装 `document.title`。 */
    title?: string
  }
}

/** 品牌名；作为 `document.title` 的固定后缀与兜底文案。 */
const APP_TITLE = 'CFData-Web'

/**
 * 根据目标路由生成浏览器标签标题。
 *
 * 声明了 `meta.title` 时返回“页面标题 · CFData-Web”，否则回退纯品牌名，
 * 用于未知路径重定向或未配置标题的路由。
 *
 * @param to 路由对象，仅需其 `meta` 字段。
 * @returns 可直接赋给 `document.title` 的字符串。
 */
export function formatDocumentTitle(to: Pick<RouteLocationNormalized, 'meta'>): string {
  const title = to.meta.title
  return title ? `${title} · ${APP_TITLE}` : APP_TITLE
}

/**
 * 为路由实例注册标题同步副作用。
 *
 * 在每次导航完成后（含重定向后的最终目标）写入 `document.title`；
 * 单独导出以便测试用内存路由复用同一逻辑，不依赖默认路由单例。
 *
 * @param router 待安装标题同步的路由实例。
 */
export function installDocumentTitle(router: Router): void {
  router.afterEach((to) => {
    document.title = formatDocumentTitle(to)
  })
}

/** 路由表；未知路径统一回到官方优选。 */
export const routes: RouteRecordRaw[] = [
  {
    path: '/',
    name: 'official',
    component: OfficialView,
    meta: { title: '官方优选' },
  },
  {
    path: '/nsb',
    name: 'nsb',
    component: NSBView,
    meta: { title: '非标优选' },
  },
  {
    path: '/settings',
    name: 'settings',
    component: SettingsView,
    meta: { title: '设置' },
  },
  {
    path: '/logs',
    name: 'logs',
    component: LogsView,
    meta: { title: '日志' },
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    redirect: '/',
  },
]

/**
 * 创建并装配应用路由实例。
 *
 * 集中生产 wiring：注册路由表、安装 `document.title` 同步副作用，确保测试与运行时
 * 走同一路径（删除工厂内的 `installDocumentTitle` 会使标题测试失败）。
 *
 * @param history 可选 history 实现；默认使用浏览器 history 并挂载 `BASE_URL`，
 *   测试可传入 `createMemoryHistory()` 避免污染浏览器历史。
 * @returns 已注册路由且已安装标题同步的路由实例。
 */
export function createAppRouter(history?: RouterHistory): Router {
  const router = createRouter({
    history: history ?? createWebHistory(import.meta.env.BASE_URL),
    routes,
    scrollBehavior: () => ({ top: 0 }),
  })

  installDocumentTitle(router)

  return router
}

/** 应用默认路由单例；`main.ts` 以默认导出方式装配。 */
export const router = createAppRouter()

export default router
