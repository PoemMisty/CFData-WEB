<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, RouterView, useRoute } from 'vue-router'
import UiBadge from './components/ui/UiBadge.vue'
import UiToastHost from './components/ui/UiToastHost.vue'
import ProxyWarningModal from './components/proxy/ProxyWarningModal.vue'
import { useThemeStore, type ThemeMode } from './stores/theme'
import { useConnectionStore } from './stores/connection'
import { useProxyCountryStore } from './stores/proxyCountry'
import { useVersionStore } from './stores/version'
import { getFocusableElements } from './lib/focus'
import { lockScroll } from './lib/scrollLock'
import { registerOverlay } from './lib/overlay'

/** 连接状态徽标语气。 */
type ConnectionTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info'

/** 导航项。 */
interface NavItem {
  to: string
  label: string
  hint: string
}

/** 主题选项：窄屏使用 short 文案，避免控制栏溢出或换行。 */
interface ThemeOption {
  mode: ThemeMode
  label: string
  short: string
}

const navItems: NavItem[] = [
  { to: '/', label: '官方优选', hint: '官方 IP 扫描与测速' },
  { to: '/nsb', label: '非标优选', hint: '非标网段扫描与测速' },
  { to: '/settings', label: '设置', hint: '配置与运行参数' },
  { to: '/logs', label: '日志', hint: '运行事件与诊断' },
]

const themeOptions: ThemeOption[] = [
  { mode: 'light', label: '浅色', short: '浅' },
  { mode: 'auto', label: '跟随系统', short: '系统' },
  { mode: 'dark', label: '深色', short: '深' },
]

const theme = useThemeStore()
const connection = useConnectionStore()
const proxyCountry = useProxyCountryStore()
const version = useVersionStore()
const route = useRoute()
const navOpen = ref(false)
const appRef = ref<HTMLElement | null>(null)
const headerRef = ref<HTMLElement | null>(null)
const menuButton = ref<HTMLButtonElement | null>(null)
const navAside = ref<HTMLElement | null>(null)
const isMobile = ref(false)

/**
 * 从构建注入的 meta 读取版本号。
 *
 * 开发服务器未经过后端注入时，content 仍是 __CFDATA_VERSION__ 占位符；此类值
 * 与空值一律视为不可用，避免把占位符展示给用户。
 */
function readAppVersion(): string {
  if (typeof document === 'undefined') {
    return ''
  }
  const content =
    document.querySelector('meta[name="cfdata-version"]')?.getAttribute('content') ?? ''
  const value = content.trim()
  if (!value || value.includes('__CFDATA_VERSION__')) {
    return ''
  }
  return value
}

/** 构建版本号；仅在正式构建注入后渲染到品牌标题旁。 */
const appVersion = ref(readAppVersion())

/**
 * 连接状态单点监听：建立后自动检查一次更新；离开 open 时集中取消代理守卫。
 *
 * 把断线取消收敛到 App，避免每个页面各自监听导致重复取消；只在“从 open 离开”时
 * 取消，初始 idle 或首次 connecting 不触发。失败静默。
 */
watch(
  () => connection.status,
  (status, previous) => {
    if (status === 'open') {
      void version.check()
      return
    }
    if (previous === 'open') {
      proxyCountry.cancel()
    }
  },
  { immediate: true },
)

/** 连接状态徽标：文案与语气随 store 状态变化。 */
const connectionBadge = computed<{ label: string; tone: ConnectionTone }>(() => {
  switch (connection.status) {
    case 'open':
      return { label: '已连接', tone: 'success' }
    case 'connecting':
      return { label: '连接中', tone: 'info' }
    case 'reconnecting':
      return { label: '重连中', tone: 'warning' }
    case 'closed':
      return { label: '未连接', tone: 'danger' }
    default:
      return { label: '未连接', tone: 'neutral' }
  }
})

/** 移动端导航开关的无障碍状态文本。 */
const menuLabel = computed(() => (navOpen.value ? '关闭导航菜单' : '打开导航菜单'))

let mobileQuery: MediaQueryList | null = null
let headerObserver: ResizeObserver | null = null
/** 抽屉滚动锁的释放函数；null 表示当前未持有。 */
let releaseScrollLock: (() => void) | null = null
/** 抽屉覆盖层注销函数；null 表示未注册到键盘协调栈。 */
let unregisterOverlay: (() => void) | null = null

/** 同步移动端判定；切回桌面时关闭抽屉，避免残留滚动锁与键盘监听。 */
function syncMobile(): void {
  isMobile.value = mobileQuery?.matches ?? false
  if (!isMobile.value && navOpen.value) {
    navOpen.value = false
  }
}

/**
 * 测量 Header 真实高度并写入 CSS 变量。
 *
 * getBoundingClientRect 包含边框；该变量只被抽屉/遮罩/sticky 消费，
 * 不参与 Header 自身布局，因此不会形成 ResizeObserver 反馈环。
 */
function syncHeaderHeight(): void {
  const header = headerRef.value
  const app = appRef.value
  if (!header || !app) {
    return
  }
  const height = Math.round(header.getBoundingClientRect().height)
  app.style.setProperty('--cf-header-height-actual', `${height}px`)
}

watch(
  () => route.fullPath,
  () => {
    navOpen.value = false
  },
)

// 抽屉开合时同步焦点、滚动锁与覆盖层键盘注册：
// - 关闭先注销覆盖层/释放滚动锁，再把焦点归还汉堡（仅移动端有汉堡）；
// - 打开仅在移动端生效，并在 inert 解除后的下一 tick 聚焦首个导航链接。
watch(navOpen, async (open) => {
  if (!open) {
    unregisterOverlay?.()
    unregisterOverlay = null
    releaseScrollLock?.()
    releaseScrollLock = null
    if (isMobile.value) {
      menuButton.value?.focus()
    }
    return
  }
  if (!isMobile.value) {
    return
  }
  unregisterOverlay = registerOverlay({
    onEscape: () => {
      navOpen.value = false
    },
    onTab: (event) => trapNavFocus(event),
  })
  releaseScrollLock = lockScroll()
  await nextTick()
  navAside.value?.querySelector<HTMLElement>('.app-nav__link')?.focus()
})

/** 切换主题模式。 */
function selectTheme(mode: ThemeMode): void {
  theme.setMode(mode)
}

/** 点击连接徽标时强制重连：disconnect → connect，任何状态都会新建连接。 */
function handleReconnect(): void {
  connection.reconnect()
}

/** 切换移动端导航抽屉。 */
function toggleNav(): void {
  navOpen.value = !navOpen.value
}

/**
 * 在抽屉内圈闭 Tab 焦点。
 *
 * 从最后一个元素 Tab 回到第一个；从第一个元素 Shift+Tab 回到最后一个。
 * 焦点若已在抽屉外（如打开瞬间），也按方向拉回首/尾，避免落入 inert 正文。
 */
function trapNavFocus(event: KeyboardEvent): void {
  const root = navAside.value
  if (!root) {
    return
  }
  const focusable = getFocusableElements(root)
  if (focusable.length === 0) {
    event.preventDefault()
    root.focus()
    return
  }
  const first = focusable[0]
  const last = focusable[focusable.length - 1]
  const active = document.activeElement
  const outside = !root.contains(active)
  if (event.shiftKey) {
    if (outside || active === first) {
      event.preventDefault()
      last.focus()
    }
    return
  }
  if (outside || active === last) {
    event.preventDefault()
    first.focus()
  }
}

onMounted(() => {
  mobileQuery = window.matchMedia?.('(max-width: 960px)') ?? null
  syncMobile()
  mobileQuery?.addEventListener('change', syncMobile)

  syncHeaderHeight()
  if (typeof ResizeObserver !== 'undefined' && headerRef.value) {
    headerObserver = new ResizeObserver(() => syncHeaderHeight())
    headerObserver.observe(headerRef.value)
  }
  window.addEventListener('resize', syncHeaderHeight)
})

onBeforeUnmount(() => {
  mobileQuery?.removeEventListener('change', syncMobile)
  mobileQuery = null
  headerObserver?.disconnect()
  headerObserver = null
  window.removeEventListener('resize', syncHeaderHeight)
  unregisterOverlay?.()
  unregisterOverlay = null
  releaseScrollLock?.()
  releaseScrollLock = null
})
</script>

<template>
  <div ref="appRef" class="app">
    <header ref="headerRef" class="app-header">
      <div class="app-header__inner">
        <button
          ref="menuButton"
          type="button"
          class="app-header__menu"
          :aria-expanded="navOpen"
          :aria-label="menuLabel"
          @click="toggleNav"
        >
          <span class="app-header__menu-bar" aria-hidden="true" />
          <span class="app-header__menu-bar" aria-hidden="true" />
          <span class="app-header__menu-bar" aria-hidden="true" />
        </button>

        <div class="brand">
          <RouterLink to="/" class="brand__home" aria-label="CFData-Web 首页">
            <span class="brand__mark" aria-hidden="true">
              <img class="brand__mark-img" src="/favicon.svg" alt="" width="36" height="36" />
            </span>
            <span class="brand__text">
              <span class="brand__title-row">
                <span class="brand__name">CFData-Web</span>
                <span v-if="appVersion" class="brand__version">{{ appVersion }}</span>
              </span>
              <span class="brand__subtitle">网络质量检测与优选</span>
            </span>
          </RouterLink>
          <a
            v-if="version.hasUpdate"
            class="brand__update"
            :href="version.url || undefined"
            :target="version.url ? '_blank' : undefined"
            rel="noopener noreferrer"
            :title="version.latest ? `发现新版本 ${version.latest}` : '发现新版本'"
            :aria-label="
              version.latest
                ? `发现新版本 ${version.latest}，查看更新`
                : '发现新版本，查看更新'
            "
          >
            <span aria-hidden="true">↑</span>
          </a>
        </div>

        <div class="app-header__actions">
          <div class="theme-switch" role="group" aria-label="主题模式">
            <button
              v-for="option in themeOptions"
              :key="option.mode"
              type="button"
              class="theme-switch__option"
              :class="{ 'is-active': theme.mode === option.mode }"
              :aria-pressed="theme.mode === option.mode"
              @click="selectTheme(option.mode)"
            >
              <span class="theme-switch__label theme-switch__label--full">{{ option.label }}</span>
              <span class="theme-switch__label theme-switch__label--short">{{ option.short }}</span>
            </button>
          </div>

          <button
            type="button"
            class="connection-badge"
            :title="`WebSocket ${connectionBadge.label}，点击强制重连`"
            @click="handleReconnect"
          >
            <UiBadge
              :tone="connectionBadge.tone"
              dot
              role="status"
              aria-live="polite"
              aria-atomic="true"
            >{{ connectionBadge.label }}</UiBadge>
          </button>
        </div>
      </div>
    </header>

    <div class="app-body">
      <aside
        ref="navAside"
        class="app-nav"
        tabindex="-1"
        :class="{ 'is-open': navOpen }"
        :inert="isMobile && !navOpen"
        :aria-hidden="isMobile && !navOpen ? 'true' : undefined"
      >
        <nav aria-label="主导航">
          <ul class="app-nav__list">
            <li v-for="item in navItems" :key="item.to">
              <RouterLink :to="item.to" class="app-nav__link">
                <span class="app-nav__label">{{ item.label }}</span>
                <span class="app-nav__hint">{{ item.hint }}</span>
              </RouterLink>
            </li>
          </ul>
        </nav>
      </aside>

      <div v-if="navOpen" class="app-nav__scrim" @click="navOpen = false" />

      <main class="app-main" :inert="isMobile && navOpen">
        <RouterView />
      </main>
    </div>

    <footer class="app-footer">
      <a
        class="app-footer__link"
        href="https://github.com/PoemMisty/CFData-WEB"
        target="_blank"
        rel="noopener noreferrer"
        aria-label="在 GitHub 上查看 CFData-WEB 仓库"
      >
        <svg
          viewBox="0 0 24 24"
          width="20"
          height="20"
          aria-hidden="true"
          focusable="false"
        >
          <path
            fill="currentColor"
            d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"
          />
        </svg>
      </a>
    </footer>

    <ProxyWarningModal />
    <UiToastHost />
  </div>
</template>

<style scoped>
.app {
  /* 默认回退到设计令牌；挂载后由 ResizeObserver 写入真实 Header 高度。 */
  --cf-header-height-actual: var(--cf-header-height);
  display: flex;
  flex-direction: column;
  min-height: 100vh;
}

.app-header {
  position: sticky;
  top: 0;
  z-index: var(--cf-z-header);
  border-bottom: 1px solid var(--cf-border);
  background: color-mix(in srgb, var(--cf-surface) 88%, transparent);
  backdrop-filter: blur(10px);
}

.app-header__inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: nowrap;
  gap: var(--cf-space-4);
  max-width: var(--cf-content-max);
  min-height: var(--cf-header-height);
  margin: 0 auto;
  padding: var(--cf-space-2) var(--cf-space-4);
}

.brand {
  position: relative;
  display: inline-flex;
  align-items: center;
  min-width: 0;
  margin-right: auto;
}

/* 品牌首页链接：仅包裹图形与文字，升级图标作为兄弟节点避免锚点嵌套。 */
.brand__home {
  display: inline-flex;
  align-items: center;
  gap: var(--cf-space-3);
  min-width: 0;
  color: inherit;
  text-decoration: none;
}

.brand__mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  flex: none;
  padding: 0;
  border-radius: var(--cf-radius-md);
  background: none;
  box-shadow: var(--cf-shadow-sm);
}

/* 品牌图标：整块填充圆角容器，保留图标自身透明角，不额外加底色。 */
.brand__mark-img {
  display: block;
  width: 100%;
  height: 100%;
  object-fit: cover;
  border-radius: inherit;
}

.brand__text {
  display: flex;
  flex-direction: column;
  line-height: 1.2;
  min-width: 0;
}

/* 品牌标题行：标题与版本号；升级图标作为兄弟节点锚定品牌容器。 */
.brand__title-row {
  display: inline-flex;
  align-items: center;
  gap: var(--cf-space-2);
  min-width: 0;
}

.brand__version {
  padding: 1px 6px;
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface-alt);
  color: var(--cf-text-muted);
  font-family: var(--cf-font-mono);
  font-size: 11px;
  line-height: 1.2;
  user-select: none;
}

/* 升级提醒：仅在检测到更新时出现，锚定品牌标题右侧/上方；默认图标右移出标题文字
 * 区域，361–382px 由媒体查询改为上移垂直命中区（见文末），避免覆盖标题字形且点击
 * 标题应进入首页链接（361–382 命中区与标题行盒顶缘 1px 重叠属保留 24px 高度的取舍）。 */
.brand__update {
  position: absolute;
  right: -16px;
  top: 13px;
  z-index: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 15px;
  height: 15px;
  border-radius: 50%;
  background: var(--cf-info);
  color: var(--cf-primary-contrast);
  font-size: 10px;
  font-weight: 700;
  line-height: 1;
  text-decoration: none;
  box-shadow: var(--cf-shadow-sm);
}

/*
 * 升级图标视觉尺寸保持 15×15；通过绝对定位伪元素扩展可点击区域，默认右向外扩
 * 26px、左侧不外扩，形成 41×41 命中区（左缘位于标题右缘外 1px，不覆盖标题字形）。
 * 窄区间按可用间距收窄左/右外扩，361–382px 改为上移图标与 30×24 垂直命中区
 * （见文末媒体查询），始终满足触控 ≥24×24。
 * 伪元素不参与布局，因此不会撑大或错位 Header。
 */
.brand__update::after {
  content: '';
  position: absolute;
  inset: -13px -26px -13px 0;
  border-radius: 50%;
}

.brand__name {
  font-size: var(--cf-text-lg);
  font-weight: 750;
  letter-spacing: -0.01em;
  /* 品牌标题不换行：窄屏通过压缩间距/字号保持单行，避免折成两行撑高 Header。 */
  white-space: nowrap;
}

.brand__subtitle {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.app-header__actions {
  display: flex;
  align-items: center;
  flex: none;
  gap: var(--cf-space-3);
}

.theme-switch {
  display: inline-flex;
  gap: 2px;
  padding: 2px;
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-full);
  background: var(--cf-surface-alt);
}

.theme-switch__option {
  height: 28px;
  padding: 0 var(--cf-space-3);
  border-radius: var(--cf-radius-full);
  font-size: var(--cf-text-xs);
  font-weight: 600;
  white-space: nowrap;
  color: var(--cf-text-muted);
  transition:
    background-color var(--cf-transition-fast),
    color var(--cf-transition-fast);
}

/* 宽屏显示完整文案，窄屏切换为窄屏短文案（浅/系统/深），二者互斥。 */
.theme-switch__label--short {
  display: none;
}

.theme-switch__option:hover {
  color: var(--cf-text);
}

.theme-switch__option.is-active {
  background: var(--cf-surface);
  color: var(--cf-text);
  box-shadow: var(--cf-shadow-sm);
}

/* 连接徽标按钮：去除原生外观，仅保留可点击的徽标本体。 */
.connection-badge {
  padding: 0;
  border: none;
  background: none;
  cursor: pointer;
  line-height: 0;
}

.app-header__menu {
  display: none;
  flex: none;
  flex-direction: column;
  justify-content: center;
  gap: 4px;
  width: 36px;
  height: 36px;
  padding: 0 8px;
  border-radius: var(--cf-radius-sm);
  border: 1px solid var(--cf-border);
}

.app-header__menu-bar {
  display: block;
  height: 2px;
  border-radius: 2px;
  background: var(--cf-text);
}

.app-body {
  display: flex;
  gap: var(--cf-space-5);
  width: 100%;
  max-width: var(--cf-content-max);
  margin: 0 auto;
  padding: var(--cf-space-5) var(--cf-space-4) var(--cf-space-8);
}

.app-nav {
  flex: none;
  width: 216px;
}

.app-nav__list {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-1);
  position: sticky;
  top: calc(var(--cf-header-height-actual) + var(--cf-space-4));
}

.app-nav__link {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--cf-space-3);
  border-radius: var(--cf-radius-sm);
  border: 1px solid transparent;
  color: var(--cf-text-muted);
  transition:
    background-color var(--cf-transition-fast),
    color var(--cf-transition-fast),
    border-color var(--cf-transition-fast);
}

.app-nav__link:hover {
  background: var(--cf-surface-alt);
  color: var(--cf-text);
}

.app-nav__link.router-link-exact-active {
  background: var(--cf-surface);
  border-color: var(--cf-border);
  color: var(--cf-primary);
  box-shadow: var(--cf-shadow-sm);
}

.app-nav__label {
  font-weight: 600;
  font-size: var(--cf-text-sm);
}

.app-nav__hint {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.app-main {
  flex: 1 1 auto;
  min-width: 0;
}

.app-nav__scrim {
  display: none;
}

/* 全局页脚：用 margin-top:auto 把 GitHub 图标推到视口底部居中。 */
.app-footer {
  margin-top: auto;
  display: flex;
  justify-content: center;
  align-items: center;
  padding: var(--cf-space-4) var(--cf-space-4)
    calc(var(--cf-space-6) + env(safe-area-inset-bottom, 0px));
}

.app-footer__link {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  border-radius: var(--cf-radius-md);
  color: var(--cf-text-muted);
  transition:
    color var(--cf-transition-fast),
    background var(--cf-transition-fast);
}

.app-footer__link:hover {
  color: var(--cf-text);
  background: var(--cf-surface-alt);
}

.app-footer__link:focus-visible {
  outline: 2px solid var(--cf-focus-ring);
  outline-offset: 2px;
}

/* 与 tokens.css 的 --cf-bp-nav 一致；媒体查询不能使用 CSS 变量，故保留字面量。 */
@media (max-width: 960px) {
  .app-body {
    flex-direction: column;
    gap: var(--cf-space-4);
  }

  .app-nav {
    position: fixed;
    /* 与 Header 真实底部对齐，避免折行/紧凑布局时压住控制栏。 */
    top: var(--cf-header-height-actual);
    left: 0;
    bottom: 0;
    z-index: var(--cf-z-drawer);
    width: min(280px, 82vw);
    padding: var(--cf-space-4);
    background: var(--cf-surface);
    border-right: 1px solid var(--cf-border);
    box-shadow: var(--cf-shadow-lg);
    transform: translateX(-104%);
    transition: transform var(--cf-transition-base);
    overflow-y: auto;
  }

  .app-nav.is-open {
    transform: translateX(0);
  }

  .app-nav__list {
    position: static;
  }

  .app-nav__scrim {
    display: block;
    position: fixed;
    inset: var(--cf-header-height-actual) 0 0;
    z-index: calc(var(--cf-z-drawer) - 1);
    background: var(--cf-overlay);
  }

  .app-header__menu {
    display: flex;
  }
}

@media (max-width: 720px) {
  /* 不折行：通过压缩间距与隐藏副标题保持控制栏单行。 */
  .app-header__inner {
    gap: var(--cf-space-2);
    padding-left: var(--cf-space-3);
    padding-right: var(--cf-space-3);
  }

  /* 窄屏空间紧张：隐藏版本小字；升级提醒图标仍保留。 */
  .brand__version {
    display: none;
  }

  .brand__subtitle {
    display: none;
  }

  .app-header__actions {
    gap: var(--cf-space-2);
  }
}

@media (max-width: 414px) {
  /* 窄屏进一步压缩，主题切换改用窄屏短文案（浅/系统/深）。 */
  .app-header__inner {
    gap: var(--cf-space-1);
    padding-left: var(--cf-space-2);
    padding-right: var(--cf-space-2);
  }

  .app-header__actions {
    gap: var(--cf-space-1);
  }

  .brand__home {
    gap: var(--cf-space-2);
  }

  /* 窄屏略缩品牌标题字号，配合 nowrap 保证 320–414 单行且无横向溢出。 */
  .brand__name {
    font-size: var(--cf-text-md);
  }

  .brand__mark {
    width: 32px;
    height: 32px;
  }

  .theme-switch__label--full {
    display: none;
  }

  .theme-switch__label--short {
    display: inline;
  }

  .theme-switch__option {
    padding: 0 var(--cf-space-2);
  }

  .connection-badge :deep(.ui-badge) {
    padding: 0 var(--cf-space-2);
  }

  .app-header__menu {
    width: 32px;
    height: 32px;
    padding: 0 6px;
  }
}

@media (min-width: 415px) and (max-width: 510px) {
  /*
   * 415–510px 紧凑过渡区防重叠：沿用 ≤414 的紧凑策略（窄屏短文案/间距/15px 标题/32px
   * 菜单与图标），不改变 ≤414 基线。品牌容器在右侧预留 23px 给升级图标及其命中区：
   * 图标视觉盒右移到标题右缘外 2px（right:6px），::after 左扩 1px、右扩 25px 构成
   * 41×41 不对称命中区；左缘距标题右缘 1px、右缘距主题切换保持 ≥1px 正间距。
   * 覆盖到 510px 可保证 506/507 边界不因主题切换完整文案恢复而贴边重叠。
   */
  .app-header__inner {
    gap: var(--cf-space-1);
    padding-left: var(--cf-space-2);
    padding-right: var(--cf-space-2);
  }

  .app-header__actions {
    gap: var(--cf-space-1);
  }

  .brand {
    padding-right: 23px;
  }

  .brand__update {
    right: 6px;
  }

  .brand__update::after {
    inset: -13px -25px -13px -1px;
  }

  .brand__home {
    gap: var(--cf-space-2);
  }

  .brand__name {
    font-size: var(--cf-text-md);
  }

  .brand__mark {
    width: 32px;
    height: 32px;
  }

  .theme-switch__label--full {
    display: none;
  }

  .theme-switch__label--short {
    display: inline;
  }

  .theme-switch__option {
    padding: 0 var(--cf-space-2);
  }

  .connection-badge :deep(.ui-badge) {
    padding: 0 var(--cf-space-2);
  }

  .app-header__menu {
    width: 32px;
    height: 32px;
    padding: 0 6px;
  }
}

@media (min-width: 383px) and (max-width: 400px) {
  /*
   * 383–400px 标题与主题切换水平间距收窄到约 26–43px，无法容纳 41px 宽命中区；
   * 以左右不对称外扩（左 0.5px、右 8.5px）收窄为 24×41，左缘仍位于标题右缘外
   * 0.5px、右缘距主题切换 ≥1px，满足触控最小面积且不覆盖标题字形。
   */
  .brand__update::after {
    inset: -13px -8.5px -13px -0.5px;
  }
}

@media (min-width: 361px) and (max-width: 382px) {
  /*
   * 361–382px 品牌标题可见但标题与主题切换间距不足 24px，水平方向无安全命中空间；
   * 将图标上移到标题行上方（视觉盒 y 约 6–21px，不覆盖标题行盒/字形），命中区改以垂直
   * 方向为主（30×24，左扩 15px、上 6px、下 3px，覆盖 y 0–24px），右缘不超过品牌右缘、
   * 不触及主题切换。
   * 取舍：命中区顶部已贴齐视口上缘 y=0，为保持 24px 高度且不把命中区移出视口，底缘
   * y=24 与标题行盒顶缘 y=23 重叠 1px；该 1px 不覆盖标题字形，标题右端/右下/右上/
   * 中心仍命中首页链接，视觉盒本身完全位于标题行上方。
   */
  .brand__update {
    top: -10px;
    right: 0;
  }

  .brand__update::after {
    inset: -6px 0 -3px -15px;
  }
}

@media (min-width: 511px) and (max-width: 525px) {
  /*
   * 511–525px 恢复完整主题文案后标题与主题切换间距约 28–44px，仍不足以容纳
   * 41px 宽命中区；保留图标在标题右侧外 1px，并把 ::after 右扩收窄为 10px
   * （命中区 25×41），右缘距主题切换 ≥1px；526px 起基础 41×41 命中区可安全使用。
   */
  .brand__update::after {
    inset: -13px -10px -13px 0;
  }
}

@media (max-width: 360px) {
  /* 极窄屏仅保留品牌图形，确保控制栏完整可见。 */
  .brand__text {
    display: none;
  }
}
</style>
