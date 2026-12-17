import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

/** 主题偏好：跟随系统、强制浅色、强制深色。 */
export type ThemeMode = 'light' | 'dark' | 'auto'

/** 解析后的实际主题。 */
export type ResolvedTheme = 'light' | 'dark'

/** localStorage 持久化键名。 */
export const THEME_STORAGE_KEY = 'cfdata.theme'

const THEME_MODES: readonly ThemeMode[] = ['light', 'dark', 'auto']

/**
 * 解析主题模式为实际主题。
 *
 * 纯函数，便于测试；auto 时依据系统偏好返回 light/dark。
 */
export function resolveTheme(mode: ThemeMode, prefersDark: boolean): ResolvedTheme {
  if (mode === 'auto') {
    return prefersDark ? 'dark' : 'light'
  }
  return mode
}

/** 判断任意值是否为合法主题模式。 */
export function isThemeMode(value: unknown): value is ThemeMode {
  return typeof value === 'string' && (THEME_MODES as readonly string[]).includes(value)
}

/** Android 原生壳可选主题桥方法；旧壳可能仅实现 setDarkModeStatusBar。 */
interface CFDataAndroidThemeBridge {
  setDarkModeStatusBar?: (dark: boolean) => void
  setThemeMode?: (mode: ThemeMode) => void
}

/**
 * 主题 store：管理偏好、持久化、系统偏好监听与实际主题应用。
 *
 * 状态封装在 store 内，避免模块级可变全局；auto 模式监听
 * `prefers-color-scheme` 变化并重新应用。
 */
export const useThemeStore = defineStore('theme', () => {
  /** 当前主题偏好。 */
  const mode = ref<ThemeMode>('auto')
  /** 系统是否偏好深色。 */
  const prefersDark = ref(false)
  /** 解析后的实际主题。 */
  const resolved = computed<ResolvedTheme>(() => resolveTheme(mode.value, prefersDark.value))

  let mediaQuery: MediaQueryList | null = null

  /**
   * 把实际主题写入 <html data-theme>，并同步 Android 壳（非 Android 环境忽略）。
   *
   * 先经 `setThemeMode(mode)` 把当前模式（light/dark/auto）持久化到原生壳，使下次
   * 启动遮罩/状态栏也跟随应用主题配置；再按实际解析结果调用
   * `setDarkModeStatusBar`。两个桥调用各自独立 try/catch：旧壳缺少 `setThemeMode`
   * 或单次调用抛异常时互不影响，均静默跳过。
   */
  function apply(): void {
    document.documentElement.dataset.theme = resolved.value
    let bridge: CFDataAndroidThemeBridge | undefined
    try {
      bridge = (
        window as unknown as { CFDataAndroid?: CFDataAndroidThemeBridge }
      ).CFDataAndroid
    } catch {
      // 读取桥对象失败时视为无桥，不影响网页主题本身。
      bridge = undefined
    }
    try {
      bridge?.setThemeMode?.(mode.value)
    } catch {
      // 主题模式持久化失败不阻断后续状态栏同步。
    }
    try {
      bridge?.setDarkModeStatusBar?.(resolved.value === 'dark')
    } catch {
      // 状态栏同步失败不影响网页主题本身。
    }
  }

  /** 安全读取本地存储中的主题偏好。 */
  function readStoredMode(): ThemeMode {
    try {
      const stored = window.localStorage.getItem(THEME_STORAGE_KEY)
      return isThemeMode(stored) ? stored : 'auto'
    } catch {
      return 'auto'
    }
  }

  /** 持久化偏好。 */
  function persist(next: ThemeMode): void {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next)
    } catch {
      // 隐私模式等场景下 localStorage 可能不可用，忽略即可。
    }
  }

  /** 系统偏好变化回调。 */
  function onSchemeChange(event: MediaQueryListEvent): void {
    prefersDark.value = event.matches
    if (mode.value === 'auto') {
      apply()
    }
  }

  /**
   * Android 原生壳主题变化兜底回调。
   *
   * 部分 WebView 在自行处理 uiMode 后不会触发 `prefers-color-scheme` 的 change
   * 事件；原生壳通过 `cfdata:native-theme` 事件补发当前深浅色。无论 auto 还是
   * 强制 light/dark 都重新 apply：auto 据此切换实际主题，强制模式虽保持页面主题，
   * 但会再次回写原生状态栏/导航栏，避免系统配置变更改错原生栏配色。
   */
  function onNativeThemeChange(event: Event): void {
    const detail = (event as CustomEvent<{ dark?: unknown }>).detail
    if (typeof detail?.dark !== 'boolean') {
      return
    }
    prefersDark.value = detail.dark
    apply()
  }

  /** 设置主题偏好并立即应用。 */
  function setMode(next: ThemeMode): void {
    mode.value = next
    persist(next)
    apply()
  }

  /** 在应用启动时初始化：读取偏好、订阅系统变化并应用。 */
  function init(): void {
    mode.value = readStoredMode()
    if (typeof window.matchMedia === 'function') {
      mediaQuery = window.matchMedia('(prefers-color-scheme: dark)')
      prefersDark.value = mediaQuery.matches
      mediaQuery.addEventListener('change', onSchemeChange)
    }
    window.addEventListener('cfdata:native-theme', onNativeThemeChange)
    apply()
  }

  /** 取消系统偏好监听（应用卸载/测试清理时使用）。 */
  function dispose(): void {
    if (mediaQuery) {
      mediaQuery.removeEventListener('change', onSchemeChange)
      mediaQuery = null
    }
    window.removeEventListener('cfdata:native-theme', onNativeThemeChange)
  }

  return { mode, prefersDark, resolved, setMode, init, dispose }
})
