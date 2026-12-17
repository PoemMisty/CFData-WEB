import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { THEME_STORAGE_KEY, isThemeMode, resolveTheme, useThemeStore } from './theme'

beforeEach(() => {
  setActivePinia(createPinia())
  window.localStorage.clear()
  document.documentElement.removeAttribute('data-theme')
})

afterEach(() => {
  vi.unstubAllGlobals()
  window.localStorage.clear()
  document.documentElement.removeAttribute('data-theme')
  delete (window as unknown as { CFDataAndroid?: unknown }).CFDataAndroid
})

/** 安装 Android 主题桥桩，按调用顺序记录 setThemeMode 与 setDarkModeStatusBar 参数。 */
function installAndroidBridge(options: { withThemeMode?: boolean } = {}) {
  const modes: string[] = []
  const bars: boolean[] = []
  const bridge: {
    setDarkModeStatusBar: (dark: boolean) => void
    setThemeMode?: (mode: string) => void
  } = {
    setDarkModeStatusBar: (dark) => bars.push(dark),
  }
  if (options.withThemeMode !== false) {
    bridge.setThemeMode = (mode) => modes.push(mode)
  }
  ;(window as unknown as { CFDataAndroid?: typeof bridge }).CFDataAndroid = bridge
  return { modes, bars }
}

describe('resolveTheme', () => {
  it('强制浅色不跟随系统', () => {
    expect(resolveTheme('light', true)).toBe('light')
    expect(resolveTheme('light', false)).toBe('light')
  })

  it('强制深色不跟随系统', () => {
    expect(resolveTheme('dark', true)).toBe('dark')
    expect(resolveTheme('dark', false)).toBe('dark')
  })

  it('auto 跟随系统偏好', () => {
    expect(resolveTheme('auto', true)).toBe('dark')
    expect(resolveTheme('auto', false)).toBe('light')
  })
})

describe('isThemeMode', () => {
  it('接受合法模式', () => {
    expect(isThemeMode('light')).toBe(true)
    expect(isThemeMode('dark')).toBe(true)
    expect(isThemeMode('auto')).toBe(true)
  })

  it('拒绝非法值', () => {
    expect(isThemeMode('blue')).toBe(false)
    expect(isThemeMode(null)).toBe(false)
    expect(isThemeMode(1)).toBe(false)
  })
})

describe('theme store', () => {
  it('setMode 持久化并写入 data-theme', () => {
    const store = useThemeStore()

    store.setMode('dark')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')

    store.setMode('light')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light')
    expect(document.documentElement.dataset.theme).toBe('light')
  })

  it('同步 Android 壳状态栏主题', () => {
    const calls: boolean[] = []
    ;(
      window as unknown as {
        CFDataAndroid?: { setDarkModeStatusBar?: (dark: boolean) => void }
      }
    ).CFDataAndroid = {
      setDarkModeStatusBar: (dark: boolean) => {
        calls.push(dark)
      },
    }
    const store = useThemeStore()

    store.setMode('dark')
    store.setMode('light')
    expect(calls).toEqual([true, false])
  })

  it('setMode 同步 setThemeMode 且 setDarkModeStatusBar 按 resolved 调用', () => {
    const { modes, bars } = installAndroidBridge()
    const store = useThemeStore()

    store.setMode('dark')
    store.setMode('light')
    store.setMode('auto')
    expect(modes).toEqual(['dark', 'light', 'auto'])
    // 未 init/未 stub matchMedia 时 prefersDark 为 false，auto 解析为 light。
    expect(bars).toEqual([true, false, false])
  })

  it('init 读取 localStorage 的 dark 后 apply 同步 setThemeMode(dark)', () => {
    const { modes, bars } = installAndroidBridge()
    window.localStorage.setItem(THEME_STORAGE_KEY, 'dark')
    const store = useThemeStore()

    store.init()
    expect(modes).toEqual(['dark'])
    expect(bars).toEqual([true])
    store.dispose()
  })

  it('旧壳仅有 setDarkModeStatusBar 时仍正常同步', () => {
    const { modes, bars } = installAndroidBridge({ withThemeMode: false })
    const store = useThemeStore()

    store.setMode('dark')
    expect(modes).toEqual([])
    expect(bars).toEqual([true])
  })

  it('auto 收到原生主题事件时每次 apply 都同步 setThemeMode(auto)', () => {
    const { modes, bars } = installAndroidBridge()
    const store = useThemeStore()
    store.init()
    modes.length = 0
    bars.length = 0

    window.dispatchEvent(new CustomEvent('cfdata:native-theme', { detail: { dark: true } }))
    expect(modes).toEqual(['auto'])
    expect(bars).toEqual([true])
    store.dispose()
  })

  it('init 从 localStorage 读取偏好并应用', () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, 'dark')
    const store = useThemeStore()

    store.init()
    expect(store.mode).toBe('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')
    store.dispose()
  })

  it('auto 跟随 matchMedia 并在系统变化时重新应用', () => {
    const { modes, bars } = installAndroidBridge()
    let changeHandler: ((event: MediaQueryListEvent) => void) | undefined
    const mediaQuery = {
      matches: false,
      media: '(prefers-color-scheme: dark)',
      addEventListener: (type: string, handler: (event: MediaQueryListEvent) => void) => {
        if (type === 'change') {
          changeHandler = handler
        }
      },
      removeEventListener: () => {
        changeHandler = undefined
      },
    } as unknown as MediaQueryList
    vi.stubGlobal('matchMedia', vi.fn(() => mediaQuery))

    const store = useThemeStore()
    store.init()

    expect(store.mode).toBe('auto')
    expect(store.resolved).toBe('light')
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(modes).toEqual(['auto'])
    expect(bars).toEqual([false])

    changeHandler?.({ matches: true } as MediaQueryListEvent)
    expect(store.prefersDark).toBe(true)
    expect(store.resolved).toBe('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(modes).toEqual(['auto', 'auto'])
    expect(bars).toEqual([false, true])

    store.dispose()
    expect(changeHandler).toBeUndefined()
  })

  it('强制 light 模式收到原生主题事件仍保持页面主题并回写状态栏', () => {
    const calls: boolean[] = []
    ;(
      window as unknown as {
        CFDataAndroid?: { setDarkModeStatusBar?: (dark: boolean) => void }
      }
    ).CFDataAndroid = {
      setDarkModeStatusBar: (dark: boolean) => calls.push(dark),
    }
    const store = useThemeStore()
    store.init()
    store.setMode('light')
    calls.length = 0

    window.dispatchEvent(new CustomEvent('cfdata:native-theme', { detail: { dark: true } }))
    expect(store.prefersDark).toBe(true)
    expect(store.resolved).toBe('light')
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(calls).toEqual([false])
    store.dispose()
  })

  it('强制 dark 模式收到原生主题事件仍保持页面主题并回写状态栏', () => {
    const calls: boolean[] = []
    ;(
      window as unknown as {
        CFDataAndroid?: { setDarkModeStatusBar?: (dark: boolean) => void }
      }
    ).CFDataAndroid = {
      setDarkModeStatusBar: (dark: boolean) => calls.push(dark),
    }
    const store = useThemeStore()
    store.init()
    store.setMode('dark')
    calls.length = 0

    window.dispatchEvent(new CustomEvent('cfdata:native-theme', { detail: { dark: false } }))
    expect(store.prefersDark).toBe(false)
    expect(store.resolved).toBe('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(calls).toEqual([true])
    store.dispose()
  })

  it('auto 响应原生壳 cfdata:native-theme 事件并同步状态栏', () => {
    const calls: boolean[] = []
    ;(
      window as unknown as {
        CFDataAndroid?: { setDarkModeStatusBar?: (dark: boolean) => void }
      }
    ).CFDataAndroid = {
      setDarkModeStatusBar: (dark: boolean) => calls.push(dark),
    }
    const store = useThemeStore()
    store.init()
    expect(document.documentElement.dataset.theme).toBe('light')

    window.dispatchEvent(new CustomEvent('cfdata:native-theme', { detail: { dark: true } }))
    expect(store.prefersDark).toBe(true)
    expect(document.documentElement.dataset.theme).toBe('dark')

    window.dispatchEvent(new CustomEvent('cfdata:native-theme', { detail: { dark: false } }))
    expect(store.resolved).toBe('light')
    expect(document.documentElement.dataset.theme).toBe('light')
    // 初始 apply + 两次事件同步状态栏。
    expect(calls).toEqual([false, true, false])
    store.dispose()
  })
})
