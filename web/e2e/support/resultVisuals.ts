import type { BrowserContext, Page } from '@playwright/test'

/** 浏览器内采样的单个前景/背景对比度结果。 */
export interface ContrastSample {
  /** `IP-质量-角色` 形式的样本标识。 */
  label: string
  /** 按 WCAG 相对亮度公式计算的对比度（保留两位小数）。 */
  ratio: number
  /** 计算采用的前景色（rgb/rgba 文本）。 */
  foreground: string
  /** 计算采用的实际合成背景色。 */
  background: string
}

/**
 * 注入内存剪贴板记录器。
 *
 * 覆盖 navigator.clipboard.writeText，将写入文本追加到 `window.__copied`，
 * 供复制 ip:port / [ip]:port 的浏览器级断言读取；必须在 goto 前调用。
 */
export async function installClipboardRecorder(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    const flags = window as unknown as { __copied: string[] }
    flags.__copied = []
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          flags.__copied.push(text)
        },
      },
    })
  })
}

/** 读取内存剪贴板已记录的文本列表。 */
export async function readCopied(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as unknown as { __copied?: string[] }).__copied ?? [])
}

/** 对比度采样的角色与选择器映射（作为 evaluate 入参传入，避免序列化引用模块常量）。 */
const CONTRAST_TARGETS: Array<[string, string]> = [
  ['text', 'td:nth-child(2)'],
  ['ip', '.official-ip, .nsb-ip'],
  ['detail', '.ip-detail-link'],
  ['marker', '.ip-origin-marker'],
  ['speedText', '.test-results__speed, .nsb-results__speed'],
  ['speedBtn', '.test-results__speed-btn, .nsb-results__speed-btn'],
  ['badge', '.ui-badge'],
]

/** 浏览器内对比度采样脚本入参。 */
interface ContrastEvaluateArgs {
  rootSel: string
  roleFilter: string[] | null
  targets: Array<[string, string]>
}

/**
 * 在页面内按真实合成色采样结果表对比度。
 *
 * 独立成顶层函数供 `page.evaluate` 序列化执行，不得引用模块级运行时变量；所有
 * 依赖均通过入参传入。
 */
function sampleContrastInPage(args: ContrastEvaluateArgs): ContrastSample[] {
  const { rootSel, roleFilter, targets } = args
  type Rgba = { r: number; g: number; b: number; a: number }
  const parseColor = (raw: string): Rgba => {
    const match = raw.match(/rgba?\(([^)]+)\)/)
    if (!match) {
      return { r: 0, g: 0, b: 0, a: 1 }
    }
    const parts = match[1].split(',').map((part) => Number.parseFloat(part.trim()))
    return { r: parts[0], g: parts[1], b: parts[2], a: parts[3] ?? 1 }
  }
  const blend = (top: Rgba, bottom: Rgba): Rgba => ({
    r: top.r * top.a + bottom.r * (1 - top.a),
    g: top.g * top.a + bottom.g * (1 - top.a),
    b: top.b * top.a + bottom.b * (1 - top.a),
    a: 1,
  })
  const effectiveBackground = (element: Element): Rgba => {
    const layers: Rgba[] = []
    for (let node: Element | null = element; node; node = node.parentElement) {
      const color = parseColor(getComputedStyle(node).backgroundColor)
      if (color.a > 0) {
        layers.push(color)
      }
    }
    let base: Rgba = { r: 255, g: 255, b: 255, a: 1 }
    for (let index = layers.length - 1; index >= 0; index -= 1) {
      base = blend(layers[index], base)
    }
    return base
  }
  const luminance = (color: Rgba): number => {
    const channel = (value: number): number => {
      const normalized = value / 255
      return normalized <= 0.03928
        ? normalized / 12.92
        : ((normalized + 0.055) / 1.055) ** 2.4
    }
    return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
  }
  const ratioOf = (foreground: Rgba, background: Rgba): number => {
    const left = luminance(foreground)
    const right = luminance(background)
    return (Math.max(left, right) + 0.05) / (Math.min(left, right) + 0.05)
  }
  const fmt = (color: Rgba): string =>
    `rgb(${Math.round(color.r)}, ${Math.round(color.g)}, ${Math.round(color.b)})`

  const root = document.querySelector(rootSel)
  if (!root) {
    return []
  }
  const samples: ContrastSample[] = []
  for (const row of Array.from(root.querySelectorAll('tbody tr'))) {
    const ip = row.querySelector('.official-ip, .nsb-ip')?.textContent?.trim() ?? 'unknown'
    const quality = row.getAttribute('data-quality') ?? 'none'
    for (const [role, selector] of targets) {
      if (roleFilter && !roleFilter.includes(role)) {
        continue
      }
      const element = row.querySelector(selector)
      if (!element) {
        continue
      }
      const background = effectiveBackground(element)
      const foreground = parseColor(getComputedStyle(element).color)
      samples.push({
        label: `${ip}-${quality}-${role}`,
        ratio: Number(ratioOf(foreground, background).toFixed(2)),
        foreground: fmt(foreground),
        background: fmt(background),
      })
    }
  }
  return samples
}

/**
 * 按真实合成色计算结果表每行文字/IP 链接/详情标记/测速按钮/徽标对比度。
 *
 * 从目标元素向上收集非透明背景色，自底向上合成（含 td 背景蒙版与徽标半透明底），
 * 再按 WCAG 公式计算相对亮度对比度；返回所有样本供测试逐一断言 ≥4.5:1。
 *
 * @param page Playwright 页面。
 * @param rootSelector 结果表容器选择器（如 `.test-results` / `.nsb-results`）。
 * @param roles 可选角色过滤（`text`/`ip`/`detail`/`marker`/`speedText`/`speedBtn`/`badge`）；
 *   省略时采样全部角色，用于 hover/focus 等单一状态的定点断言。
 */
export async function collectContrastSamples(
  page: Page,
  rootSelector: string,
  roles?: string[],
): Promise<ContrastSample[]> {
  return page.evaluate(sampleContrastInPage, {
    rootSel: rootSelector,
    roleFilter: roles ?? null,
    targets: CONTRAST_TARGETS,
  })
}

/**
 * 读取主题 CSS 变量在当前主题下的实际计算色（`rgb(...)` 文本）。
 *
 * 通过临时探针元素让浏览器解析 `var(--cf-*)`，避免在测试中重复硬编码令牌色值。
 *
 * @param page Playwright 页面。
 * @param variable CSS 自定义属性名（含 `--` 前缀）。
 */
export async function readCssColor(page: Page, variable: string): Promise<string> {
  return page.evaluate((name) => {
    const probe = document.createElement('span')
    probe.style.color = `var(${name})`
    probe.style.display = 'none'
    document.body.appendChild(probe)
    const color = getComputedStyle(probe).color
    probe.remove()
    return color
  }, variable)
}

/**
 * 切换页面主题（直接写入 `<html data-theme>`，与主题 store 的落盘结果一致）。
 *
 * @param page Playwright 页面。
 * @param theme `light` 或 `dark`。
 */
export async function setResultTheme(page: Page, theme: 'light' | 'dark'): Promise<void> {
  await page.evaluate((next) => {
    document.documentElement.dataset.theme = next
  }, theme)
}

/**
 * 检查全部样式表中是否存在针对 IP 标记的 `@media (hover: none)` 常显规则。
 *
 * 递归遍历 `CSSMediaRule`，命中 `hover: none` 且内部选择器包含
 * `.ip-detail-link`/`.ip-origin-marker` 时返回规则文本；空数组表示未常驻显示。
 */
export async function findHoverNoneMarkerRules(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const hits: string[] = []
    const visit = (rules: CSSRuleList, mediaText: string): void => {
      for (const rule of Array.from(rules)) {
        if (rule instanceof CSSMediaRule) {
          visit(rule.cssRules, `${mediaText} ${rule.conditionText}`)
          continue
        }
        if (
          /hover\s*:\s*none/.test(mediaText) &&
          /\.(ip-detail-link|ip-origin-marker)\b/.test(rule.cssText)
        ) {
          hits.push(rule.cssText)
        }
      }
    }
    for (const sheet of Array.from(document.styleSheets)) {
      try {
        visit(sheet.cssRules, '')
      } catch {
        // 跨域样式表不可读时忽略；本应用产物均为同源内嵌样式。
      }
    }
    return hits
  })
}
