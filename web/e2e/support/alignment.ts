import { expect, type Locator } from '@playwright/test'

/** 字段行 ↺ 对齐实测几何（坐标相对视口，单位 px）。 */
export interface FieldAlignmentMetrics {
  /** 下拉控件顶部 y。 */
  controlTop: number
  /** 下拉控件高度。 */
  controlHeight: number
  /** ↺ 按钮顶部 y。 */
  resetTop: number
  /** ↺ 按钮高度。 */
  resetHeight: number
  /** hint 文本顶部 y。 */
  hintTop: number
  /** 下拉控件底边 y。 */
  controlBottom: number
  /** 当前视口宽度。 */
  viewportWidth: number
  /** 文档滚动宽度。 */
  scrollWidth: number
}

/**
 * 断言字段行内 ↺ 与下拉控件同顶同高（差 ≤1px）、hint 位于控件底边之下，
 * 且字段行与页面均不横向溢出；返回实测几何供测试日志留档。
 *
 * field 必须精确指向单个 SpeedUrlField/RelinkField 实例（如 `.speed-url-field`），
 * 避免同页存在多个下拉时命中错误元素。
 */
export async function expectFieldResetAligned(field: Locator): Promise<FieldAlignmentMetrics> {
  await field.scrollIntoViewIfNeeded()
  const control = field.locator('.ui-select__control').first()
  const reset = field.locator('.speed-url-field__reset, .relink-field__reset').first()
  const hint = field.locator('.ui-select__message').first()
  await expect(control).toBeVisible()
  await expect(reset).toBeVisible()
  await expect(hint).toBeVisible()

  const controlBox = await control.boundingBox()
  const resetBox = await reset.boundingBox()
  const hintBox = await hint.boundingBox()
  expect(controlBox, '下拉控件应有几何尺寸').not.toBeNull()
  expect(resetBox, '↺ 应有几何尺寸').not.toBeNull()
  expect(hintBox, 'hint 应有几何尺寸').not.toBeNull()

  const layout = await field.evaluate((element) => {
    const rect = element.getBoundingClientRect()
    return {
      fieldLeft: rect.left,
      fieldRight: rect.right,
      viewportWidth: window.innerWidth,
      scrollWidth: document.documentElement.scrollWidth,
    }
  })
  expect(Math.abs(resetBox!.y - controlBox!.y), '↺ 与控件顶部差应 ≤1px').toBeLessThanOrEqual(1)
  expect(Math.abs(resetBox!.height - controlBox!.height), '↺ 与控件高度差应 ≤1px').toBeLessThanOrEqual(1)
  expect(hintBox!.y, 'hint 应在控件底边之下').toBeGreaterThanOrEqual(
    controlBox!.y + controlBox!.height,
  )
  expect(layout.fieldLeft, '字段行左边不越界').toBeGreaterThanOrEqual(-1)
  expect(layout.fieldRight, '字段行右边不越界').toBeLessThanOrEqual(layout.viewportWidth + 1)
  expect(layout.scrollWidth, '页面不得横向溢出').toBeLessThanOrEqual(layout.viewportWidth + 1)

  return {
    controlTop: controlBox!.y,
    controlHeight: controlBox!.height,
    resetTop: resetBox!.y,
    resetHeight: resetBox!.height,
    hintTop: hintBox!.y,
    controlBottom: controlBox!.y + controlBox!.height,
    viewportWidth: layout.viewportWidth,
    scrollWidth: layout.scrollWidth,
  }
}

/** 输出对齐实测日志，供 E2E 审计留档。 */
export function logFieldAlignment(scope: string, metrics: FieldAlignmentMetrics): void {
  console.log(
    `[align] ${scope} controlTop=${metrics.controlTop.toFixed(2)} ` +
      `controlH=${metrics.controlHeight.toFixed(2)} ` +
      `resetTop=${metrics.resetTop.toFixed(2)} resetH=${metrics.resetHeight.toFixed(2)} ` +
      `hintTop=${metrics.hintTop.toFixed(2)} controlBottom=${metrics.controlBottom.toFixed(2)} ` +
      `viewport=${metrics.viewportWidth} scrollWidth=${metrics.scrollWidth}`,
  )
}
