import { expect, test, type BrowserContext, type Page } from '@playwright/test'
import {
  emitOfficial,
  expandAdvanced,
  installOfficialBackend,
  readOfficialFlags,
  type OfficialBackendOptions,
  type SentFrame,
} from './support/fakeWs'
import { expandScanResults, openResultDock } from './support/dock'
import { expectFieldResetAligned, logFieldAlignment } from './support/alignment'

/** 需要审计的官方页宽度；560/561 覆盖窄屏断点两侧。 */
const WIDTHS = [320, 390, 560, 561, 768, 1280] as const

/** 官方页下行快照夹具。 */
function taskSnapshot(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    label: '官方优选',
    mode: 'official',
    phase: '扫描中',
    message: '正在扫描',
    current: 1,
    total: 10,
    percent: 30,
    resultCount: 0,
    speedCount: 0,
    scanTotal: 10,
    scanSuccess: 0,
    scanFailed: 0,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: 0,
    running: true,
    startedAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:01Z',
    ...overrides,
  }
}

/** 扫描结果负载；可指定数据中心/城市/国家。 */
function scanResult(
  ip: string,
  latencyStr: string,
  dc = 'HKG',
  city = 'HK',
  dcCountry = 'HK',
): Record<string, unknown> {
  return {
    result: { ip, port: 443, dc, dcCountry, region: 'HK', city, latencyStr },
  }
}

/** 测试结果负载；可指定数据中心/城市/国家。 */
function testResult(
  ip: string,
  avg: string,
  speed = '',
  dc = 'HKG',
  city = 'HK',
  dcCountry = 'HK',
): Record<string, unknown> {
  return {
    result: {
      ip,
      port: 443,
      dc,
      dcCountry,
      region: 'HK',
      city,
      minLatency: avg,
      maxLatency: avg,
      avgLatency: avg,
      lossRate: 0,
      speed,
    },
  }
}

/** 地址库精简命中负载：仅 IP 与端口，其余扫描字段为空。 */
function compactHit(ip: string): Record<string, unknown> {
  return {
    result: { ip, port: 80, dc: '', dcCountry: '', region: '', city: '', latencyStr: '' },
  }
}

/** 收集非 WebSocket 握手失败相关的 console/page 错误。 */
function trackConsoleErrors(page: Page): string[] {
  const errors: string[] = []
  const isWsHandshakeFailure = (text: string): boolean =>
    text.includes('WebSocket connection to') && text.includes('/ws')
  page.on('console', (message) => {
    if (message.type() === 'error' && !isWsHandshakeFailure(message.text())) {
      errors.push(message.text())
    }
  })
  page.on('pageerror', (error) => {
    if (!isWsHandshakeFailure(error.message)) {
      errors.push(error.message)
    }
  })
  return errors
}

/** 新建上下文、注入假后端并打开官方页。 */
async function openOfficial(
  context: BrowserContext,
  options: OfficialBackendOptions = {},
): Promise<{ page: Page; errors: string[] }> {
  await installOfficialBackend(context, options)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()
  return { page, errors }
}

/** 等待并读取某类最近上行帧。 */
async function lastFrame(page: Page, type: SentFrame['type']): Promise<SentFrame | undefined> {
  const flags = await readOfficialFlags(page)
  return [...flags.sent].reverse().find((frame) => frame.type === type)
}

test('config/init 回显默认值到官方控件 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  // 必要项常驻可见，高级设置默认收起。
  await expect(page.locator('[data-path="official.ipType"] select')).toBeVisible()
  await expect(page.locator('[data-path="official.port"] select')).toBeVisible()
  await expect(page.locator('[data-testid="advanced-settings"]')).not.toHaveAttribute('open')

  await expect(page.locator('[data-path="official.port"] select')).toHaveValue('443')
  await expandAdvanced(page)
  await expect(page.locator('[data-path="official.threads"] input')).toHaveValue('100')
  await expect(page.locator('[data-path="official.delay"] input')).toHaveValue('500')
  await expect(page.locator('[data-path="official.speed.minMB"] input')).toHaveValue('0.1')
  await expect(page.locator('[data-path="official.speed.limit"] input')).toHaveValue('5')
  await expect(page.getByLabel('测速网址')).toHaveValue('auto')
  await expect(page.getByLabel('扫描方式')).toHaveValue('tcping')

  const flags = await readOfficialFlags(page)
  expect(flags.queryCount).toBeGreaterThanOrEqual(1)
  expect(errors).toEqual([])
  await context.close()
})

test('测速地址可用性：CF 不可用时标记选项且自动模式仍可选内置 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context, {
    speedURLStatus: {
      ready: true,
      urls: [
        {
          url: 'speed.cloudflare.com/__down?bytes=99999999',
          label: 'CF',
          available: false,
          tested: true,
        },
        { url: 'speed.okl.abrdns.com', label: '内置', available: true, tested: true },
      ],
    },
  })
  await expandAdvanced(page)

  const select = page.getByLabel('测速网址')
  await expect(select).toHaveValue('auto')
  await expect(select.locator('option[value="cf"]')).toHaveText('CF（不可用）')
  await expect(select.locator('option[value="builtin"]')).toHaveText('内置')

  await select.selectOption('builtin')
  // 下拉值保持预设标识；实际写入表单的是内置源地址。
  await expect(select).toHaveValue('builtin')
  // 手动输入项选中后展示自定义地址输入框。
  await select.selectOption('custom')
  await expect(page.getByLabel('自定义测速地址')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('后端持久化非法官方端口 1234 时下拉展示兜底标签，开始扫描被阻断并聚焦 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context, { officialPort: 1234 })

  const port = page.locator('[data-path="official.port"] select')
  await expect(port).toHaveValue('1234')
  await expect(port.locator('option:checked')).toHaveText('不支持的端口 1234')
  await expect(port.locator('option:checked')).toBeDisabled()

  await page.locator('.official__start').click()
  // 校验失败不发送 official/start，展示既有错误文案并聚焦端口字段。
  await expect(page.locator('.official-controls')).toContainText('官方端口仅支持')
  await expect(port).toHaveAttribute('aria-invalid', 'true')
  await expect(port).toBeFocused()
  expect((await readOfficialFlags(page)).sent.some((frame) => frame.type === 'official/start')).toBe(false)

  expect(errors).toEqual([])
  await context.close()
})

test('端口仅提供官方 13 端口；非法线程/延迟阻止 official/start 并聚焦错误字段，修正后可发送 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  const startCount = async (): Promise<number> => {
    const flags = await readOfficialFlags(page)
    return flags.sent.filter((frame) => frame.type === 'official/start').length
  }
  const focusedPath = (): Promise<string | null> =>
    page.evaluate(
      () => document.activeElement?.closest('[data-path]')?.getAttribute('data-path') ?? null,
    )

  // 测试端口为下拉选择，只暴露 v1 兼容的 13 个官方端口，不可任意输入。
  const port = page.locator('[data-path="official.port"] select')
  await expect(page.locator('[data-path="official.port"] input')).toHaveCount(0)
  await expect(port.locator('option')).toHaveCount(13)
  await expect(port.locator('option').first()).toHaveText('443 (HTTPS，默认)')
  await expect(port.locator('option[value="80"]')).toHaveText('80 (HTTP)')
  await port.selectOption('8443')
  await expect(port).toHaveValue('8443')

  await expandAdvanced(page)
  await page.locator('[data-path="official.threads"] input').fill('')
  await page.locator('.official__start').click()
  expect(await startCount()).toBe(0)
  await expect.poll(focusedPath).toBe('official.threads')

  await page.locator('[data-path="official.threads"] input').fill('100')
  await page.locator('[data-path="official.delay"] input').fill('-1')
  await page.locator('.official__start').click()
  expect(await startCount()).toBe(0)
  await expect.poll(focusedPath).toBe('official.delay')

  await page.locator('[data-path="official.delay"] input').fill('500')
  await page.locator('.official__start').click()
  expect(await startCount()).toBe(1)

  expect(errors).toEqual([])
  await context.close()
})

test('开始扫描上报内联覆盖配置，结果排序并显示进度与完成提示 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await page.locator('[data-path="official.port"] select').selectOption('8443')
  await expandAdvanced(page)
  await page.locator('[data-path="official.delay"] input').fill('200')
  await page.locator('.official__start').click()

  await expect.poll(async () => Boolean((await lastFrame(page, 'official/start'))?.data)).toBe(true)
  const start = (await lastFrame(page, 'official/start'))!.data as {
    config: { official: Record<string, unknown>; scan: Record<string, unknown> }
  }
  expect(start.config.scan).toEqual({ mode: 'tcping' })
  expect(start.config.official).toEqual({
    ipType: 4,
    threads: 100,
    port: 8443,
    delay: 200,
    dc: '',
    speed: { url: 'auto', threads: 0, minMB: 0.1, limit: 5 },
  })
  expect(Object.keys(start.config)).toEqual(['scan', 'official'])

  await emitOfficial(page, 'official/progress', { snapshot: taskSnapshot({ percent: 60 }) })
  await emitOfficial(page, 'official/result', scanResult('104.16.0.3', '80ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.0.2', '50ms'))
  await emitOfficial(page, 'official/progress', { snapshot: taskSnapshot({ percent: 100 }) })
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({ percent: 100, running: false, phase: '完成', message: '扫描完成' }),
  })

  const bar = page.locator('[role="progressbar"]')
  await expect(bar).toHaveAttribute('aria-valuenow', '100')
  await expandScanResults(page)
  const ips = page.locator('.scan-results .official-ip')
  await expect(ips).toHaveCount(3)
  await expect(ips.nth(0)).toHaveText('104.16.0.1')
  await expect(ips.nth(1)).toHaveText('104.16.0.2')
  await expect(ips.nth(2)).toHaveText('104.16.0.3')
  await expect(page.getByText('官方任务完成')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('精简地址库发送 compact/start，命中逐条展示并完成 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await expandAdvanced(page)
  await page.locator('.official__compact').click()
  await expect.poll(async () => Boolean(await lastFrame(page, 'compact/start'))).toBe(true)

  await emitOfficial(page, 'compact/progress', {
    snapshot: taskSnapshot({
      mode: 'compact',
      phase: '精简第 1 轮',
      current: 1,
      total: 2,
      percent: 50,
      resultCount: 1,
      running: true,
    }),
  })
  await emitOfficial(page, 'compact/hit', compactHit('104.16.9.1'))
  await emitOfficial(page, 'compact/hit', compactHit('104.16.9.2'))

  const bar = page.locator('[role="progressbar"]')
  await expect(bar).toHaveAttribute('aria-label', '地址库精简进度')
  const rows = page.locator('.compact-results tbody tr')
  await expect(rows).toHaveCount(2)
  await expect(page.locator('.compact-results')).toContainText('104.16.9.1')
  // 精简命中单独成卡片，不混入官方扫描/测试表。
  await expect(page.locator('.scan-results')).toHaveCount(0)
  // 仅精简命中时“清空结果”可用，但“结果操作”仅针对官方 scan/test，应隐藏。
  await openResultDock(page)
  await expect(page.locator('.official__clear')).toBeVisible()
  await expect(page.locator('.official__result-actions')).toHaveCount(0)

  await emitOfficial(page, 'compact/progress', {
    snapshot: taskSnapshot({
      mode: 'compact',
      phase: '精简完成',
      current: 2,
      total: 2,
      percent: 100,
      resultCount: 2,
      running: true,
    }),
  })
  await emitOfficial(page, 'compact/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'compact',
      phase: '精简完成',
      message: '精简完成，保留 2 个 IPv4 子网',
      current: 2,
      total: 2,
      percent: 100,
      resultCount: 2,
      running: false,
    }),
  })
  await expect(bar).toHaveAttribute('aria-valuenow', '100')
  await expect(bar).toHaveAttribute('aria-valuetext', /已命中 2 个子网/)

  expect(errors).toEqual([])
  await context.close()
})

test('按数据中心汇总，并可对单个 DC 测试/测速 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.1.1', '20ms', 'HKG', 'Hong Kong'))
  await emitOfficial(page, 'official/result', scanResult('104.16.1.2', '30ms', 'HKG', 'Hong Kong'))
  await emitOfficial(page, 'official/result', scanResult('104.16.2.1', '50ms', 'SJC', 'San Jose', 'US'))
  await expect(page.locator('[data-testid="dc-summary"] tbody tr')).toHaveCount(2)

  const hkg = page.locator('[data-dc="HKG"]')
  const sjc = page.locator('[data-dc="SJC"]')
  await expect(hkg.locator('td').nth(3)).toHaveText('20ms')
  await expect(hkg.locator('td').nth(4)).toHaveText('2')
  await expect(sjc.locator('td').nth(3)).toHaveText('50ms')
  await expect(sjc.locator('td').nth(4)).toHaveText('1')

  // 320px 窄屏：sticky 操作列保证测试按钮无需横向滚动即可见。
  await page.setViewportSize({ width: 320, height: 900 })
  await expect
    .poll(async () => {
      const box = await hkg.locator('.dc-summary__test').boundingBox()
      return box ? box.x + box.width : Number.POSITIVE_INFINITY
    })
    .toBeLessThanOrEqual(320 + 1)
  await page.setViewportSize({ width: 1280, height: 900 })

  // 测试 HKG：只发送该 DC 的去重 IP，且覆盖 official.dc 为空。
  await hkg.locator('.dc-summary__test').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'official/test'))?.data)).toBe(true)
  const testFrame = (await lastFrame(page, 'official/test'))!.data as {
    ips: string[]
    candidates: Array<{ ip: string; dc: string }>
    config: { official: { dc: string } }
  }
  expect(testFrame.ips).toEqual(['104.16.1.1', '104.16.1.2'])
  // 携带当前 DC 汇总行的扫描元数据，供后端回填数据中心过滤。
  expect(testFrame.candidates.map((item) => [item.ip, item.dc])).toEqual([
    ['104.16.1.1', 'HKG'],
    ['104.16.1.2', 'HKG'],
  ])
  expect(testFrame.config.official.dc).toBe('')

  // 注入该 DC 的测试结果并结束测试任务，复位 pending。
  await emitOfficial(page, 'official/test_result', testResult('104.16.1.1', '18ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.1.2', '28ms'))
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      running: false,
      percent: 100,
      phase: '详细测试完成',
      testCount: 2,
      startedAt: 'dc-test-1',
    }),
  })
  await expect(page.locator('.test-results .official-ip')).toHaveCount(2)

  // 未测试的 SJC 仍处于测试阶段，只显示“测试”，不渲染“测速”。
  await expect(sjc.locator('.dc-summary__test')).toBeVisible()
  await expect(sjc.locator('.dc-summary__speed')).toHaveCount(0)
  // HKG 已有测试结果，进入测速阶段后“测速”按钮可用。
  await expect(hkg.locator('.dc-summary__speed')).toBeEnabled()
  await hkg.locator('.dc-summary__speed').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)
  const batch = (await lastFrame(page, 'speed/batch'))!.data as {
    targets: Array<{ ip: string; port: number }>
    mode?: string
    kind?: string
    tls?: boolean
  }
  expect(batch.targets).toEqual([
    { ip: '104.16.1.1', port: 443 },
    { ip: '104.16.1.2', port: 443 },
  ])
  expect(batch.mode).toBe('official')
  expect(batch.kind).toBe('dc')
  // 官方测速不逐目标携带 tls，由后端按端口推导。
  expect(batch.tls).toBeUndefined()

  expect(errors).toEqual([])
  await context.close()
})

test('DC 下拉只筛选详细测试，扫描表/DC 卡片不受影响且批量测速跟随 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.1.1', '20ms', 'HKG', 'Hong Kong'))
  await emitOfficial(page, 'official/result', scanResult('104.16.2.1', '30ms', 'NRT', 'Tokyo', 'JP'))
  await emitOfficial(page, 'official/result', scanResult('104.16.3.1', '40ms', 'SJC', 'San Jose', 'US'))
  await emitOfficial(
    page,
    'official/test_result',
    testResult('104.16.1.1', '18ms', '', 'HKG', 'Hong Kong'),
  )
  await emitOfficial(
    page,
    'official/test_result',
    testResult('104.16.2.1', '28ms', '', 'NRT', 'Tokyo', 'JP'),
  )
  await emitOfficial(
    page,
    'official/test_result',
    testResult('104.16.3.1', '38ms', '', 'SJC', 'San Jose', 'US'),
  )

  const testIps = page.locator('.test-results .official-ip')
  const dcFilter = page.locator('.test-results__dc-filter select')

  await expect(testIps).toHaveCount(3)
  await expandScanResults(page)
  await expect(page.locator('.scan-results .official-ip')).toHaveCount(3)
  await expect(page.locator('[data-testid="dc-summary"] tbody tr')).toHaveCount(3)

  await dcFilter.selectOption('NRT')
  await expect(testIps).toHaveCount(1)
  await expect(testIps).toHaveText('104.16.2.1')
  // 扫描表与 DC 卡片不随详细测试的 DC 筛选变化。
  await expect(page.locator('.scan-results .official-ip')).toHaveCount(3)
  await expect(page.locator('[data-testid="dc-summary"] tbody tr')).toHaveCount(3)

  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)
  const batch = (await lastFrame(page, 'speed/batch'))!.data as {
    targets: Array<{ ip: string; port: number }>
    mode?: string
    kind?: string
    tls?: boolean
  }
  expect(batch.targets).toEqual([{ ip: '104.16.2.1', port: 443 }])
  expect(batch.mode).toBe('official')
  expect(batch.kind).toBe('all')
  expect(batch.tls).toBeUndefined()

  await dcFilter.selectOption('all')
  await expect(testIps).toHaveCount(3)

  expect(errors).toEqual([])
  await context.close()
})

test('详细测试结束自动收起扫描结果，可展开且 DC 切换不影响 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.1.1', '20ms', 'HKG', 'Hong Kong'))
  await emitOfficial(page, 'official/result', scanResult('104.16.2.1', '30ms', 'NRT', 'Tokyo', 'JP'))
  await emitOfficial(
    page,
    'official/test_result',
    testResult('104.16.1.1', '18ms', '', 'HKG', 'Hong Kong'),
  )
  await emitOfficial(
    page,
    'official/test_result',
    testResult('104.16.2.1', '28ms', '', 'NRT', 'Tokyo', 'JP'),
  )
  await expandScanResults(page)
  await expect(page.locator('.scan-results')).toBeVisible()

  // 官方详细测试结束 → 自动收起扫描结果。
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      label: '官方详细测试',
      running: false,
      percent: 100,
      phase: '详细测试完成',
      startedAt: 'detail-collapse-1',
    }),
  })
  const toggle = page.locator('.official__scan-toggle')
  await expect(page.locator('.scan-results')).toHaveCount(0)
  await expect(page.locator('.official__scan-collapsed')).toContainText('已收起 2 条扫描结果')
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await expect(toggle).toHaveText('展开')

  // 手动展开后保留，切换 DC 不影响收起状态。
  await toggle.click()
  await expect(page.locator('.scan-results')).toBeVisible()
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  await page.locator('.test-results__dc-filter select').selectOption('NRT')
  await expect(page.locator('.scan-results')).toBeVisible()

  // 再次详细测试结束 → 再次收起。
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      label: '官方详细测试',
      running: false,
      percent: 100,
      phase: '详细测试完成',
      startedAt: 'detail-collapse-2',
    }),
  })
  await expect(page.locator('.scan-results')).toHaveCount(0)
  await expect(page.locator('.official__scan-collapsed')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('详细测试运行中清空扫描结果后结束不收起，新结果默认收起可展开 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  // 先铺扫描与测试结果，并用进度事件置为运行中，让清空按钮可用。
  await emitOfficial(page, 'official/result', scanResult('104.16.3.1', '20ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.3.1', '18ms'))
  await emitOfficial(page, 'official/progress', {
    snapshot: taskSnapshot({ label: '官方详细测试', running: true, percent: 50 }),
  })
  await expandScanResults(page)
  await expect(page.locator('.scan-results')).toBeVisible()
  await openResultDock(page)
  await expect(page.locator('.official__clear')).toBeVisible()

  // 运行中清空扫描结果，结束事件到达时结果为空，不应自动收起。
  await page.locator('.official__clear').click()
  await expect(page.locator('.scan-results')).toHaveCount(0)
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      label: '官方详细测试',
      mode: 'official',
      running: false,
      percent: 100,
      phase: '详细测试完成',
      startedAt: 'clear-running-1',
    }),
  })

  // 清空后新扫描结果恢复默认收起；可再次展开查看。
  await emitOfficial(page, 'official/result', scanResult('104.16.3.2', '25ms'))
  await expect(page.locator('.scan-results')).toHaveCount(0)
  await expect(page.locator('.official__scan-toggle')).toHaveAttribute('aria-expanded', 'false')
  await expandScanResults(page)
  await expect(page.locator('.scan-results')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('测试全部/选中分别上报全量去重 IP 与勾选 IP，并渲染测试表 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '30ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.0.2', '10ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '50ms'))
  await expandScanResults(page)
  await expect(page.locator('.scan-results .official-ip')).toHaveCount(3)

  await page.locator('.official__test-all').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'official/test'))?.data)).toBe(true)
  const all = (await lastFrame(page, 'official/test'))!.data as {
    ips: string[]
    candidates: Array<{ ip: string; dc: string }>
    config: { official: Record<string, unknown> }
  }
  expect(all.ips).toEqual(['104.16.0.2', '104.16.0.1'])
  // 同一 IP 的重复扫描行只上报首个，顺序与去重后的 ips 一致。
  expect(all.candidates.map((item) => [item.ip, item.dc])).toEqual([
    ['104.16.0.2', 'HKG'],
    ['104.16.0.1', 'HKG'],
  ])
  expect(all.config.official.port).toBe(443)

  // 首个测试请求由任务结束事件复位 pending，之后才能发起“测试选中”。
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      running: false,
      percent: 100,
      phase: '完成',
      startedAt: 'test-all-1',
    }),
  })
  await page.locator('.scan-results input[type="checkbox"]').first().check()
  await page.locator('.official__test-selected').click()
  const selected = (await lastFrame(page, 'official/test'))!.data as {
    ips: string[]
    candidates: Array<{ ip: string }>
  }
  expect(selected.ips).toEqual(['104.16.0.2'])
  expect(selected.candidates.map((item) => item.ip)).toEqual(['104.16.0.2'])

  await emitOfficial(page, 'official/test_result', testResult('104.16.0.2', '18ms'))
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'official',
      running: false,
      percent: 100,
      testCount: 1,
      startedAt: 'test-selected-1',
    }),
  })
  await expect(page.locator('.test-results .official-ip').first()).toHaveText('104.16.0.2')
  await expect(page.locator('.test-results')).toContainText('未测速')

  expect(errors).toEqual([])
  await context.close()
})

test('先全选再过滤时隐藏行被移出选中，测试目标只含可见行 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.1.1', '10ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.2.1', '30ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.3.1', '40ms'))
  await expandScanResults(page)

  // 无过滤时全选三行。
  await expect(page.locator('.scan-results .official-ip')).toHaveCount(3)
  await page.locator('.scan-results__toggle').click()
  await expect(page.locator('.scan-results__selected')).toHaveText('已选 3')

  // 延迟上限 25ms（严格小于）：仅 10ms 行可见，隐藏行必须被移出选中。
  await page.locator('.scan-results').getByLabel('延迟上限').fill('25')
  await expect(page.locator('.scan-results .official-ip')).toHaveCount(1)
  await expect(page.locator('.scan-results__selected')).toHaveText('已选 1')

  // 测试选中只上送可见行，隐藏行不进入测试目标。
  await page.locator('.official__test-selected').click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'official/test'))?.data)).toBe(true)
  const selected = (await lastFrame(page, 'official/test'))!.data as {
    ips: string[]
    candidates: Array<{ ip: string }>
  }
  expect(selected.ips).toEqual(['104.16.1.1'])
  expect(selected.candidates.map((item) => item.ip)).toEqual(['104.16.1.1'])

  expect(errors).toEqual([])
  await context.close()
})

test('一键/继续测速上报目标，结果合并进测试表并支持合格过滤 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '10ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.2', '20ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.3', '30ms'))
  await expect(page.locator('.test-results .official-ip')).toHaveCount(3)

  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)
  const batch = (await lastFrame(page, 'speed/batch'))!.data as {
    targets: Array<{ ip: string; port: number }>
    url?: string
    mode?: string
    kind?: string
    tls?: boolean
  }
  expect(batch.targets).toEqual([
    { ip: '104.16.0.1', port: 443 },
    { ip: '104.16.0.2', port: 443 },
    { ip: '104.16.0.3', port: 443 },
  ])
  expect(batch.url).toBe('auto')
  expect(batch.mode).toBe('official')
  expect(batch.kind).toBe('all')
  expect(batch.tls).toBeUndefined()

  await emitOfficial(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 40,
      running: true,
      startedAt: 'speed-1',
    }),
  })
  await expect(page.locator('[role="progressbar"]')).toHaveAttribute('aria-label', '官方测速进度')
  await emitOfficial(page, 'speed/result', testResult('104.16.0.1', '10ms', '5.00MB/s'))
  await emitOfficial(page, 'speed/result', testResult('104.16.0.2', '20ms', '0.00MB/s'))
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 1,
      startedAt: 'speed-1',
    }),
  })
  await expect(page.locator('.test-results')).toContainText('5.00MB/s')
  await expect(page.locator('.test-results')).toContainText('不合格')

  await page.getByLabel('合格过滤').selectOption('qualified')
  await expect(page.locator('.test-results .ui-table tbody tr')).toHaveCount(1)
  await expect(page.locator('.test-results tbody tr')).toContainText('104.16.0.1')
  await page.getByLabel('合格过滤').selectOption('unqualified')
  await expect(page.locator('.test-results tbody tr')).toContainText('104.16.0.2')

  await page.getByLabel('合格过滤').selectOption('all')
  await page.getByRole('button', { name: '继续测速' }).click()
  await expect.poll(async () => {
    const frame = await lastFrame(page, 'speed/batch')
    return (frame?.data as { targets?: unknown[] } | undefined)?.targets?.length
  }).toBe(1)
  const continued = (await lastFrame(page, 'speed/batch'))!.data as {
    targets: Array<{ ip: string; port: number }>
    mode?: string
    kind?: string
    tls?: boolean
  }
  expect(continued.targets).toEqual([{ ip: '104.16.0.3', port: 443 }])
  expect(continued.mode).toBe('official')
  expect(continued.kind).toBe('continue')
  expect(continued.tls).toBeUndefined()

  // 复位 pending 后再发单行测速。
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 1,
      startedAt: 'speed-2',
    }),
  })
  await page.locator('.test-results .test-results__speed-btn').first().click()
  const single = (await lastFrame(page, 'speed/start'))!.data as {
    ip: string
    port: number
    url?: string
    mode?: string
  }
  expect(single).toEqual({ ip: '104.16.0.1', port: 443, url: 'auto', mode: 'official' })

  expect(errors).toEqual([])
  await context.close()
})

test('重新测速用最新 speed/result 覆盖旧值，过滤为空仍可批量测速 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '10ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.2', '20ms'))
  await expect(page.locator('.test-results .official-ip')).toHaveCount(2)

  await page.getByRole('button', { name: '一键测速' }).click()
  await emitOfficial(page, 'speed/result', testResult('104.16.0.1', '10ms', '1.00MB/s'))
  await emitOfficial(page, 'speed/result', testResult('104.16.0.2', '20ms', '2.00MB/s'))
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 2,
      startedAt: 'retest-1',
    }),
  })
  await expect(page.locator('.test-results')).toContainText('1.00MB/s')
  // 两行均已有测速文本，“继续测速”应隐藏（仍保留“一键测速”重新测速）。
  await expect(page.getByRole('button', { name: '继续测速' })).toHaveCount(0)

  // 重新测速：同一 ip:port 第二条 speed/result 必须覆盖旧值。
  await page.locator('.test-results .test-results__speed-btn').first().click()
  await emitOfficial(page, 'speed/result', testResult('104.16.0.1', '9ms', '9.00MB/s'))
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 1,
      startedAt: 'retest-2',
    }),
  })
  await expect(page.locator('.test-results')).toContainText('9.00MB/s')
  await expect(page.locator('.test-results')).not.toContainText('1.00MB/s')

  // 两行均合格时“仅不合格”过滤为空，但底层仍有数据，批量测速按钮保持可用。
  await page.getByLabel('合格过滤').selectOption('unqualified')
  await expect(page.locator('.test-results .ui-table tbody .ui-table__empty')).toHaveText('无匹配结果')
  await expect(page.getByRole('button', { name: '一键测速' })).toBeEnabled()

  expect(errors).toEqual([])
  await context.close()
})

test('停止发送 task/stop，清空结果后回到空态 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
  await emitOfficial(page, 'official/progress', {
    snapshot: taskSnapshot({ percent: 50, running: true }),
  })
  await expect(page.locator('.official__stop')).toBeEnabled()
  await page.locator('.official__stop').click()
  await expect.poll(async () => (await readOfficialFlags(page)).taskStop).not.toBeNull()

  await emitOfficial(page, 'official/complete', {
    outcome: 'stopped',
    snapshot: taskSnapshot({
      running: false,
      percent: 50,
      phase: '已停止',
      startedAt: 'stop-1',
    }),
  })
  await expect(page.getByText('任务已停止')).toBeVisible()
  await expect(page.locator('[role="progressbar"]')).toHaveCount(1)
  await openResultDock(page)
  await page.locator('.official__clear').click()
  await expect(page.locator('.ui-empty__title')).toHaveText('尚无官方结果')
  await expect(page.locator('.scan-results')).toHaveCount(0)
  await expect(page.locator('[role="progressbar"]')).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('双击/连点只发送一帧 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  const count = async (type: SentFrame['type']): Promise<number> => {
    const flags = await readOfficialFlags(page)
    return flags.sent.filter((frame) => frame.type === type).length
  }

  await page.locator('.official__start').dblclick()
  expect(await count('official/start')).toBe(1)
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({ running: false, percent: 100, startedAt: 'dbl-start' }),
  })

  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
  await page.locator('.official__test-all').dblclick()
  expect(await count('official/test')).toBe(1)
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({ running: false, percent: 100, startedAt: 'dbl-test' }),
  })

  // “测试选中”走同一 runTest 通道，双击同样只发一帧。
  await expandScanResults(page)
  await page.locator('.scan-results input[type="checkbox"]').first().check()
  await page.locator('.official__test-selected').dblclick()
  expect(await count('official/test')).toBe(2)
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({ running: false, percent: 100, startedAt: 'dbl-selected' }),
  })

  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '20ms'))
  await page.getByRole('button', { name: '一键测速' }).dblclick()
  expect(await count('speed/batch')).toBe(1)
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      speedQualified: 1,
      startedAt: 'dbl-speed',
    }),
  })

  await emitOfficial(page, 'official/progress', {
    snapshot: taskSnapshot({ running: true, percent: 50, startedAt: 'dbl-stop' }),
  })
  await page.locator('.official__stop').dblclick()
  expect(await count('task/stop')).toBe(1)
  await emitOfficial(page, 'official/complete', {
    outcome: 'stopped',
    snapshot: taskSnapshot({ running: false, percent: 50, startedAt: 'dbl-stop' }),
  })

  expect(errors).toEqual([])
  await context.close()
})

test('操作区分组：≤560 窄屏无边框且首按钮对齐，561 宽屏保留分隔线 @320/390/480/540/560/561', async ({ browser }) => {
  for (const width of [320, 390, 480, 540, 560, 561] as const) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openOfficial(context)

    // 制造扫描结果 + 运行中任务，使“开始/测试全部/停止”等单按钮分组同时出现。
    await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
    await emitOfficial(page, 'official/progress', { snapshot: taskSnapshot({ running: true }) })
    await expect(page.locator('.official__stop')).toBeVisible()
    await openResultDock(page)
    await expect(page.locator('.official__clear')).toBeVisible()

    const metrics = await page.evaluate(() => {
      const groups = Array.from(document.querySelectorAll<HTMLElement>('.official__action-group'))
      return groups.map((group) => {
        const style = getComputedStyle(group)
        const buttons = Array.from(group.querySelectorAll<HTMLElement>('.ui-button')).map(
          (button) => {
            const rect = button.getBoundingClientRect()
            return { left: rect.left, width: rect.width }
          },
        )
        return {
          buttonCount: buttons.length,
          buttons,
          borderLeft: style.borderLeftWidth,
          borderTop: style.borderTopWidth,
          paddingLeft: style.paddingLeft,
          paddingTop: style.paddingTop,
        }
      })
    })

    // ≤560 窄屏：单按钮分组跨满整行，左缘与宽度必须一致，避免首组 x=41、后续组
    // x=54 的错位；分组间仅靠 gap 分隔，border/padding 必须全为 0。
    // 561 宽屏：恢复非首组左侧分隔线与内边距，保留“开始｜测试｜停止”的视觉分组。
    if (width <= 560) {
      const singles = metrics
        .filter((group) => group.buttonCount === 1)
        .map((group) => group.buttons[0])
      expect(singles.length, `${width} 单按钮分组数`).toBeGreaterThanOrEqual(2)
      expect(new Set(singles.map((item) => Math.round(item.left))).size, `${width} 首按钮左缘`).toBe(1)
      expect(new Set(singles.map((item) => Math.round(item.width))).size, `${width} 首按钮宽度`).toBe(1)
      for (const group of metrics) {
        expect(group.borderLeft, `${width} 分组 border-left`).toBe('0px')
        expect(group.borderTop, `${width} 分组 border-top`).toBe('0px')
        expect(group.paddingLeft, `${width} 分组 padding-left`).toBe('0px')
        expect(group.paddingTop, `${width} 分组 padding-top`).toBe('0px')
      }
    } else {
      // 561 是 max-width:560px 断点的第一档宽屏，非首组应恢复 1px 分隔线与 12px 内边距。
      const rest = metrics.slice(1)
      expect(rest.length, `${width} 非首组数`).toBeGreaterThanOrEqual(1)
      for (const group of rest) {
        expect(group.borderLeft, `${width} 非首组 border-left`).toBe('1px')
        expect(group.paddingLeft, `${width} 非首组 padding-left`).toBe('12px')
      }
    }

    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      viewportWidth: window.innerWidth,
    }))
    expect(overflow.scrollWidth, `${width} 无横向溢出`).toBeLessThanOrEqual(overflow.viewportWidth + 1)
    expect(errors).toEqual([])
    await context.close()
  }
})

test('官方页测速网址 ↺ 与下拉控件同高对齐、hint 在下方 @320/375/414/1280', async ({
  browser,
}) => {
  for (const width of [320, 375, 414, 1280] as const) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openOfficial(context)
    await expandAdvanced(page)
    const themes = width === 1280 ? (['light', 'dark'] as const) : (['light'] as const)
    for (const theme of themes) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)
      const field = page.locator('.official-controls .speed-url-field')
      await expect(field).toBeVisible()
      logFieldAlignment(
        `official-page/${width}/${theme}`,
        await expectFieldResetAligned(field),
      )

      if (width === 1280 && theme === 'light') {
        // 手动模式：下方出现自定义地址输入框，↺ 仍与下拉控件同顶同高；↺ 可恢复自动并带回 hint。
        const select = field.locator('select')
        await select.selectOption('custom')
        await expect(field.locator('.ui-input')).toBeVisible()
        const controlBox = await field.locator('.ui-select__control').boundingBox()
        const resetBox = await field.locator('.speed-url-field__reset').boundingBox()
        expect(controlBox).not.toBeNull()
        expect(resetBox).not.toBeNull()
        expect(Math.abs(resetBox!.y - controlBox!.y)).toBeLessThanOrEqual(1)
        expect(Math.abs(resetBox!.height - controlBox!.height)).toBeLessThanOrEqual(1)
        await field.locator('.speed-url-field__reset').click()
        await expect(select).toHaveValue('auto')
        await expect(field.locator('.ui-select__message')).toBeVisible()
      }
    }
    expect(errors).toEqual([])
    await context.close()
  }
})

test('官方页响应式：320/390/560/561/768/1280 × light/dark 无横向溢出与裁剪', async ({ browser }) => {
  for (const width of WIDTHS) {
    const context = await browser.newContext({ viewport: { width, height: 900 } })
    const { page, errors } = await openOfficial(context)

    // 必要项常驻，高级设置默认收起；展开后一并审计折叠区布局。
    await expect(page.locator('[data-path="official.ipType"] select')).toBeVisible()
    await expect(page.locator('[data-path="official.port"] select')).toBeVisible()
    await expect(page.locator('[data-testid="advanced-settings"]')).not.toHaveAttribute('open')
    await expandAdvanced(page)

    await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
    await emitOfficial(page, 'official/result', scanResult('2001:db8::1', '80ms'))
    await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '18ms', '5.00MB/s'))
    // 追加一条未测速行，使“一键测速/继续测速”两个按钮同时出现，便于窄屏均分断言。
    await emitOfficial(page, 'official/test_result', testResult('104.16.0.2', '28ms'))
    await expandScanResults(page)
    await expect(page.locator('.scan-results .official-ip')).toHaveCount(2)

    // 注入 2–30 条精简命中，审计独立卡片在窄屏下不越界、内部无横向溢出。
    for (let i = 0; i < 12; i += 1) {
      await emitOfficial(page, 'compact/hit', compactHit(`10.16.${i}.1`))
    }
    await expect(page.locator('.compact-results tbody tr')).toHaveCount(12)

    for (const theme of ['light', 'dark'] as const) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)

      const metrics = await page.evaluate(() => {
        const viewportWidth = window.innerWidth
        const controls = Array.from(
          document.querySelectorAll<HTMLElement>(
            '.official-controls .ui-input__control, .official-controls .ui-select__control, .official-controls .ui-switch-field__switch, .official__actions .ui-button, .test-results__filters .ui-select__control, .test-results__actions .ui-button',
          ),
        )
        const overflowControls = controls
          .filter((element) => {
            const rect = element.getBoundingClientRect()
            return rect.left < -1 || rect.right > viewportWidth + 1
          })
          .map((element) => element.className)
        const clippedLabels = Array.from(
          document.querySelectorAll<HTMLElement>(
            '.official-controls .ui-input__label, .official-controls .ui-select__label, .official-controls .ui-switch-field__label',
          ),
        )
          .filter((element) => element.scrollWidth > element.clientWidth + 1)
          .map((element) => element.textContent ?? '')
        const tableWraps = Array.from(document.querySelectorAll<HTMLElement>('.ui-table__wrap'))
        const overflowTables = tableWraps
          .filter((element) => {
            const rect = element.getBoundingClientRect()
            return rect.left < -1 || rect.right > viewportWidth + 1
          })
          .map((element) => element.className)
        const touchSelectors = [
          '.scan-results__check',
          '.scan-results__toggle',
          '.scan-results .official-ip',
          '.test-results .official-ip',
          '.test-results__speed-btn',
          '.compact-results__ip',
        ]
        const smallTargets = touchSelectors.flatMap((selector) =>
          Array.from(document.querySelectorAll<HTMLElement>(selector))
            .filter((element) => {
              const rect = element.getBoundingClientRect()
              return rect.width < 24 || rect.height < 24
            })
            .map((element) => `${selector}:${Math.round(element.getBoundingClientRect().width)}x${Math.round(element.getBoundingClientRect().height)}`),
        )
        const compactRoot = document.querySelector<HTMLElement>('.compact-results')
        const compactWrap = compactRoot?.querySelector<HTMLElement>('.ui-table__wrap')
        const compactRect = compactRoot?.getBoundingClientRect()
        const compactRootOverflow = Boolean(
          compactRect && (compactRect.left < -1 || compactRect.right > viewportWidth + 1),
        )
        const compactInnerOverflow = Boolean(
          compactWrap && compactWrap.scrollWidth > compactWrap.clientWidth + 1,
        )
        // 窄屏筛选容器与每个 UiSelect 根宽度：证明下拉整行铺满，而非内容宽度。
        const filtersRoot = document.querySelector<HTMLElement>('.test-results__filters')
        const filtersWidth = filtersRoot?.getBoundingClientRect().width ?? 0
        const filterRootWidths = Array.from(
          document.querySelectorAll<HTMLElement>('.test-results__filter'),
        ).map((element) => element.getBoundingClientRect().width)
        // 操作按钮在窄屏均分整行：采集容器/按钮宽度与间距，用于均分与铺满断言。
        const actionsRoot = document.querySelector<HTMLElement>('.test-results__actions')
        const actionsWidth = actionsRoot?.getBoundingClientRect().width ?? 0
        const actionsGap = actionsRoot ? Number.parseFloat(getComputedStyle(actionsRoot).gap) : 0
        const actionWidths = Array.from(
          document.querySelectorAll<HTMLElement>('.test-results__actions .ui-button'),
        ).map((element) => element.getBoundingClientRect().width)
        const actionButtonCount = actionWidths.length
        const actionWidthDelta =
          actionWidths.length >= 2 ? Math.max(...actionWidths) - Math.min(...actionWidths) : 0
        // 宽屏两个 DC/合格下拉应对齐顶部：hint 行数不同不得再造成上下错位。
        const filterControlTops = Array.from(
          document.querySelectorAll<HTMLElement>('.test-results__filters .ui-select__control'),
        ).map((element) => element.getBoundingClientRect().top)
        return {
          scrollWidth: document.documentElement.scrollWidth,
          viewportWidth,
          overflowControls,
          clippedLabels,
          overflowTables,
          smallTargets,
          compactVisible: Boolean(compactRoot),
          compactRootOverflow,
          compactInnerOverflow,
          filtersWidth,
          filterRootWidths,
          actionButtonCount,
          actionWidthDelta,
          actionWidths,
          actionsWidth,
          actionsGap,
          filterControlTops,
          scanInteractive: Boolean(document.querySelector('.scan-results .ui-table:not(.ui-table--static)')),
          testStatic: Boolean(document.querySelector('.test-results .ui-table--static')),
        }
      })

      expect(metrics.scrollWidth, `${width}/${theme} scrollWidth`).toBeLessThanOrEqual(
        metrics.viewportWidth + 1,
      )
      expect(metrics.overflowControls, `${width}/${theme} 控件溢出`).toEqual([])
      expect(metrics.clippedLabels, `${width}/${theme} 标签裁剪`).toEqual([])
      expect(metrics.overflowTables, `${width}/${theme} 表格溢出`).toEqual([])
      expect(metrics.smallTargets, `${width}/${theme} 触控目标过小`).toEqual([])
      expect(metrics.compactVisible, `${width}/${theme} 精简卡片可见`).toBe(true)
      expect(metrics.compactRootOverflow, `${width}/${theme} 精简卡片越界`).toBe(false)
      expect(metrics.compactInnerOverflow, `${width}/${theme} 精简卡片内部横向溢出`).toBe(false)
      expect(metrics.scanInteractive, `${width}/${theme} 扫描表可点击`).toBe(true)
      expect(metrics.testStatic, `${width}/${theme} 测试表静态`).toBe(true)
      // ≤560 窄屏：每个下拉铺满整行、两个操作按钮均分整行；宽屏保持自然宽度。
      if (width <= 560) {
        // 每个下拉根宽度 ≈ 筛选容器宽度（差 ≤2px）：证明下拉整行铺满。
        expect(metrics.filterRootWidths.length, `${width}/${theme} 下拉数`).toBeGreaterThanOrEqual(2)
        for (const filterWidth of metrics.filterRootWidths) {
          expect(
            Math.abs(filterWidth - metrics.filtersWidth),
            `${width}/${theme} 下拉铺满整行`,
          ).toBeLessThanOrEqual(2)
        }
        expect(metrics.actionButtonCount, `${width}/${theme} 操作按钮数`).toBeGreaterThanOrEqual(2)
        expect(metrics.actionWidthDelta, `${width}/${theme} 操作按钮均分`).toBeLessThanOrEqual(1)
        // 均分整行：最小按钮宽度不低于容器 40%（未均分时约为内容宽会失败）。
        expect(
          Math.min(...metrics.actionWidths),
          `${width}/${theme} 操作按钮最小宽度`,
        ).toBeGreaterThanOrEqual(metrics.actionsWidth * 0.4)
        // 按钮宽度和 + 间距 ≈ 容器宽度（差 ≤2px）：进一步证明铺满整行。
        const actionSpan =
          metrics.actionWidths.reduce((sum, item) => sum + item, 0) +
          metrics.actionsGap * Math.max(0, metrics.actionButtonCount - 1)
        expect(
          Math.abs(actionSpan - metrics.actionsWidth),
          `${width}/${theme} 操作按钮铺满整行`,
        ).toBeLessThanOrEqual(2)
      } else {
        // 宽屏两下拉顶部对齐（误差 ≤1px），避免 hint 行数差异再次造成错位。
        expect(metrics.filterControlTops.length, `${width}/${theme} 下拉数`).toBeGreaterThanOrEqual(2)
        const tops = metrics.filterControlTops
        expect(Math.max(...tops) - Math.min(...tops), `${width}/${theme} 下拉顶部对齐`).toBeLessThanOrEqual(1)
      }
    }

    expect(errors).toEqual([])
    await context.close()
  }
})

test('详细测试数值过滤仅影响展示，扫描表过滤缩小全选范围 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.1.1', '10ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.2.1', '30ms'))
  await emitOfficial(page, 'official/result', scanResult('104.16.3.1', '20ms'))

  // A: 10ms/5MB/s/0%；B: 40ms/1MB/s/5%；C: 20ms/未测速/0%。
  await emitOfficial(page, 'official/test_result', testResult('104.16.1.1', '10ms', '5.00MB/s'))
  await emitOfficial(page, 'official/test_result', {
    result: {
      ip: '104.16.2.1',
      port: 443,
      dc: 'HKG',
      dcCountry: 'HK',
      region: 'HK',
      city: 'HK',
      minLatency: '40ms',
      maxLatency: '40ms',
      avgLatency: '40ms',
      lossRate: 0.05,
      speed: '1.00MB/s',
    },
  })
  await emitOfficial(page, 'official/test_result', testResult('104.16.3.1', '20ms', ''))

  const testIps = page.locator('.test-results .official-ip')
  await expect(testIps).toHaveCount(3)
  const testFilters = page.locator('.test-results')
  const latency = testFilters.getByLabel('延迟上限')
  const loss = testFilters.getByLabel('丢包率上限')
  const speed = testFilters.getByLabel('网速下限')

  // 延迟严格小于 20：仅保留 10ms 行；20ms/40ms 被过滤。
  await latency.fill('20')
  await expect(testIps).toHaveCount(1)
  await expect(testIps).toHaveText('104.16.1.1')
  await latency.fill('')

  // 丢包上限 0：仅保留 0% 行，A 与 C；B 的 5% 被过滤。
  await loss.fill('0')
  await expect(testIps).toHaveCount(2)
  await loss.fill('')

  // 网速下限严格大于 2：仅 A；未测速的 C 与 1MB/s 的 B 被过滤。
  await speed.fill('2')
  await expect(testIps).toHaveCount(1)
  await expect(testIps).toHaveText('104.16.1.1')
  await speed.fill('')

  // 扫描表只有延迟过滤，且不影响详细测试表。
  await expandScanResults(page)
  const scanIps = page.locator('.scan-results .official-ip')
  await expect(scanIps).toHaveCount(3)
  await page.locator('.scan-results').getByLabel('延迟上限').fill('25')
  await expect(scanIps).toHaveCount(2)
  await expect(testIps).toHaveCount(3)

  // 窄屏：过滤工具栏不得造成页面横向溢出。
  await page.setViewportSize({ width: 390, height: 900 })
  const layout = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    filterOverflow: ['.test-results__filters', '.scan-results__filters'].map((selector) => {
      const element = document.querySelector<HTMLElement>(selector)
      return element ? element.scrollWidth - element.clientWidth : 0
    }),
  }))
  expect(layout.scrollWidth).toBeLessThanOrEqual(layout.innerWidth + 1)
  expect(layout.filterOverflow.every((delta) => delta <= 1)).toBe(true)

  expect(errors).toEqual([])
  await context.close()
})

test('一键测速全部失败仅清空详细测试并展示提示条，320/1280 明暗主题均不溢出 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '10ms', '5.00MB/s'))
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')
  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)

  await emitOfficial(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 40,
      running: true,
      startedAt: 'official-fail-e2e',
    }),
  })
  await emitOfficial(page, 'speed/result', testResult('104.16.0.1', '10ms', '0.00MB/s'))
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      running: false,
      percent: 100,
      phase: '测速完成',
      startedAt: 'official-fail-e2e',
      params: { kind: 'all' },
      speedTotal: 1,
      speedSuccess: 0,
      speedFailed: 1,
      speedQualified: 0,
    }),
  })

  const banner = page.locator('.official__speed-notice')
  await expect(banner).toBeVisible()
  await expect(banner).toHaveAttribute('role', 'status')
  await expect(banner).toContainText(
    '最近一次一键测速全部失败，当前前端结果已清空，可使用“上次结果”恢复',
  )
  await expect(page.locator('.ui-toast-host')).toContainText(
    '一键测速全部失败，已清空前端结果，可使用“上次结果”恢复',
  )
  // 详细测试表清空，但扫描结果仍保留（保持收起占位）。
  await expect(page.locator('.test-results')).toHaveCount(0)
  await expect(page.locator('.official__scan-collapsed')).toContainText('已收起 1 条扫描结果')

  for (const width of [320, 390, 1280] as const) {
    await page.setViewportSize({ width, height: 900 })
    for (const theme of ['light', 'dark'] as const) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)
      await expect(banner).toBeVisible()
      const metrics = await page.evaluate(() => {
        const el = document.querySelector<HTMLElement>('.official__speed-notice')!
        const rect = el.getBoundingClientRect()
        return {
          left: rect.left,
          right: rect.right,
          scrollWidth: document.documentElement.scrollWidth,
          viewportWidth: window.innerWidth,
        }
      })
      expect(metrics.left).toBeGreaterThanOrEqual(-1)
      expect(metrics.right).toBeLessThanOrEqual(metrics.viewportWidth + 1)
      expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.viewportWidth + 1)
    }
  }
  await banner.locator('.ui-notice-banner__close').click()
  await expect(banner).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('扫描基准在详细测试/测速进度中保留并叠加新统计 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/progress', {
    snapshot: taskSnapshot({
      label: '官方优选扫描',
      mode: 'official',
      phase: '扫描完成',
      percent: 100,
      current: 10,
      total: 10,
      scanTotal: 10,
      scanSuccess: 8,
      scanFailed: 2,
      resultCount: 6,
      dcCount: 2,
      dcInfo: 'HKG/SJC',
      running: false,
      startedAt: 'official-scan-e2e',
    }),
  })
  const bar = page.locator('[role="progressbar"]')
  await expect(bar).toHaveAttribute('aria-label', '官方任务进度')
  await expect(bar).toHaveAttribute(
    'aria-valuetext',
    '扫描完成 100%：扫描 8/10，测试 0，测速 0',
  )

  await emitOfficial(page, 'official/progress', {
    snapshot: taskSnapshot({
      label: '官方详细测试',
      mode: 'official',
      phase: '测试中',
      percent: 60,
      current: 3,
      total: 3,
      scanTotal: 3,
      scanSuccess: 3,
      scanFailed: 0,
      resultCount: 3,
      testCount: 3,
      dcCount: 0,
      dcInfo: undefined,
      running: true,
      startedAt: 'official-test-e2e',
    }),
  })
  await expect(bar).toHaveAttribute('aria-label', '官方任务进度')
  await expect(bar).toHaveAttribute(
    'aria-valuetext',
    '测试中 60%：扫描 8/10，测试 3，测速 0',
  )
  await expect(page.locator('.official-progress__stats dd').nth(0)).toHaveText('8/10')
  await expect(page.locator('.official-progress__stats dd').nth(2)).toHaveText('3')
  await expect(page.locator('.official-progress__stats')).toContainText('HKG/SJC（2）')

  await emitOfficial(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 50,
      current: 1,
      total: 2,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      speedTotal: 2,
      speedSuccess: 1,
      speedFailed: 0,
      speedQualified: 1,
      testCount: 0,
      dcCount: 0,
      dcInfo: undefined,
      running: true,
      startedAt: 'official-speed-e2e',
    }),
  })
  await expect(bar).toHaveAttribute('aria-label', '官方测速进度')
  await expect(bar).toHaveAttribute('aria-valuetext', '测速中 50%：测速成功 1/2')
  await expect(page.locator('.official-progress__stats dd')).toHaveText([
    '8/10',
    '2',
    '3',
    '1/0',
    '1',
    'HKG/SJC（2）',
  ])

  expect(errors).toEqual([])
  await context.close()
})

test('外部 section=nsb 一键全失败结束优先于页面归属，仅清空非标结果并挂非标提示条 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  // 同时准备官方与非标结果，先确认两个页面各自可见。
  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '10ms', '5.00MB/s'))
  await emitOfficial(page, 'nsb/result', {
    result: {
      ip: '104.16.0.2',
      port: '443',
      tls: 'true',
      latency: '10ms',
      speed: '5.00MB/s',
    },
  })
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')
  await page.getByRole('link', { name: '非标优选' }).click()
  await expect(page.locator('.nsb-results .nsb-ip')).toHaveText('104.16.0.2')
  await page.getByRole('link', { name: '官方优选' }).click()
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')

  // 官方页发起一键测速使 speedOwner=official；随后注入外部 section=nsb 全失败结束。
  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速完成',
      running: false,
      percent: 100,
      params: { section: 'nsb', kind: 'all' },
      speedTotal: 2,
      speedSuccess: 0,
      speedFailed: 2,
      speedQualified: 0,
      startedAt: 'external-section-nsb-fail',
    }),
  })

  // 官方结果与进度提示不受影响。
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')
  await expect(page.locator('.official__speed-notice')).toHaveCount(0)

  // 非标页仅清空非标结果并展示持久提示条。
  await page.getByRole('link', { name: '非标优选' }).click()
  await expect(page.locator('.nsb__speed-notice')).toBeVisible()
  await expect(page.locator('.nsb__results .nsb-ip')).toHaveCount(0)
  await expect(page.locator('.nsb__results')).toContainText('尚无非标结果')

  // 返回官方页仍保留官方结果且无官方提示条。
  await page.getByRole('link', { name: '官方优选' }).click()
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')
  await expect(page.locator('.official__speed-notice')).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('跨路由测速结束清空/停止：设置页期间全局调度仍执行并去重，返回后清理与焦点一致 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '10ms', '5.00MB/s'))
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')
  await page.getByRole('button', { name: '一键测速' }).click()
  await expect.poll(async () => Boolean((await lastFrame(page, 'speed/batch'))?.data)).toBe(true)

  await page.getByRole('link', { name: '设置' }).click()
  await expect(page).toHaveURL(/\/settings$/)
  const failSnapshot = taskSnapshot({
    mode: 'speed',
    phase: '测速完成',
    running: false,
    percent: 100,
    params: { kind: 'all' },
    speedTotal: 1,
    speedSuccess: 0,
    speedFailed: 1,
    speedQualified: 0,
    startedAt: 'official-route-fail',
  })
  await emitOfficial(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 40,
      running: true,
      startedAt: 'official-route-fail',
    }),
  })
  await emitOfficial(page, 'speed/complete', { outcome: 'complete', snapshot: failSnapshot })
  // 同一 startedAt|outcome 的 task/ended 重复下发不得重复清空/弹提示。
  await emitOfficial(page, 'task/ended', { outcome: 'complete', snapshot: failSnapshot })
  await expect(
    page.locator('.ui-toast', {
      hasText: '一键测速全部失败，已清空前端结果，可使用“上次结果”恢复',
    }),
  ).toHaveCount(1)

  await page.getByRole('link', { name: '官方优选' }).click()
  await expect(page).toHaveURL(/\/$/)
  const banner = page.locator('.official__speed-notice')
  await expect(banner).toBeVisible()
  await expect(page.locator('.test-results')).toHaveCount(0)
  await expect(page.locator('.official__scan-collapsed')).toContainText('已收起 1 条扫描结果')

  // 键盘关闭提示条后焦点落到结果区（非 body）。
  const close = banner.locator('.ui-notice-banner__close')
  await close.focus()
  await page.keyboard.press('Enter')
  await expect(banner).toHaveCount(0)
  await expect(page.locator('.official__results')).toBeFocused()

  // 跨路由用户停止：不清空结果、不显示失败提示。
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.2', '10ms'))
  await expect(page.locator('.test-results')).toContainText('104.16.0.2')
  await page.getByRole('link', { name: '设置' }).click()
  await expect(page).toHaveURL(/\/settings$/)
  await emitOfficial(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 30,
      running: true,
      startedAt: 'official-route-stop',
    }),
  })
  await emitOfficial(page, 'speed/complete', {
    outcome: 'stopped',
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速失败',
      running: false,
      percent: 100,
      speedQualified: 0,
      startedAt: 'official-route-stop',
    }),
  })
  await expect(page.locator('.ui-toast', { hasText: '任务已停止' })).toHaveCount(1)

  await page.getByRole('link', { name: '官方优选' }).click()
  await expect(page.locator('.test-results')).toContainText('104.16.0.2')
  await expect(page.locator('.official__speed-notice')).toHaveCount(0)

  expect(errors).toEqual([])
  await context.close()
})

test('测速异常结束仅提示脱敏错误且不清空结果 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficial(context)

  await emitOfficial(page, 'official/result', scanResult('104.16.0.1', '20ms'))
  await emitOfficial(page, 'official/test_result', testResult('104.16.0.1', '10ms', '5.00MB/s'))
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')

  await emitOfficial(page, 'speed/complete', {
    outcome: 'panic',
    error: '连接 socks5://user:secret@host:1080 失败',
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      running: false,
      percent: 100,
      speedQualified: 0,
      startedAt: 'official-panic',
    }),
  })

  const panicToast = page.locator('.ui-toast', {
    hasText: '任务异常：连接 socks5://****@host:1080 失败',
  })
  await expect(panicToast).toHaveCount(1)
  await expect(page.locator('.ui-toast-host')).not.toContainText('secret')
  await expect(page.locator('.ui-toast-host')).not.toContainText('前端结果已清空')
  await expect(page.locator('.official__speed-notice')).toHaveCount(0)
  await expect(page.locator('.test-results')).toContainText('104.16.0.1')
  await expect(page.locator('.test-results')).toContainText('5.00MB/s')

  expect(errors).toEqual([])
  await context.close()
})
