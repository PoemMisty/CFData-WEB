import { readFile } from 'node:fs/promises'
import { expect, test, type BrowserContext, type Download, type Page } from '@playwright/test'
import {
  dropNextSend,
  emitOfficial,
  expandAdvanced,
  installOfficialBackend,
  readOfficialFlags,
} from './support/fakeWs'
import { emitNsb, installNsbBackend, readNsbFlags } from './support/fakeNsbWs'
import { expandScanResults, openResultDock } from './support/dock'

/** 需要审计的宽度。 */
const WIDTHS = [320, 390, 768, 1280] as const

/** 收集非 /ws 握手失败的 console/page 错误。 */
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

/** 官方扫描结果负载。 */
function scanResult(ip: string, latencyStr: string): Record<string, unknown> {
  return {
    result: { ip, port: 443, dc: 'HKG', dcCountry: 'HK', region: 'HK', city: 'HK', latencyStr },
  }
}

/** 官方测试结果负载。 */
function testResult(ip: string, avg: string, speed = ''): Record<string, unknown> {
  return {
    result: {
      ip,
      port: 443,
      dc: 'HKG',
      dcCountry: 'HK',
      region: 'HK',
      city: 'HK',
      minLatency: avg,
      maxLatency: avg,
      avgLatency: avg,
      lossRate: 0,
      speed,
    },
  }
}

/** 非标结果负载。 */
function nsbResult(ip: string): Record<string, unknown> {
  return {
    result: {
      ip,
      port: '443',
      tls: 'true',
      latency: '10ms',
      speed: '',
      dc: 'SJC',
      loc: 'LAX',
    },
  }
}

/** 官方任务结束快照夹具。 */
function taskSnapshot(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    label: '官方优选',
    mode: 'official',
    phase: '完成',
    message: '完成',
    current: 1,
    total: 1,
    percent: 100,
    resultCount: 1,
    speedCount: 0,
    scanTotal: 1,
    scanSuccess: 1,
    scanFailed: 0,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 1,
    dcCount: 0,
    running: false,
    startedAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:01Z',
    ...overrides,
  }
}

/** 打开官方页并注入扫描/测试结果。 */
async function openOfficialWithResults(
  context: BrowserContext,
): Promise<{ page: Page; errors: string[] }> {
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()
  await emitOfficial(page, 'official/result', scanResult('3.3.3.3', '30ms'))
  await emitOfficial(page, 'official/test_result', testResult('1.1.1.1', '10ms', '5.00MB/s'))
  await emitOfficial(page, 'nsb/csv_header', {
    headers: ['IP地址', '端口号'],
    rows: [['1.1.1.1', '443']],
    file: 'a-official.csv',
  })
  await emitOfficial(page, 'nsb/csv_complete', {
    headers: ['IP地址', '端口号'],
    rows: [['1.1.1.1', '443']],
    file: 'a-official.csv',
    status: 'ok',
    message: '已生成',
    qualifiedCount: 1,
  })
  await openResultDock(page)
  await expect(page.locator('.official__result-actions')).toBeVisible()
  return { page, errors }
}

/** 打开非标页并注入结果与后端 CSV。 */
async function openNsbWithResults(
  context: BrowserContext,
): Promise<{ page: Page; errors: string[] }> {
  await installNsbBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/nsb')
  await expect(page.locator('.nsb-controls')).toBeVisible()
  await emitNsb(page, 'nsb/result', nsbResult('1.1.1.1'))
  await emitNsb(page, 'nsb/csv_header', {
    headers: ['IP地址', '端口号', '数据中心'],
    rows: [['1.1.1.1', '443', 'SJC']],
    file: 'a-nsb.csv',
  })
  await emitNsb(page, 'nsb/csv_complete', {
    headers: ['IP地址', '端口号', '数据中心'],
    rows: [['1.1.1.1', '443', 'SJC']],
    file: 'a-nsb.csv',
    status: 'ok',
    message: '已生成',
    qualifiedCount: 1,
  })
  await openResultDock(page)
  await expect(page.locator('.nsb__result-actions')).toBeVisible()
  return { page, errors }
}

/** 读取下载文件并返回 UTF-8 文本。 */
async function readDownload(download: Download): Promise<string> {
  const path = await download.path()
  if (!path) {
    throw new Error('下载文件没有本地路径')
  }
  return readFile(path, 'utf8')
}

test('筛选排序：三级排序影响表格与导出顺序 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()

  await emitOfficial(page, 'official/test_result', testResult('1.1.1.1', '10ms', '1.00MB/s'))
  await emitOfficial(page, 'official/test_result', testResult('2.2.2.2', '30ms', '10.00MB/s'))

  const ipCells = page.locator('.test-results .official-ip')
  // 默认按平均延迟升序：1.1.1.1 在前。
  await expect(ipCells.first()).toHaveText('1.1.1.1')

  await openResultDock(page)
  await page.locator('.official__sort').click()
  const sortDialog = page.locator('[role="dialog"]', { hasText: '筛选排序' })
  await expect(sortDialog).toBeVisible()
  // 未应用过时三级均为“不参与排序（默认）”，不预填 loss/speed/latency。
  await expect(sortDialog.locator('[data-sort-priority-1]')).toHaveValue('')
  await expect(sortDialog.locator('[data-sort-priority-1]')).toContainText('不参与排序')
  await sortDialog.locator('[data-sort-priority-1]').selectOption('speed')
  await sortDialog.locator('[data-sort-priority-2]').selectOption('loss')
  await sortDialog.locator('[data-sort-priority-3]').selectOption('latency')
  await sortDialog.locator('[data-apply-sort]').click()
  await expect(sortDialog).toBeHidden()
  await expect(page.locator('.result-dock__fab')).toBeFocused()

  // 网速降序：2.2.2.2（10MB/s）在前。
  await expect(ipCells.first()).toHaveText('2.2.2.2')

  // 导出预览顺序与表格一致。
  await openResultDock(page)
  await page.locator('.official__result-actions').click()
  const exportDialog = page.locator('[role="dialog"]', { hasText: '结果操作' })
  await expect(exportDialog).toBeVisible()
  const preview = page.locator('.result-export__preview')
  await expect(preview).toContainText('2.2.2.2:443')
  const text = (await preview.textContent()) ?? ''
  expect(text.indexOf('2.2.2.2:443')).toBeLessThan(text.indexOf('1.1.1.1:443'))
  await page.keyboard.press('Escape')
  await expect(exportDialog).toBeHidden()
  await expect(page.locator('.result-dock__fab')).toBeFocused()

  expect(errors).toEqual([])
  await context.close()
})

test('筛选排序：恢复默认清空优先级并回退默认顺序 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()

  await emitOfficial(page, 'official/test_result', testResult('1.1.1.1', '10ms', '1.00MB/s'))
  await emitOfficial(page, 'official/test_result', testResult('2.2.2.2', '30ms', '10.00MB/s'))
  const ipCells = page.locator('.test-results .official-ip')
  await expect(ipCells.first()).toHaveText('1.1.1.1')

  // 应用网速优先，表格变为 2.2.2.2 在前。
  await openResultDock(page)
  await page.locator('.official__sort').click()
  const sortDialog = page.locator('[role="dialog"]', { hasText: '筛选排序' })
  await sortDialog.locator('[data-sort-priority-1]').selectOption('speed')
  await sortDialog.locator('[data-apply-sort]').click()
  await expect(sortDialog).toBeHidden()
  await expect(ipCells.first()).toHaveText('2.2.2.2')

  // 恢复默认：清空优先级、下拉回到“不参与排序”，表格回退平均延迟升序。
  await openResultDock(page)
  await page.locator('.official__sort').click()
  await expect(sortDialog).toBeVisible()
  await expect(sortDialog.locator('[data-sort-priority-1]')).toHaveValue('speed')
  await sortDialog.locator('[data-reset-sort]').click()
  await expect(sortDialog).toBeHidden()
  await expect(page.locator('.result-dock__fab')).toBeFocused()
  await expect(ipCells.first()).toHaveText('1.1.1.1')

  await openResultDock(page)
  await page.locator('.official__sort').click()
  await expect(sortDialog.locator('[data-sort-priority-1]')).toHaveValue('')
  await sortDialog.locator('[data-reset-sort]').click()
  await expect(sortDialog).toBeHidden()
  await expect(page.locator('.result-dock__fab')).toBeFocused()

  // Esc 与取消按钮关闭排序弹窗同样归还 FAB 焦点。
  await openResultDock(page)
  await page.locator('.official__sort').click()
  await expect(sortDialog).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(sortDialog).toBeHidden()
  await expect(page.locator('.result-dock__fab')).toBeFocused()

  await openResultDock(page)
  await page.locator('.official__sort').click()
  await expect(sortDialog).toBeVisible()
  await sortDialog.getByRole('button', { name: '取消' }).click()
  await expect(sortDialog).toBeHidden()
  await expect(page.locator('.result-dock__fab')).toBeFocused()

  expect(errors).toEqual([])
  await context.close()
})

test('非标筛选排序与结果操作弹窗关闭后焦点归还 FAB @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsbWithResults(context)
  const fab = page.locator('.result-dock__fab')

  const sortDialog = page.locator('[role="dialog"]', { hasText: '筛选排序' })
  await page.locator('.nsb__sort').click()
  await expect(sortDialog).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(sortDialog).toBeHidden()
  await expect(fab).toBeFocused()

  await openResultDock(page)
  await page.locator('.nsb__sort').click()
  await sortDialog.locator('[data-apply-sort]').click()
  await expect(sortDialog).toBeHidden()
  await expect(fab).toBeFocused()

  await openResultDock(page)
  await page.locator('.nsb__sort').click()
  await sortDialog.getByRole('button', { name: '取消' }).click()
  await expect(sortDialog).toBeHidden()
  await expect(fab).toBeFocused()

  await openResultDock(page)
  await page.locator('.nsb__result-actions').click()
  const exportDialog = page.locator('[role="dialog"]', { hasText: '结果操作' })
  await expect(exportDialog).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(exportDialog).toBeHidden()
  await expect(fab).toBeFocused()

  expect(errors).toEqual([])
  await context.close()
})

test('筛选排序按钮仅在存在详细测试行时出现 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()

  // 仅有扫描结果：结果操作可用，但不应出现“筛选排序”（无详细测试行）。
  await emitOfficial(page, 'official/result', scanResult('1.1.1.1', '10ms'))
  await openResultDock(page)
  await expect(page.locator('.official__result-actions')).toBeVisible()
  await expect(page.locator('.official__sort')).toHaveCount(0)

  // 追加详细测试行后出现“筛选排序”。
  await emitOfficial(page, 'official/test_result', testResult('1.1.1.1', '10ms', '1.00MB/s'))
  await openResultDock(page)
  await expect(page.locator('.official__sort')).toHaveCount(1)

  expect(errors).toEqual([])
  await context.close()
})

test('结果操作：来源切换、校验阻止与本地下载 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficialWithResults(context)

  const trigger = page.locator('.official__result-actions')
  await trigger.click()
  const dialog = page.locator('[role="dialog"]', { hasText: '结果操作' })
  await expect(dialog).toBeVisible()
  expect(await dialog.getAttribute('aria-modal')).toBe('true')
  await expect(page.locator('.result-export__csv')).toContainText('后端最近结果 CSV')

  const source = page.locator('[data-testid="export-source"] select')
  await expect(source).toHaveValue('officialTest')
  await expect(page.locator('.result-export__preview')).toContainText('1.1.1.1:443')

  await source.selectOption('officialScan')
  await expect(page.locator('.result-export__preview')).toContainText('3.3.3.3:443')

  await page.locator('[data-result-key="startRow"] input').fill('0')
  await page.locator('.result-export__download').click()
  await expect(page.locator('.result-export__error-summary')).toBeVisible()
  await expect(page.locator('[data-result-key="startRow"] input')).toBeFocused()

  await page.locator('[data-result-key="startRow"] input').fill('1')
  await page.locator('[data-result-key="format"] select').selectOption('csv')
  const downloadPromise = page.waitForEvent('download')
  await page.locator('.result-export__download').click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toMatch(/^cfdata-results_\d{8}_\d{6}\.csv$/)
  const content = await readDownload(download)
  expect(content.charCodeAt(0)).toBe(0xfeff)
  expect(content).toContain('IP地址,端口号')

  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  // 弹层随结果操作点击收起；再次点击 FAB 可重新展开入口。
  await expect(page.locator('.result-dock__menu')).toBeHidden()
  await openResultDock(page)
  await expect(page.locator('.official__result-actions')).toBeVisible()
  expect(errors).toEqual([])
  await context.close()
})

test('上传 GitHub：携带 output 配置与正文、携带 token 与结果回显 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficialWithResults(context)
  await page.locator('.official__result-actions').click()
  await expect(page.locator('[role="dialog"]')).toBeVisible()

  await page.locator('[data-upload-key="repo"] input').fill('e2e/repo')
  await page.locator('[data-upload-key="path"] input').fill('out.txt')
  await page.locator('[data-upload-key="token"] input').fill('secret-token')

  const submit = page.locator('.result-export__github-submit')
  await submit.evaluate((element: HTMLElement) => {
    element.click()
    element.click()
  })
  await expect(page.locator('.result-export__github-submit')).toBeDisabled()

  const flags = await readOfficialFlags(page)
  const frames = flags.sent.filter((frame) => frame.type === 'remote/github')
  expect(frames).toHaveLength(1)
  const payload = frames[0].data as { config: { output: Record<string, unknown> }; content: string }
  expect(Object.keys(payload.config)).toEqual(['output'])
  expect(Object.keys(payload.config.output).sort()).toEqual(['edgeTunnel', 'export', 'github'])
  expect(payload.content.length).toBeGreaterThan(0)
  const github = (payload.config.output as { github: { repo: string; token: string } }).github
  expect(github.repo).toBe('e2e/repo')
  expect(github.token).toBe('secret-token')

  // token 只进入上行帧：不得出现在可见文本、toast、URL 或 console 错误中。
  expect(await page.locator('body').innerText()).not.toContain('secret-token')
  expect(page.url()).not.toContain('secret-token')
  await expect(page.locator('.ui-toast-host')).not.toContainText('secret-token')
  expect(errors.join(' ')).not.toContain('secret-token')

  await emitOfficial(page, 'remote/result', {
    target: 'github',
    success: true,
    message: 'ok',
    url: 'https://github.com/e2e/repo/blob/main/out.txt',
  })
  await expect(page.locator('.result-export__github')).toContainText('上传成功')
  await expect(submit).toBeEnabled()

  await submit.click()
  await emitOfficial(page, 'remote/result', {
    target: 'github',
    success: false,
    message: '鉴权失败',
  })
  await expect(page.locator('.result-export__github [role="alert"]')).toContainText('鉴权失败')

  await dropNextSend(page)
  await submit.click()
  await expect(page.locator('.result-export__upload-error')).toContainText('发送失败')
  const afterDrop = await readOfficialFlags(page)
  expect(afterDrop.sent.filter((frame) => frame.type === 'remote/github')).toHaveLength(2)
  expect(errors).toEqual([])
  await context.close()
})

test('结果弹窗数值过滤影响预览并把过滤后正文作为上传内容 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficialWithResults(context)

  const dialog = page.locator('[role="dialog"]', { hasText: '结果操作' })
  await page.locator('.official__result-actions').click()
  await expect(dialog).toBeVisible()
  // 默认来源为官方测试；两条测试结果延迟不同。
  await emitOfficial(page, 'official/test_result', testResult('2.2.2.2', '40ms', '5.00MB/s'))
  await expect(page.locator('[data-testid="export-source"] select')).toHaveValue('officialTest')
  await expect(page.locator('.result-export__preview')).toContainText('2.2.2.2:443')

  await page.locator('[data-result-key="latencyMax"] input').fill('20')
  await expect(page.locator('.result-export__preview')).toContainText('1.1.1.1:443')
  await expect(page.locator('.result-export__preview')).not.toContainText('2.2.2.2:443')

  await page.locator('[data-upload-key="repo"] input').fill('e2e/repo')
  await page.locator('[data-upload-key="path"] input').fill('out.txt')
  await page.locator('[data-upload-key="token"] input').fill('t')
  await page.locator('.result-export__github-submit').click()

  const flags = await readOfficialFlags(page)
  const frame = flags.sent.find((item) => item.type === 'remote/github')
  expect(frame).toBeTruthy()
  const payload = frame!.data as {
    content: string
    config: { output: { export: { latencyMax: number | null } } }
  }
  expect(payload.config.output.export.latencyMax).toBe(20)
  expect(payload.content).toContain('1.1.1.1')
  expect(payload.content).not.toContain('2.2.2.2')

  expect(errors).toEqual([])
  await context.close()
})

test('官方扫描方式 httping 导出为 HTTPing 且不写回配置 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficialWithResults(context)

  await expandAdvanced(page)
  await page.locator('[data-path="scan.mode"] select').selectOption('httping')
  await page.locator('.official__start').click()
  await emitOfficial(page, 'official/result', scanResult('4.4.4.4', '20ms'))
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot(),
  })
  await expandScanResults(page)
  await expect(page.locator('.scan-results .official-ip')).toContainText('4.4.4.4')

  await page.locator('.official__test-all').click()
  await emitOfficial(page, 'official/test_result', testResult('4.4.4.4', '10ms', '5.00MB/s'))
  await emitOfficial(page, 'official/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({ startedAt: '2026-01-01T00:00:02Z', testCount: 1 }),
  })

  await openResultDock(page)
  await page.locator('.official__result-actions').click()
  const dialog = page.locator('[role="dialog"]', { hasText: '结果操作' })
  await expect(dialog).toBeVisible()
  await expect(page.locator('[data-testid="export-source"] select')).toHaveValue('officialTest')
  await page.locator('[data-result-key="format"] select').selectOption('csv')
  await page.getByRole('button', { name: '全部', exact: true }).click()
  await expect(page.locator('.result-export__preview')).toContainText('HTTPing')

  // 覆盖只进入 official/start 上行帧，配置未被写回（无 config/save）。
  const flags = await readOfficialFlags(page)
  expect(flags.sent.some((frame) => frame.type === 'config/save')).toBe(false)
  const start = flags.sent.find((frame) => frame.type === 'official/start')
  expect((start?.data as { config: { scan: { mode: string } } }).config.scan.mode).toBe('httping')
  await expect(page.locator('[data-path="scan.mode"] select')).toHaveValue('httping')

  expect(errors).toEqual([])
  await context.close()
})

test('后端最近结果 CSV 下载、快速上传说明与 EdgeTunnel 失败提示 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsbWithResults(context)
  await page.locator('.nsb__result-actions').click()
  await expect(page.locator('[role="dialog"]')).toBeVisible()
  await expect(page.locator('[data-testid="export-source"] select')).toHaveValue('nsb')
  await expect(page.locator('.result-export__csv')).toContainText('a-nsb.csv')
  await expect(page.locator('[data-testid="upload-enabled-note"]')).toContainText(
    '上传携带当前来源经筛选/格式生成的正文',
  )

  await page.locator('[data-upload-key="upload"] input').fill('/data/quick.txt')
  await expect(page.locator('[data-testid="quick-upload"]')).toContainText('/data/quick.txt')

  const downloadPromise = page.waitForEvent('download')
  await page.locator('.result-export__csv-download').click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toMatch(/^a-nsb_\d{8}_\d{6}\.csv$/)
  const content = await readDownload(download)
  expect(content.charCodeAt(0)).toBe(0xfeff)
  expect(content).toContain('IP地址,端口号')

  await page.locator('[data-upload-key="edgeHost"] input').fill('https://edge.example')
  await page.locator('[data-upload-key="edgePassword"] input').fill('pw')
  await page.locator('.result-export__edge-submit').click()
  await emitNsb(page, 'remote/result', {
    target: 'edgetunnel',
    success: false,
    message: '连接超时',
  })
  await expect(page.locator('.result-export__edge [role="alert"]')).toContainText('连接超时')

  const flags = await readNsbFlags(page)
  const frame = flags.sent.find((item) => item.type === 'remote/edgetunnel')
  expect(frame).toBeTruthy()
  const edge = (
    frame!.data as { config: { output: { edgeTunnel: { host: string; password: string } } } }
  ).config.output.edgeTunnel
  expect(edge.host).toBe('https://edge.example')
  expect(edge.password).toBe('pw')
  expect(errors).toEqual([])
  await context.close()
})

test('后端 CSV 按文件名后缀分模式清理 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openNsbWithResults(context)

  // 当前 CSV 为非标：清空非标结果应一并丢弃。
  await page.locator('.nsb__result-actions').click()
  await expect(page.locator('.result-export__csv')).toContainText('a-nsb.csv')
  await page.keyboard.press('Escape')
  await openResultDock(page)
  await page.locator('.nsb__clear').click()
  await emitNsb(page, 'nsb/result', nsbResult('2.2.2.2'))
  await openResultDock(page)
  await page.locator('.nsb__result-actions').click()
  await expect(page.locator('.result-export__csv')).toContainText('后端尚未生成结果 CSV')
  await page.keyboard.press('Escape')

  // 当前 CSV 切为官方：清空非标结果应保留官方 CSV。
  await emitNsb(page, 'nsb/csv_complete', {
    headers: ['IP地址'],
    rows: [['1.1.1.1']],
    file: 'a-official.csv',
    status: 'ok',
    message: '已生成',
    qualifiedCount: 1,
  })
  await openResultDock(page)
  await page.locator('.nsb__clear').click()
  await emitNsb(page, 'nsb/result', nsbResult('3.3.3.3'))
  await openResultDock(page)
  await page.locator('.nsb__result-actions').click()
  await expect(page.locator('.result-export__csv')).toContainText('a-official.csv')

  expect(errors).toEqual([])
  await context.close()
})

test('结果弹窗 320–1280 × 明暗无溢出、触控≥24 且两列→单列', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const { page, errors } = await openOfficialWithResults(context)
  const trigger = page.locator('.official__result-actions')
  const dialog = page.locator('[role="dialog"]', { hasText: '结果操作' })

  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 900 })
    for (const theme of ['light', 'dark'] as const) {
      await page.evaluate((next) => {
        document.documentElement.dataset.theme = next
      }, theme)

      await openResultDock(page)
      await trigger.click()
      await expect(dialog).toBeVisible()
      const focusInside = await page.evaluate(() => {
        const root = document.querySelector('[role="dialog"]')
        return root !== null && root.contains(document.activeElement)
      })
      expect(focusInside, `${width}/${theme} 焦点`).toBe(true)

      const metrics = await page.evaluate(() => {
        const viewportWidth = window.innerWidth
        const panel = document.querySelector<HTMLElement>('.ui-modal__panel')
        const rect = panel?.getBoundingClientRect()
        const touchSelectors = [
          '.result-export__field',
          '.result-export__presets .ui-button',
          '.result-export__close',
          '.result-export__copy',
          '.result-export__download',
          '.result-export__csv-download',
          '.result-export__github-submit',
          '.result-export__edge-submit',
          '.ui-modal__close',
        ]
        const smallTargets = touchSelectors.flatMap((selector) =>
          Array.from(document.querySelectorAll<HTMLElement>(selector))
            .filter((element) => {
              const box = element.getBoundingClientRect()
              // 允许 0.5px 子像素误差；显示为 24px 的目标应视为达标。
              return box.width < 23.5 || box.height < 23.5
            })
            .map((element) => `${selector}:${Math.round(element.getBoundingClientRect().width)}x${Math.round(element.getBoundingClientRect().height)}`),
        )
        const grid = document.querySelector<HTMLElement>('.result-export__config .result-export__grid')
        const columns = grid
          ? getComputedStyle(grid).gridTemplateColumns.split(' ').filter(Boolean).length
          : 0
        return {
          docOverflow: document.documentElement.scrollWidth - viewportWidth,
          viewportWidth,
          panelLeft: rect?.left ?? 0,
          panelRight: rect?.right ?? 0,
          smallTargets,
          columns,
          theme: document.documentElement.dataset.theme,
        }
      })

      expect(metrics.theme, `${width} 主题`).toBe(theme)
      expect(metrics.docOverflow, `${width}/${theme} 页面溢出`).toBeLessThanOrEqual(1)
      expect(metrics.panelLeft, `${width}/${theme} 面板左越界`).toBeGreaterThanOrEqual(-1)
      expect(metrics.panelRight, `${width}/${theme} 面板右越界`).toBeLessThanOrEqual(
        metrics.viewportWidth + 1,
      )
      expect(metrics.smallTargets, `${width}/${theme} 触控目标过小`).toEqual([])
      expect(metrics.columns, `${width}/${theme} 表单列数`).toBe(width <= 560 ? 1 : 2)

      await page.keyboard.press('Escape')
      await expect(dialog).toBeHidden()
    }
  }

  expect(errors).toEqual([])
  await context.close()
})
