import { expect, test, type Page } from '@playwright/test'
import {
  emitNsb,
  installNsbBackend,
  readNsbFlags,
  setLastResult as setNsbLastResult,
} from './support/fakeNsbWs'
import {
  emitOfficial,
  installOfficialBackend,
  readOfficialFlags,
  setLastResult as setOfficialLastResult,
} from './support/fakeWs'
import { expandScanResults } from './support/dock'

/** 构造任务快照夹具（用于模拟旧进度叠加与随后测速）。 */
function taskSnapshot(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    label: '任务',
    mode: 'official',
    phase: '进行中',
    message: '',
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

/** 收集非 /ws 握手失败的 console/page 错误（与其它 spec 一致）。 */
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

/** 官方上次结果负载样本。 */
function officialLastResult(): Record<string, unknown> {
  return {
    mode: 'official',
    available: true,
    scanMode: 'tcping',
    testMode: '',
    scans: [
      {
        ip: '104.16.7.7',
        port: 443,
        dc: 'HKG',
        dcCountry: 'HK',
        region: 'HK',
        city: 'HK',
        latencyStr: '18ms',
      },
    ],
    scanCsv: {
      headers: ['IP地址', '端口号', '网络延迟', '数据中心', '落地区域', '地区', '城市'],
      rows: [['104.16.7.7', '443', '18ms', 'HKG', 'HK', 'HK', 'HK']],
      file: 'last-scan.csv',
      status: 'success',
      message: '官方扫描完成，结果已保存',
      qualifiedCount: 0,
    },
    testCsv: {
      headers: ['IP地址', '端口号', '丢包率', '最小延迟', '最大延迟', '平均延迟', '下载速度'],
      rows: [['104.16.7.7', '443', '0%', '15ms', '20ms', '18ms', '5.00MB/s']],
      file: 'last-test.csv',
      status: 'success',
      message: '官方详细测试完成，结果已保存',
      qualifiedCount: 1,
    },
  }
}

/** 非标上次结果负载样本。 */
function nsbLastResult(): Record<string, unknown> {
  return {
    mode: 'nsb',
    available: true,
    scanMode: 'tcping',
    nsb: [{ ip: '104.16.8.8', port: '443', tls: 'true', latency: '12ms', speed: '' }],
    csv: {
      headers: ['IP地址', '端口号'],
      rows: [['104.16.8.8', '443']],
      file: 'last-nsb.csv',
      status: 'success',
      message: '非标扫描完成，结果已保存',
      qualifiedCount: 0,
    },
  }
}

test('官方上次结果：打开弹窗并恢复到结果表 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()

  await setOfficialLastResult(page, 'official', officialLastResult())

  // 无当前结果时入口仍常驻。
  await expect(page.locator('.official__last-result')).toBeVisible()
  await page.locator('.official__last-result').click()

  const dialog = page.locator('[role="dialog"]', { hasText: '上次结果' })
  await expect(dialog).toBeVisible()
  // 官方同时展示扫描与详细测试两套 CSV。
  await expect(dialog).toContainText('last-scan.csv')
  await expect(dialog).toContainText('last-test.csv')

  // 浏览器下载文件名追加本地时间戳，扩展名不变（两套均可下载）。
  const scanDownloadPromise = page.waitForEvent('download')
  await page.locator('[data-csv="scan"] .last-result__download').click()
  const scanDownload = await scanDownloadPromise
  expect(scanDownload.suggestedFilename()).toMatch(/^last-scan_\d{8}_\d{6}\.csv$/)

  const testDownloadPromise = page.waitForEvent('download')
  await page.locator('[data-csv="test"] .last-result__download').click()
  const testDownload = await testDownloadPromise
  expect(testDownload.suggestedFilename()).toMatch(/^last-test_\d{8}_\d{6}\.csv$/)

  await page.locator('.last-result__restore').click()
  await expect(dialog).toBeHidden()

  // 恢复后结果表出现该行，FAB 随结果出现。
  await expandScanResults(page)
  await expect(page.locator('.scan-results')).toContainText('104.16.7.7')
  await expect(page.locator('.result-dock__fab')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('非标上次结果：打开弹窗并恢复到结果表 @1280px', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installNsbBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/nsb')
  await expect(page.locator('.nsb-controls')).toBeVisible()

  await setNsbLastResult(page, 'nsb', nsbLastResult())

  await expect(page.locator('.nsb__last-result')).toBeVisible()
  await page.locator('.nsb__last-result').click()

  const dialog = page.locator('[role="dialog"]', { hasText: '上次结果' })
  await expect(dialog).toBeVisible()
  await expect(dialog).toContainText('last-nsb.csv')

  await page.locator('.last-result__restore').click()
  await expect(dialog).toBeHidden()

  await expect(page.locator('.nsb-results')).toContainText('104.16.8.8')
  await expect(page.locator('.result-dock__fab')).toBeVisible()

  expect(errors).toEqual([])
  await context.close()
})

test('官方恢复上次结果清旧叠加/提示并按恢复行重建基线，随后测速保留非零扫描与测试 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installOfficialBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/')
  await expect(page.locator('.official-controls')).toBeVisible()

  // 旧扫描/详细测试叠加（10/8、测试 9）后触发测速结束清空提示条。
  await emitOfficial(page, 'official/progress', {
    snapshot: taskSnapshot({
      label: '官方优选扫描',
      mode: 'official',
      phase: '扫描完成',
      percent: 100,
      scanTotal: 10,
      scanSuccess: 8,
      scanFailed: 2,
      resultCount: 5,
      running: false,
      startedAt: 'old-official-scan',
    }),
  })
  await emitOfficial(page, 'official/progress', {
    snapshot: taskSnapshot({
      label: '官方详细测试',
      mode: 'official',
      phase: '测试中',
      percent: 60,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      testCount: 9,
      running: true,
      startedAt: 'old-official-test',
    }),
  })
  await emitOfficial(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 40,
      running: true,
      startedAt: 'old-official-speed',
    }),
  })
  await emitOfficial(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速完成',
      percent: 100,
      running: false,
      params: { kind: 'all' },
      speedTotal: 1,
      speedSuccess: 0,
      speedFailed: 1,
      speedQualified: 0,
      startedAt: 'old-official-speed',
    }),
  })
  await expect(page.locator('.official__speed-notice')).toBeVisible()

  await setOfficialLastResult(page, 'official', {
    mode: 'official',
    available: true,
    scanMode: 'tcping',
    testMode: 'tcping',
    scans: [
      {
        ip: '104.16.7.7',
        port: 443,
        dc: 'HKG',
        dcCountry: 'HK',
        region: 'HK',
        city: 'HK',
        latencyStr: '18ms',
      },
    ],
    tests: [
      {
        ip: '104.16.7.7',
        port: 443,
        dc: 'HKG',
        dcCountry: 'HK',
        region: 'HK',
        city: 'HK',
        minLatency: '15ms',
        maxLatency: '20ms',
        avgLatency: '18ms',
        lossRate: 0,
        speed: '',
      },
    ],
    scanCsv: officialLastResult().scanCsv,
    testCsv: officialLastResult().testCsv,
  })
  await page.locator('.official__last-result').click()
  const dialog = page.locator('[role="dialog"]', { hasText: '上次结果' })
  await expect(dialog).toBeVisible()
  await page.locator('.last-result__restore').click()
  await expect(dialog).toBeHidden()

  // 恢复成功清除失败提示条与旧叠加，并按恢复行重建非零扫描/测试基准。
  await expect(page.locator('.official__speed-notice')).toHaveCount(0)
  await expect(page.locator('.official__scan-collapsed')).toContainText('已收起 1 条扫描结果')
  await expect(page.locator('.test-results')).toContainText('104.16.7.7')

  await page.getByRole('button', { name: '一键测速' }).click()
  await expect
    .poll(async () =>
      (await readOfficialFlags(page)).sent.some((frame) => frame.type === 'speed/batch'),
    )
    .toBe(true)
  await emitOfficial(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 50,
      current: 1,
      total: 1,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      speedTotal: 1,
      speedSuccess: 0,
      speedFailed: 0,
      speedQualified: 0,
      running: true,
      startedAt: 'restore-official-speed',
    }),
  })
  await expect(page.locator('[role="progressbar"]')).toHaveAttribute(
    'aria-label',
    '官方测速进度',
  )
  await expect(page.locator('.official-progress__stats dd')).toHaveText([
    '1/1',
    '0',
    '1',
    '0/0',
    '0',
    '1',
  ])

  expect(errors).toEqual([])
  await context.close()
})

test('非标恢复上次结果清旧复验卡片/提示并按恢复行重建基线，随后测速保留非零扫描 @1280px', async ({
  browser,
}) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await installNsbBackend(context)
  const page = await context.newPage()
  const errors = trackConsoleErrors(page)
  await page.goto('/nsb')
  await expect(page.locator('.nsb-controls')).toBeVisible()

  await emitNsb(page, 'nsb/result', {
    result: {
      ip: '104.16.6.6',
      port: '443',
      tls: 'true',
      latency: '11ms',
      speed: '',
    },
  })
  await expect(page.locator('.nsb-results')).toContainText('104.16.6.6')
  await emitNsb(page, 'nsb/progress', {
    snapshot: taskSnapshot({
      label: '非标优选扫描',
      mode: 'nsb',
      phase: '扫描完成',
      percent: 100,
      scanTotal: 10,
      scanSuccess: 8,
      scanFailed: 2,
      resultCount: 5,
      dcCount: 1,
      running: false,
      startedAt: 'old-nsb-scan',
    }),
  })
  await page.getByRole('button', { name: '一键测速' }).click()
  await expect
    .poll(async () =>
      (await readNsbFlags(page)).sent.some((frame) => frame.type === 'speed/batch'),
    )
    .toBe(true)
  await emitNsb(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 20,
      running: true,
      startedAt: 'old-nsb-speed',
    }),
  })
  await emitNsb(page, 'reallink/progress', {
    snapshot: taskSnapshot({
      label: '链路复验',
      mode: 'reallink',
      phase: '复验中',
      percent: 50,
      current: 1,
      total: 2,
      running: true,
      startedAt: 'old-nsb-rl',
    }),
  })
  await expect(page.locator('.nsb-progress--reallink')).toBeVisible()
  await emitNsb(page, 'speed/complete', {
    outcome: 'complete',
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速完成',
      percent: 100,
      running: false,
      params: { kind: 'all' },
      speedTotal: 1,
      speedSuccess: 0,
      speedFailed: 1,
      speedQualified: 0,
      startedAt: 'old-nsb-speed',
    }),
  })
  await expect(page.locator('.nsb__speed-notice')).toBeVisible()

  await setNsbLastResult(page, 'nsb', nsbLastResult())
  await page.locator('.nsb__last-result').click()
  const dialog = page.locator('[role="dialog"]', { hasText: '上次结果' })
  await expect(dialog).toBeVisible()
  await page.locator('.last-result__restore').click()
  await expect(dialog).toBeHidden()

  // 恢复成功清除失败提示条与旧复验卡片，并按恢复行重建非零扫描基线。
  await expect(page.locator('.nsb__speed-notice')).toHaveCount(0)
  await expect(page.locator('.nsb-progress--reallink')).toHaveCount(0)
  await expect(page.locator('.nsb-results')).toContainText('104.16.8.8')
  await expect(page.locator('.nsb-results')).not.toContainText('104.16.6.6')

  await page.getByRole('button', { name: '一键测速' }).click()
  await expect
    .poll(async () =>
      (await readNsbFlags(page)).sent.some((frame) => frame.type === 'speed/batch'),
    )
    .toBe(true)
  await emitNsb(page, 'speed/progress', {
    snapshot: taskSnapshot({
      mode: 'speed',
      phase: '测速中',
      percent: 50,
      current: 1,
      total: 1,
      scanTotal: 0,
      scanSuccess: 0,
      scanFailed: 0,
      resultCount: 0,
      speedTotal: 1,
      speedSuccess: 0,
      speedFailed: 0,
      speedQualified: 0,
      running: true,
      startedAt: 'restore-nsb-speed',
    }),
  })
  await expect(page.locator('.nsb-progress--main [role="progressbar"]')).toHaveAttribute(
    'aria-label',
    '非标测速进度',
  )
  await expect(page.locator('.nsb-progress--main .nsb-progress__stats dd')).toHaveText([
    '1/1',
    '0',
    '1',
    '0/0',
    '0',
  ])

  expect(errors).toEqual([])
  await context.close()
})
