import { afterEach, describe, expect, it } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import LastResultModal from './LastResultModal.vue'
import type { CSVCompletePayload, LastResultPayload } from '../../lib/ws/protocol'

let wrapper: VueWrapper | null = null

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
})

/** CSV 完成负载夹具。 */
function csv(part: Partial<CSVCompletePayload> = {}): CSVCompletePayload {
  return {
    headers: ['IP地址', '端口号'],
    rows: [['1.1.1.1', '443']],
    file: 'last-scan.csv',
    status: 'success',
    message: '扫描完成',
    qualifiedCount: 1,
    ...part,
  }
}

/** 官方上次结果夹具（两套 CSV）。 */
function officialPayload(part: Partial<LastResultPayload> = {}): LastResultPayload {
  return {
    mode: 'official',
    available: true,
    scanMode: 'tcping',
    scans: [
      {
        ip: '1.1.1.1',
        port: 443,
        dc: 'HKG',
        dcCountry: 'HK',
        region: 'HK',
        city: 'HK',
        latencyStr: '10ms',
      },
    ],
    tests: [],
    scanCsv: csv({ file: 'last-scan.csv' }),
    testCsv: csv({ file: 'last-test.csv' }),
    ...part,
  }
}

/** 非标上次结果夹具（单套 CSV）。 */
function nsbPayload(part: Partial<LastResultPayload> = {}): LastResultPayload {
  return {
    mode: 'nsb',
    available: true,
    nsb: [{ ip: '1.1.1.1', port: '443' }],
    csv: csv({ file: 'last-nsb.csv' }),
    ...part,
  }
}

/** 挂载弹窗（Teleport 到 body，用 document 查询）。 */
function mountModal(payload: LastResultPayload | null): void {
  wrapper = mount(LastResultModal, {
    props: { open: true, payload },
    attachTo: document.body,
  })
}

/** 查询 body 内元素。 */
function q<T extends Element = HTMLElement>(selector: string): T | null {
  return document.body.querySelector<T>(selector)
}

/** 查询全部 body 内元素。 */
function qa<T extends Element = HTMLElement>(selector: string): T[] {
  return Array.from(document.body.querySelectorAll<T>(selector))
}

describe('LastResultModal', () => {
  it('官方模式渲染扫描/详细测试两套 CSV 的文件名与状态', async () => {
    mountModal(officialPayload())
    await flushPromises()

    const cards = qa('.last-result__preview-card')
    expect(cards).toHaveLength(2)
    expect(cards[0].getAttribute('data-csv')).toBe('scan')
    expect(cards[1].getAttribute('data-csv')).toBe('test')

    const text = q('.last-result')?.textContent ?? ''
    expect(text).toContain('扫描 CSV')
    expect(text).toContain('详细测试 CSV')
    expect(text).toContain('last-scan.csv')
    expect(text).toContain('last-test.csv')
    expect(text).toContain('成功')
    expect(text).toContain('合格数')
    // 每套卡片仍各自展示单套“数据行数”。
    expect(text).toContain('数据行数')
    // 摘要改为“合计”并说明两套相加可能重复计数。
    expect(text).toContain('文件数据行合计')
    expect(text).toContain('两套 CSV 行数相加（同一 IP 可能重复计数）')
  })

  it('每套预览最多前 20 行并提示截断', async () => {
    const rows = Array.from({ length: 25 }, (_, index) => [`10.0.0.${index}`, '443'])
    mountModal(officialPayload({ testCsv: csv({ file: 'last-test.csv', rows }) }))
    await flushPromises()

    const testCard = q('[data-csv="test"]')
    expect(testCard?.querySelectorAll('tbody tr')).toHaveLength(20)
    expect(testCard?.textContent ?? '').toContain('仅预览前 20 行')
    expect(testCard?.textContent ?? '').toContain('共 25 行')
  })

  it('两套均无 csv 时分别禁用下载、保留恢复按钮并提示未落盘', async () => {
    mountModal(officialPayload({ scanCsv: undefined, testCsv: undefined }))
    await flushPromises()

    const downloads = qa<HTMLButtonElement>('.last-result__download')
    expect(downloads).toHaveLength(2)
    expect(downloads.every((button) => button.disabled)).toBe(true)
    expect(q<HTMLButtonElement>('.last-result__restore')?.disabled).toBe(false)
    expect(document.body.textContent ?? '').toContain('未落盘')
  })

  it('file 为空时禁用该套下载', async () => {
    mountModal(officialPayload({ scanCsv: csv({ file: '' }) }))
    await flushPromises()

    const downloads = qa<HTMLButtonElement>('.last-result__download')
    expect(downloads[0].disabled).toBe(true)
    expect(downloads[1].disabled).toBe(false)
  })

  it('点击各套下载与恢复分别触发 download/restore 事件', async () => {
    const payload = officialPayload()
    mountModal(payload)
    await flushPromises()

    const downloads = qa<HTMLButtonElement>('.last-result__download')
    // 两套下载按钮的可访问名称必须可区分。
    expect(downloads[0].getAttribute('aria-label')).toBe('下载扫描 CSV')
    expect(downloads[1].getAttribute('aria-label')).toBe('下载详细测试 CSV')

    downloads[0].click()
    downloads[1].click()
    q<HTMLButtonElement>('.last-result__restore')?.click()
    await flushPromises()

    expect(wrapper?.emitted('download')?.[0]).toEqual([payload.scanCsv])
    expect(wrapper?.emitted('download')?.[1]).toEqual([payload.testCsv])
    expect(wrapper?.emitted('restore')?.[0]).toEqual([payload])
  })

  it('非标模式仅渲染单套 CSV', async () => {
    mountModal(nsbPayload())
    await flushPromises()

    const cards = qa('.last-result__preview-card')
    expect(cards).toHaveLength(1)
    expect(cards[0].getAttribute('data-csv')).toBe('nsb')
    expect(document.body.textContent ?? '').toContain('last-nsb.csv')
    // 单套非标不显示“两套相加”说明。
    expect(document.body.textContent ?? '').not.toContain('两套 CSV 行数相加')
  })
})
