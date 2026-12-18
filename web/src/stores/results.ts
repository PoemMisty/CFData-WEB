import { ref } from 'vue'
import { defineStore } from 'pinia'
import type { SortMetric } from '../lib/resultSort'
import type {
  CSVCompletePayload,
  CSVHeaderPayload,
  NSBResult,
  RemoteResultPayload,
  ScanResult,
  SpeedURLStatusPayload,
  TestResult,
} from '../lib/ws/protocol'

/** 测速结果的归属页面：官方优选或非标优选。 */
export type SpeedOwner = 'official' | 'nsb'

/** 结果集合命名空间。 */
export type ResultNamespace =
  | 'officialScan'
  | 'officialTest'
  | 'nsb'
  | 'compact'
  | 'reallink'
  | 'officialSpeed'
  | 'nsbSpeed'

/** 每个命名空间的默认结果上限。 */
export const DEFAULT_RESULT_LIMIT = 5000

/** 命名空间 → 元素类型。 */
export interface ResultTypeMap {
  officialScan: ScanResult
  officialTest: TestResult
  nsb: NSBResult
  compact: ScanResult
  reallink: NSBResult
  officialSpeed: TestResult
  nsbSpeed: TestResult
}

/** 默认上限表。 */
function defaultLimits(): Record<ResultNamespace, number> {
  return {
    officialScan: DEFAULT_RESULT_LIMIT,
    officialTest: DEFAULT_RESULT_LIMIT,
    nsb: DEFAULT_RESULT_LIMIT,
    compact: DEFAULT_RESULT_LIMIT,
    reallink: DEFAULT_RESULT_LIMIT,
    officialSpeed: DEFAULT_RESULT_LIMIT,
    nsbSpeed: DEFAULT_RESULT_LIMIT,
  }
}

/**
 * 结果 store：按命名空间分集合保存扫描/测试结果，并做有界裁剪。
 *
 * 所有集合相互独立；clear 可清单个命名空间或全部。
 */
export const useResultsStore = defineStore('results', () => {
  const officialScan = ref<ScanResult[]>([])
  const officialTest = ref<TestResult[]>([])
  const nsb = ref<NSBResult[]>([])
  const compact = ref<ScanResult[]>([])
  const reallink = ref<NSBResult[]>([])
  const officialSpeed = ref<TestResult[]>([])
  const nsbSpeed = ref<TestResult[]>([])
  const limits = ref<Record<ResultNamespace, number>>(defaultLimits())
  /**
   * 最近一次发起测速的归属页面。
   *
   * `speed/result` 无法自带归属；当目标 IP:PORT 在官方/非标结果中均未命中时，
   * 用该值把结果回落到发起页，避免结果丢失或被错误合并到另一页。
   */
  const speedOwner = ref<SpeedOwner | null>(null)
  /**
   * 官方详细测试 / 非标结果的三级排序优先级。
   *
   * 空数组表示使用默认排序（官方按平均延迟升序、非标按延迟升序）。非空时按用户
   * 选择的优先级排序，并同步影响导出/复制/上传的行顺序。
   */
  const officialSortPriorities = ref<SortMetric[]>([])
  const nsbSortPriorities = ref<SortMetric[]>([])

  // 非集合型辅助状态：测速地址状态、最近一次上传结果与 CSV 导出信息。
  const speedUrl = ref<SpeedURLStatusPayload | null>(null)
  const lastRemote = ref<RemoteResultPayload | null>(null)
  const lastCsvHeader = ref<CSVHeaderPayload | null>(null)
  const lastCsv = ref<CSVCompletePayload | null>(null)
  /**
   * 官方页最近一次实际生效的扫描方式（`tcping`/`httping`）。
   *
   * 官方页的扫描方式可独立编辑，经 `official/start` 内联覆盖发送，不回写
   * `config.scan.mode`；导出时必须据此还原本次实际扫描方式，而非全局配置。
   * 无记录（尚未扫描或已清空）时为 `null`，由导出层回退到配置值。
   */
  const officialScanMode = ref<string | null>(null)
  /** 官方页最近一次实际生效的详细测试扫描方式；语义同 `officialScanMode`。 */
  const officialTestMode = ref<string | null>(null)

  /** 记录官方扫描实际生效的扫描方式。 */
  function setOfficialScanMode(mode: string | null): void {
    officialScanMode.value = mode
  }

  /** 记录官方详细测试实际生效的扫描方式。 */
  function setOfficialTestMode(mode: string | null): void {
    officialTestMode.value = mode
  }

  /** 记录测速地址可用性。 */
  function setSpeedUrl(payload: SpeedURLStatusPayload): void {
    speedUrl.value = payload
  }

  /** 记录最近一次远程上传结果。 */
  function setRemote(payload: RemoteResultPayload): void {
    lastRemote.value = payload
  }

  /** 记录后端最近结果 CSV 表头（官方/非标通用）。 */
  function setCsvHeader(payload: CSVHeaderPayload): void {
    lastCsvHeader.value = payload
  }

  /** 记录后端最近结果 CSV 完成信息（官方/非标通用）。 */
  function setCsv(payload: CSVCompletePayload): void {
    lastCsv.value = payload
  }

  /**
   * 从后端 CSV 文件名后缀推断模式；无法识别（旧文件名/空文件名）返回 null。
   *
   * 官方落盘为两套原始 CSV（`-scan.csv`/`-test.csv`），非标为 `-nsb.csv`，均按
   * 大小写不敏感匹配；同时保留对旧版 `-official.csv` 的识别，兼容历史文件名。
   */
  function csvMode(file: string): SpeedOwner | null {
    const normalized = file.trim().toLowerCase()
    if (
      normalized.endsWith('-scan.csv') ||
      normalized.endsWith('-test.csv') ||
      normalized.endsWith('-official.csv')
    ) {
      return 'official'
    }
    if (normalized.endsWith('-nsb.csv')) {
      return 'nsb'
    }
    return null
  }

  /**
   * 仅当最近 CSV 属于目标模式或无法识别时清空 CSV 状态。
   *
   * 官方/非标共用同一组 `nsb/csv_*` 事件，清空某个命名空间时不能无条件丢弃另一
   * 模式的最近 CSV；无法识别（旧文件名）时保持原有“一并丢弃”的兼容行为。
   */
  function clearCsvFor(mode: SpeedOwner): void {
    const current = lastCsv.value
      ? csvMode(lastCsv.value.file)
      : lastCsvHeader.value
        ? csvMode(lastCsvHeader.value.file)
        : null
    if (current === null || current === mode) {
      lastCsvHeader.value = null
      lastCsv.value = null
    }
  }

  /** 追加一条结果并按该集合上限裁剪最旧记录。 */
  function append<N extends ResultNamespace>(namespace: N, item: ResultTypeMap[N]): void {
    switch (namespace) {
      case 'officialScan':
        officialScan.value.push(item as ScanResult)
        trim(officialScan.value, limits.value.officialScan)
        break
      case 'officialTest':
        officialTest.value.push(item as TestResult)
        trim(officialTest.value, limits.value.officialTest)
        break
      case 'nsb':
        nsb.value.push(item as NSBResult)
        trim(nsb.value, limits.value.nsb)
        break
      case 'compact':
        compact.value.push(item as ScanResult)
        trim(compact.value, limits.value.compact)
        break
      case 'reallink':
        reallink.value.push(item as NSBResult)
        trim(reallink.value, limits.value.reallink)
        break
      case 'officialSpeed':
        officialSpeed.value.push(item as TestResult)
        trim(officialSpeed.value, limits.value.officialSpeed)
        break
      case 'nsbSpeed':
        nsbSpeed.value.push(item as TestResult)
        trim(nsbSpeed.value, limits.value.nsbSpeed)
        break
    }
  }

  /**
   * 路由并追加一条测速结果，返回其归属页面。
   *
   * 优先按 `ip:port` 匹配已有测试行：命中官方测试 → `official`，命中非标结果 →
   * `nsb`；两边同时命中时以 `speedOwner` 优先。都未命中则回退到最近一次发起测速
   * 的页面（无记录时默认 `official`，与 M4d 旧行为兼容）。
   */
  function appendSpeed(speedResult: TestResult): SpeedOwner {
    const owner = resolveSpeedOwner(speedResult.ip, speedResult.port)
    append(owner === 'official' ? 'officialSpeed' : 'nsbSpeed', speedResult)
    return owner
  }

  /** 返回指定归属页面的测速结果集合（只读引用，勿直接修改）。 */
  function speedFor(owner: SpeedOwner): TestResult[] {
    return owner === 'official' ? officialSpeed.value : nsbSpeed.value
  }

  /** 清空指定归属页面的测速结果，不影响另一页。 */
  function clearSpeed(owner: SpeedOwner): void {
    if (owner === 'official') {
      officialSpeed.value = []
    } else {
      nsbSpeed.value = []
    }
  }

  /** 记录最近一次发起测速的归属页面。 */
  function setSpeedOwner(owner: SpeedOwner | null): void {
    speedOwner.value = owner
  }

  /**
   * 依据已有测试行解析测速归属。
   *
   * 同 `ip:port` 时端口优先；仅同 IP 不同端口不视为命中，避免把某一端口的测速
   * 结果误合并到同 IP 的其他端口。`officialTest` 端口为数字、非标端口为字符串，
   * 统一转字符串比较。
   */
  function resolveSpeedOwner(ip: string, port: number): SpeedOwner {
    const key = `${ip}:${port}`
    const inOfficial = officialTest.value.some((row) => `${row.ip}:${row.port}` === key)
    const inNsb = nsb.value.some((row) => `${row.ip}:${String(row.port)}` === key)
    if (inOfficial && inNsb) {
      return speedOwner.value ?? 'official'
    }
    if (inOfficial) {
      return 'official'
    }
    if (inNsb) {
      return 'nsb'
    }
    return speedOwner.value ?? 'official'
  }

  /**
   * 用链路复验保留项整体替换非标结果表（D1=A）。
   *
   * 复验成功后，`reallink` 中的保留项成为新的非标结果，被剔除的项随之消失；
   * 写入后按非标上限裁剪并立即清空 `reallink`，避免下次复验残留上一轮数据。
   * `reallink` 为空时等价于清空非标结果（保留“剔除全部”语义）。
   *
   * 完整性守卫：`expected`（快照 `resultCount`）提供时，先按 `reallink` 集合上限取
   * `Math.min` 得到期望条数——`append` 会按上限裁剪，故结果超过上限时已收条数只会
   * 到达上限而非原始 `expected`；若已收调 `reallink` 条数与之不符（断线漏收
   * result），则**不替换**并返回 false，保留原表，避免用不完整数据整体覆盖。
   *
   * @param expected 后端声称的保留项条数；省略时跳过完整性校验（兼容旧调用）。
   * @returns 是否实际执行了替换。
   */
  function replaceNsbWithReallink(expected?: number): boolean {
    const want =
      expected === undefined ? undefined : Math.min(expected, limits.value.reallink)
    if (want !== undefined && reallink.value.length !== want) {
      return false
    }
    nsb.value = reallink.value.slice()
    trim(nsb.value, limits.value.nsb)
    reallink.value = []
    return true
  }

  /**
   * 用后端「上次结果」整体替换官方扫描/测试结果。
   *
   * 语义：
   * - 扫描/测试集合整体替换（不做增量合并），并按各自上限裁剪；
   * - **清空 `officialSpeed`**：后端 `officialTests` 已合并过测速，旧会话残留测速
   *   再 last-wins 会覆盖后端权威值；
   * - 记录实际扫描方式 `officialScanMode`/`officialTestMode`，保证恢复后导出与本次
   *   实际扫描方式一致。
   *
   * @param payload 官方上次结果；`scanMode`/`testMode` 缺失或为空时置为 null。
   */
  function restoreOfficial(payload: {
    scans: ScanResult[]
    tests: TestResult[]
    scanMode?: string
    testMode?: string
  }): void {
    officialScan.value = payload.scans.slice()
    trim(officialScan.value, limits.value.officialScan)
    officialTest.value = payload.tests.slice()
    trim(officialTest.value, limits.value.officialTest)
    officialSpeed.value = []
    // 精简命中属于官方页的上一次结果，恢复时一并清空，避免新旧结果混在同一页。
    compact.value = []
    // 清空当前会话中属于官方的最近 CSV；若上次结果无 csv，调用方不会再写回，
    // 从而避免结果表已替换却仍展示旧 CSV。
    clearCsvFor('official')
    officialScanMode.value = payload.scanMode ? payload.scanMode : null
    officialTestMode.value = payload.testMode ? payload.testMode : null
  }

  /**
   * 用后端「上次结果」整体替换非标结果。
   *
   * 语义：`nsb` 整体替换并按上限裁剪；**清空 `nsbSpeed` 与 `reallink`**——后端
   * `nsbResults` 已合并测速，旧会话测速/复验残留不应保留，避免再 last-wins 覆盖
   * 或污染下一次复验。
   *
   * @param payload 非标上次结果。
   */
  function restoreNSB(payload: { results: NSBResult[] }): void {
    nsb.value = payload.results.slice()
    trim(nsb.value, limits.value.nsb)
    nsbSpeed.value = []
    reallink.value = []
    // 清空当前会话中属于非标的最近 CSV，避免恢复后仍展示旧 CSV。
    clearCsvFor('nsb')
  }

  /**
   * 清空指定命名空间；省略时清空全部集合与辅助状态。
   *
   * 清空官方（扫描或详细测试）或非标结果时同步重置对应三级排序优先级，对齐 v1
   * “一次排序、换一批结果即失效”的语义，避免旧优先级悄悄作用于新结果。
   */
  function clear(namespace?: ResultNamespace): void {
    if (!namespace) {
      officialScan.value = []
      officialTest.value = []
      nsb.value = []
      compact.value = []
      reallink.value = []
      officialSpeed.value = []
      nsbSpeed.value = []
      speedOwner.value = null
      speedUrl.value = null
      lastRemote.value = null
      lastCsvHeader.value = null
      lastCsv.value = null
      officialScanMode.value = null
      officialTestMode.value = null
      // 全量清空同时丢弃官方/非标的排序优先级。
      officialSortPriorities.value = []
      nsbSortPriorities.value = []
      return
    }
    switch (namespace) {
      case 'officialScan':
        officialScan.value = []
        // 清空扫描结果同时丢弃其实际扫描方式记录，避免导出展示上一轮模式。
        officialScanMode.value = null
        officialSortPriorities.value = []
        clearCsvFor('official')
        break
      case 'officialTest':
        officialTest.value = []
        officialTestMode.value = null
        officialSortPriorities.value = []
        // 开始/清空详细测试不清官方 CSV：避免测试进行中面板与磁盘短暂不一致。
        break
      case 'nsb':
        nsb.value = []
        nsbSortPriorities.value = []
        // 仅当最近 CSV 属于非标（或无法识别）时丢弃，避免误清官方最近 CSV。
        clearCsvFor('nsb')
        break
      case 'compact':
        compact.value = []
        break
      case 'reallink':
        reallink.value = []
        break
      case 'officialSpeed':
        officialSpeed.value = []
        break
      case 'nsbSpeed':
        nsbSpeed.value = []
        break
    }
  }

  /** 调整指定命名空间上限并立即裁剪。 */
  function setLimit(namespace: ResultNamespace, next: number): void {
    limits.value[namespace] = Math.max(1, Math.floor(next))
    const limit = limits.value[namespace]
    switch (namespace) {
      case 'officialScan':
        trim(officialScan.value, limit)
        break
      case 'officialTest':
        trim(officialTest.value, limit)
        break
      case 'nsb':
        trim(nsb.value, limit)
        break
      case 'compact':
        trim(compact.value, limit)
        break
      case 'reallink':
        trim(reallink.value, limit)
        break
      case 'officialSpeed':
        trim(officialSpeed.value, limit)
        break
      case 'nsbSpeed':
        trim(nsbSpeed.value, limit)
        break
    }
  }

  /**
   * 仅清空指定页面结果表的行数据，不改变 CSV 元数据与扫描/精简集合。
   *
   * 用于一键测速全部目标实测失败时的前端清空（后端最近结果与 CSV 保留）：
   * - 官方：清空 `officialTest` 与 `officialSpeed`，保留 `officialScan`、`compact`、
   *   排序优先级、扫描/测试模式记录以及最近 CSV 元数据；
   * - 非标：清空 `nsb`、`nsbSpeed` 与 `reallink` 残留，保留官方集合、排序优先级
   *   以及最近 CSV 元数据。
   *
   * @param owner 测速归属页面。
   */
  function clearResultRows(owner: SpeedOwner): void {
    if (owner === 'official') {
      officialTest.value = []
      officialSpeed.value = []
      return
    }
    nsb.value = []
    nsbSpeed.value = []
    reallink.value = []
  }

  /** 设置官方/非标结果的排序优先级；空数组恢复默认排序。 */
  function setSortPriorities(owner: SpeedOwner, priorities: SortMetric[]): void {
    const next = [...priorities]
    if (owner === 'official') {
      officialSortPriorities.value = next
    } else {
      nsbSortPriorities.value = next
    }
  }

  return {
    officialScan,
    officialTest,
    nsb,
    compact,
    reallink,
    officialSpeed,
    nsbSpeed,
    speedOwner,
    officialSortPriorities,
    nsbSortPriorities,
    limits,
    speedUrl,
    lastRemote,
    lastCsvHeader,
    lastCsv,
    officialScanMode,
    officialTestMode,
    append,
    appendSpeed,
    speedFor,
    clearSpeed,
    setSpeedOwner,
    replaceNsbWithReallink,
    restoreOfficial,
    restoreNSB,
    clear,
    setLimit,
    setSpeedUrl,
    setRemote,
    setCsvHeader,
    setCsv,
    setOfficialScanMode,
    setOfficialTestMode,
    setSortPriorities,
    clearResultRows,
  }
})

/** 超出上限时从头部丢弃最旧元素。 */
function trim<T>(items: T[], limit: number): void {
  const overflow = items.length - limit
  if (overflow > 0) {
    items.splice(0, overflow)
  }
}
