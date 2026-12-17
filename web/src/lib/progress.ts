import { redactProxyUserinfo } from './proxy'
import type {
  NSBResult,
  ScanResult,
  TaskEndedPayload,
  TaskSnapshot,
  TestResult,
} from './ws/protocol'

/**
 * 官方详细测试任务标签。
 *
 * 与后端 `internal/transport/ws/official_handlers.go` 的 `officialTestLabel`
 * 保持一致；用于区分官方扫描与详细测试快照，避免详细测试覆盖扫描基准。
 */
export const OFFICIAL_TEST_LABEL = '官方详细测试'

/** 测速失败/无合格结果并清空前端结果后的结果区持久提示文案。 */
export const SPEED_CLEARED_BANNER_TEXT =
  '最近一次测速失败或无合格结果，当前前端结果已清空，可使用“上次结果”恢复'

/** 测速失败/无合格结果并清空前端结果后的 toast 文案。 */
export const SPEED_CLEARED_TOAST_TEXT =
  '测速失败或无合格结果，已清空前端结果，可使用“上次结果”恢复'

/** 测速触发连续 429 速率限制时展示的 V1 同款提示文案。 */
export const SPEED_RATE_LIMITED_TEXT =
  '检测到触发速率限制，请稍后重试或更换网络环境'

/**
 * 构造测速异常结束（panic 等非 complete/stopped）并清空前端结果后的 toast 文案。
 *
 * 与失败完成提示一致附带“前端结果已清空、可用上次结果恢复”指引，同时保留
 * 脱敏后的错误原因，避免代理 userinfo 等凭据经由 toast 泄露。无错误文本时使用
 * 固定中性文案。
 *
 * @param error 后端结束负载中的错误文本（可选，可能含敏感 userinfo）。
 * @returns 可直接展示给用户的完整异常提示。
 */
export function speedAbnormalClearedToast(error?: string): string {
  const reason = error ? redactProxyUserinfo(error) : ''
  return reason
    ? `任务异常：${reason}；前端结果已清空，可使用“上次结果”恢复`
    : '任务异常结束；前端结果已清空，可使用“上次结果”恢复'
}

/** 恢复基准与真实任务使用不同 `startedAt`，便于新任务清掉旧叠加。 */
const RESTORED_BASELINE_MARK = 'restored-last-result'

/** 统计结果行中非空数据中心数量（去空白并忽略大小写重复）。 */
function countDistinctDcs(values: Array<string | undefined>): number {
  const dcs = new Set<string>()
  for (const value of values) {
    const normalized = value?.trim().toUpperCase()
    if (normalized) {
      dcs.add(normalized)
    }
  }
  return dcs.size
}

/** 官方页进度叠加所需的保留统计。 */
export interface OfficialProgressRetention {
  /** 最近一次官方扫描基准快照；null 表示本次会话尚未扫描。 */
  scan: TaskSnapshot | null
  /** 最近一次官方详细测试的 `testCount`；null 表示尚未测试。 */
  testCount: number | null
  /** 最近一次官方测速快照；null 表示尚未测速。 */
  speed: TaskSnapshot | null
}

/** 非标页主线进度叠加所需的保留统计。 */
export interface NsbProgressRetention {
  /** 最近一次非标扫描基准快照；null 表示本次会话尚未扫描。 */
  scan: TaskSnapshot | null
  /** 最近一次非标测速快照；null 表示尚未测速。 */
  speed: TaskSnapshot | null
}

/**
 * 判断测速结束事件是否属于失败/异常或无合格结果，需要清空对应前端结果表。
 *
 * 语义：
 * - `stopped`：用户主动停止，不清空也不显示失败提示；
 * - 其余非 `complete`（如 `panic`）：按异常处理，需要清空；
 * - `complete` 且 `phase='测速失败'`，或完成但 `speedQualified=0`：需要清空。
 *
 * @param payload 测速任务结束负载。
 * @returns true 表示应清空对应页面前端结果并展示失败提示。
 */
export function speedEndedWithoutUsableResults(payload: TaskEndedPayload): boolean {
  if (payload.outcome === 'stopped') {
    return false
  }
  if (payload.outcome !== 'complete') {
    return true
  }
  if (payload.snapshot.phase === '测速失败') {
    return true
  }
  return Number(payload.snapshot.speedQualified ?? 0) === 0
}

/**
 * 用保留的扫描基准覆盖目标快照中的扫描字段。
 *
 * 后端测速/详细测试快照的扫描计数为 0 或测试计数，不能覆盖已完成的扫描基准；
 * 未扫描过（`scan=null`）时保持目标快照原值，避免凭空伪造扫描数据。
 */
function applyScanBaseline(target: TaskSnapshot, scan: TaskSnapshot | null): void {
  if (!scan) {
    return
  }
  target.scanTotal = scan.scanTotal
  target.scanSuccess = scan.scanSuccess
  target.scanFailed = scan.scanFailed
  target.resultCount = scan.resultCount
  target.dcCount = scan.dcCount
  if (scan.dcInfo) {
    target.dcInfo = scan.dcInfo
  } else {
    delete target.dcInfo
  }
}

/** 将最近一次测速统计叠加到目标快照（仅统计字段，不覆盖当前任务进度）。 */
function applySpeedStats(target: TaskSnapshot, speed: TaskSnapshot): void {
  target.speedCount = speed.speedCount
  target.speedTotal = speed.speedTotal
  target.speedSuccess = speed.speedSuccess
  target.speedFailed = speed.speedFailed
  target.speedQualified = speed.speedQualified
}

/**
 * 合成官方页进度展示快照。
 *
 * - 官方扫描：保留当前扫描字段，并叠加已保留的测试/测速统计；
 * - 官方详细测试：扫描字段来自扫描基准，`testCount` 取当前测试快照，叠加最近测速；
 * - 测速：进度字段取当前测速快照，扫描字段来自扫描基准，`testCount` 保留最近测试值；
 * - compact：原样返回，由精简卡片独立展示。
 *
 * @param current 当前任务快照。
 * @param retention 本页保留的扫描/测试/测速统计。
 * @returns 用于进度卡片展示的合成快照（不修改入参）。
 */
export function mergeOfficialProgress(
  current: TaskSnapshot,
  retention: OfficialProgressRetention,
): TaskSnapshot {
  if (current.mode === 'compact') {
    return current
  }
  const merged: TaskSnapshot = { ...current }
  if (current.mode === 'speed') {
    applyScanBaseline(merged, retention.scan)
    merged.testCount = retention.testCount ?? current.testCount
    return merged
  }
  if (current.mode === 'official' && current.label === OFFICIAL_TEST_LABEL) {
    applyScanBaseline(merged, retention.scan)
    merged.testCount = current.testCount
    if (retention.speed) {
      applySpeedStats(merged, retention.speed)
    }
    return merged
  }
  if (retention.testCount !== null) {
    merged.testCount = retention.testCount
  }
  if (retention.speed) {
    applySpeedStats(merged, retention.speed)
  }
  return merged
}

/**
 * 合成非标页主线进度展示快照（扫描/测速共用一张卡片）。
 *
 * 非标扫描以当前扫描字段为基准并叠加已保留测速统计；测速以当前测速进度为准并
 * 恢复扫描基准（避免测速快照的 0 值把扫描统计覆盖成 0/0）。
 *
 * @param current 当前任务快照。
 * @param retention 本页保留的扫描/测速统计。
 * @returns 展示用合成快照（不修改入参）。
 */
export function mergeNsbProgress(
  current: TaskSnapshot,
  retention: NsbProgressRetention,
): TaskSnapshot {
  if (current.mode !== 'nsb' && current.mode !== 'speed') {
    return current
  }
  const merged: TaskSnapshot = { ...current }
  if (current.mode === 'speed') {
    applyScanBaseline(merged, retention.scan)
    return merged
  }
  if (retention.speed) {
    applySpeedStats(merged, retention.speed)
  }
  return merged
}

/**
 * 由“上次结果”恢复的官方扫描行重建进度扫描基准。
 *
 * 恢复后没有后端任务快照可复用：用恢复行数合成已完成扫描快照，扫描总数/成功数/
 * 结果数均取行数、失败数 0、数据中心数取非空去重 DC，保证随后测速/详细测试进度
 * 卡片的扫描基准非零且不残留旧会话数据。无扫描行时返回 null（不伪造 0 基准）。
 *
 * @param scans 已恢复的官方扫描结果行。
 * @returns 合成扫描快照或 null。
 */
export function buildOfficialScanBaseline(scans: ScanResult[]): TaskSnapshot | null {
  if (scans.length === 0) {
    return null
  }
  return {
    label: '官方优选扫描',
    mode: 'official',
    phase: '扫描完成',
    message: '',
    current: scans.length,
    total: scans.length,
    percent: 100,
    resultCount: scans.length,
    speedCount: 0,
    scanTotal: scans.length,
    scanSuccess: scans.length,
    scanFailed: 0,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: countDistinctDcs(scans.map((item) => item.dc)),
    running: false,
    startedAt: RESTORED_BASELINE_MARK,
    updatedAt: RESTORED_BASELINE_MARK,
  }
}

/**
 * 由“上次结果”恢复的官方详细测试行重建测试基线计数。
 *
 * @param tests 已恢复的官方详细测试行。
 * @returns 有测试行时返回行数；无测试行返回 null 以清除旧测试叠加。
 */
export function restoredOfficialTestCount(tests: TestResult[]): number | null {
  return tests.length > 0 ? tests.length : null
}

/**
 * 由“上次结果”恢复的非标结果行重建进度扫描基准。
 *
 * 非标结果行同时承载扫描与测速展示，恢复后清空独立测速叠加；这里以恢复行数合成
 * 已完成扫描快照（扫描总数/成功数/结果数均取行数，数据中心数取非空去重 DC），
 * 使随后测速进度的主线卡片保留非零扫描基准。无结果行时返回 null。
 *
 * @param results 已恢复的非标结果行。
 * @returns 合成扫描快照或 null。
 */
export function buildNsbScanBaseline(results: NSBResult[]): TaskSnapshot | null {
  if (results.length === 0) {
    return null
  }
  return {
    label: '非标优选扫描',
    mode: 'nsb',
    phase: '扫描完成',
    message: '',
    current: results.length,
    total: results.length,
    percent: 100,
    resultCount: results.length,
    speedCount: 0,
    scanTotal: results.length,
    scanSuccess: results.length,
    scanFailed: 0,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: countDistinctDcs(results.map((item) => item.dc)),
    running: false,
    startedAt: RESTORED_BASELINE_MARK,
    updatedAt: RESTORED_BASELINE_MARK,
  }
}

/**
 * 在链路复验结束后恢复非标主线卡片。
 *
 * 复验运行期间主线卡片隐藏、只显示独立复验卡片；结束（成功/失败/停止/异常）后
 * 按保留的最近扫描/测速基准恢复主线展示。从未扫描/测速时返回 null，避免凭空渲染
 * 全 0 的占位卡片。
 *
 * @param retention 本页保留的扫描/测速统计。
 * @returns 主线展示快照或 null。
 */
export function buildRetainedNsbProgress(
  retention: NsbProgressRetention,
): TaskSnapshot | null {
  const source = retention.speed ?? retention.scan
  if (!source) {
    return null
  }
  return mergeNsbProgress(source, retention)
}
