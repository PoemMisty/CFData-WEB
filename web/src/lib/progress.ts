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

/** 一键测速全部失败并清空前端结果后的结果区持久提示文案。 */
export const SPEED_CLEARED_BANNER_TEXT =
  '最近一次一键测速全部失败，当前前端结果已清空，可使用“上次结果”恢复'

/** 一键测速全部失败并清空前端结果后的 toast 文案。 */
export const SPEED_CLEARED_TOAST_TEXT =
  '一键测速全部失败，已清空前端结果，可使用“上次结果”恢复'

/** 测速触发连续 429 速率限制时展示的 V1 同款提示文案。 */
export const SPEED_RATE_LIMITED_TEXT =
  '检测到触发速率限制，请稍后重试或更换网络环境'

/** 测速异常结束（panic 等非 complete）时的固定兜底提示。 */
export const SPEED_ABNORMAL_FALLBACK_TEXT = '任务异常结束'

/**
 * 构造测速异常结束（panic 等非 complete）的普通异常 toast 文案。
 *
 * 仅保留脱敏后的错误原因（避免代理 userinfo 等凭据经由 toast 泄露），不再附带
 * “结果已清空”指引——异常结束不会清空前端结果。无错误文本时使用固定中性文案。
 *
 * @param error 后端结束负载中的错误文本（可选，可能含敏感 userinfo）。
 * @returns 可直接展示给用户的异常提示。
 */
export function speedAbnormalToast(error?: string): string {
  const reason = error ? redactProxyUserinfo(error) : ''
  return reason ? `任务异常：${reason}` : SPEED_ABNORMAL_FALLBACK_TEXT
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
 * 汇总测速结束与进行中进度展示共用的归属判定输入所需的最小快照形状。
 *
 * 仅依赖 `params`（用于读取后端写入的 `section`），便于纯函数在测试与各页面
 * 组合式函数之间复用，不引入 Pinia store 依赖。
 */
export type SpeedOwnerSnapshot = Pick<TaskSnapshot, 'params'>

/**
 * 解析测速任务归属页面（结束事件与进行中进度展示共用）。
 *
 * 归属优先级固定为：快照 `params.section` 为合法值 `'official'`/`'nsb'` 时优先
 * 采用 → 缺失或非法时回退 `results.speedOwner` → 仍为 `null`/非法时默认
 * `'official'`。结束后清空结果与进行中展示/记录必须共用本函数，避免跨页面测速
 * 或 `speedOwner=null` 时两边归属不一致（如进度显示在官方页、结束却清除非标）。
 *
 * @param snapshot 任务快照（可空；仅读取 `params.section`）。
 * @param speedOwner 当前结果 store 记录的测速发起归属（可为 `null`）。
 * @returns 规范化的归属页面 `'official'` 或 `'nsb'`。
 */
export function resolveSpeedOwner(
  snapshot: SpeedOwnerSnapshot | null | undefined,
  speedOwner: 'official' | 'nsb' | null | undefined,
): 'official' | 'nsb' {
  const section = snapshot?.params?.section
  if (section === 'official' || section === 'nsb') {
    return section
  }
  return speedOwner === 'nsb' ? 'nsb' : 'official'
}

/**
 * 判断测速结束是否需要清空对应前端结果表（仅一键测速全部目标实测失败）。
 *
 * 语义：
 * - 仅 `snapshot.params.kind === 'all'`（一键测速）参与判定；单点/继续/数据中心
 *   以及缺失 kind 的结束事件一律不清空；
 * - 必须 `outcome === 'complete'`、非限流、`phase !== '测速失败'`；异常/限流/停止
 *   与任务级失败均不清空；
 * - 条件：`speedTotal > 0`、`speedSuccess === 0`、`speedFailed >= speedTotal`；
 *   任何成功（含未达阈值）或存在未测项均不清空，不再使用 `speedQualified`。
 *
 * @param payload 测速任务结束负载。
 * @returns true 表示应清空对应页面前端结果并展示全失败提示。
 */
export function speedAllFailedShouldClear(payload: TaskEndedPayload): boolean {
  const snapshot = payload.snapshot
  if (String(snapshot.params?.kind ?? '') !== 'all') {
    return false
  }
  if (payload.outcome !== 'complete') {
    return false
  }
  if (payload.rateLimited === true) {
    return false
  }
  if (snapshot.phase === '测速失败') {
    return false
  }
  const total = Number(snapshot.speedTotal ?? 0)
  const success = Number(snapshot.speedSuccess ?? 0)
  const failed = Number(snapshot.speedFailed ?? 0)
  return total > 0 && success === 0 && failed >= total
}

/**
 * 判断测速完成是否应展示错误 toast（含一键全失败与普通全失败，但不必然清空）。
 *
 * 条件与清空判定一致但放宽为“已测目标全部失败”：`speedTotal > 0`、
 * `speedSuccess === 0`、`speedFailed > 0`；由调用方结合清空判定决定是否清空。
 *
 * @param payload 测速任务结束负载。
 * @returns true 表示应展示错误 toast。
 */
export function speedEndedAllTestedFailed(payload: TaskEndedPayload): boolean {
  const snapshot = payload.snapshot
  const total = Number(snapshot.speedTotal ?? 0)
  const success = Number(snapshot.speedSuccess ?? 0)
  const failed = Number(snapshot.speedFailed ?? 0)
  return total > 0 && success === 0 && failed > 0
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
