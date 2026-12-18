import { type Ref } from 'vue'
import {
  buildOfficialOverride,
  dcLabel,
  scanCandidates,
  scanIps,
  scanIpsByDC,
  type OfficialForm,
  type OfficialFormValid,
} from '../lib/official'
import type { ScanResult } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'
import { useResultsStore } from '../stores/results'
import { useToast } from './useToast'
import type { OfficialAction } from './useOfficialPending'
import type { OfficialSend } from './useOfficialSend'

/** 官方页扫描/测试/停止动作依赖。 */
export interface OfficialActionsOptions {
  form: Ref<OfficialForm>
  scanResults: Ref<ScanResult[]>
  selectedIps: Ref<string[]>
  pending: Ref<OfficialAction | null>
  canStart: Ref<boolean>
  canTest: Ref<boolean>
  canCompact: Ref<boolean>
  canStop: Ref<boolean>
  validate: () => OfficialFormValid | null
  begin: (action: OfficialAction) => void
  settle: () => void
  dismissProgress: () => void
  send: OfficialSend
  /** 动作前地区/代理守卫；省略时直接放行。 */
  guard?: (proceed: () => void, cancel?: () => void) => void
}

/** 官方页扫描/测试/停止动作。 */
export interface OfficialActionsApi {
  startScan: () => void
  testAll: () => void
  testSelected: () => void
  testDC: (dc: string) => void
  compactAddress: () => void
  stopTask: () => void
  clearAll: () => void
}

/** 官方页动作共享上下文（单次组合式调用内创建，不跨实例共享）。 */
interface OfficialActionsContext {
  options: OfficialActionsOptions
  results: ReturnType<typeof useResultsStore>
  progress: ReturnType<typeof useProgressStore>
  toast: ReturnType<typeof useToast>
  guard: (proceed: () => void, cancel?: () => void) => void
}

/** 清空官方三类结果、进度保留状态与勾选；开始扫描前也复用它静默清理。 */
function clearOfficialResults(ctx: OfficialActionsContext): void {
  const { results, progress, options } = ctx
  results.clear('officialScan')
  results.clear('officialTest')
  results.clearSpeed('official')
  progress.resetOfficial()
  options.selectedIps.value = []
  options.dismissProgress()
}

/** 开始官方扫描：校验→发送→成功后清空旧结果。 */
function startOfficialScan(ctx: OfficialActionsContext): void {
  const { options, results, toast, guard } = ctx
  if (!options.canStart.value) {
    return
  }
  const value = options.validate()
  if (!value) {
    return
  }
  guard(() => {
    options.begin('start')
    if (!options.send('official/start', { config: buildOfficialOverride(value) })) {
      options.settle()
      return
    }
    clearOfficialResults(ctx)
    results.setOfficialScanMode(value.scanMode)
    toast.success('已开始官方扫描')
  })
}

/** 发送官方测试负载；成功后清空旧测试/测速并写入测试模式与提示。 */
function dispatchOfficialTest(
  ctx: OfficialActionsContext,
  ips: string[],
  value: OfficialFormValid,
  successMessage: string,
): void {
  const { options, results, progress, toast } = ctx
  options.begin('test')
  if (
    !options.send('official/test', {
      ips,
      candidates: scanCandidates(options.scanResults.value, ips),
      config: buildOfficialOverride(value),
    })
  ) {
    options.settle()
    return
  }
  results.clear('officialTest')
  results.clearSpeed('official')
  results.setOfficialTestMode(value.scanMode)
  // 新测试任务开始后清除此前测速结束清空提示（保留扫描基准）。
  progress.clearSpeedFailure('official')
  toast.success(successMessage)
}

/** 详细测试：all=扫描 IP 去重，selected=勾选 IP。 */
function runOfficialTest(ctx: OfficialActionsContext, scope: 'all' | 'selected'): void {
  const { options, toast, guard } = ctx
  if (!options.canTest.value) {
    return
  }
  const ips = scope === 'all' ? scanIps(options.scanResults.value) : [...options.selectedIps.value]
  if (ips.length === 0) {
    toast.info(scope === 'all' ? '暂无可测试的扫描结果' : '请先选择要测试的 IP')
    return
  }
  const value = options.validate()
  if (!value) {
    return
  }
  guard(() => dispatchOfficialTest(ctx, ips, value, `已开始测试 ${ips.length} 个 IP`))
}

/** 测试单个数据中心：只发送该 DC 唯一 IP，并显式覆盖 official.dc=''。 */
function testOfficialDC(ctx: OfficialActionsContext, dc: string): void {
  const { options, toast, guard } = ctx
  if (!options.canTest.value) {
    return
  }
  const ips = scanIpsByDC(options.scanResults.value, dc)
  if (ips.length === 0) {
    toast.info('该数据中心暂无可测试的扫描结果')
    return
  }
  const value = options.validate()
  if (!value) {
    return
  }
  guard(() =>
    dispatchOfficialTest(
      ctx,
      ips,
      value,
      `已开始测试数据中心 ${dcLabel(dc)} 的 ${ips.length} 个 IP`,
    ),
  )
}

/** 停止当前任务；依赖 task/ended 或超时复位 pending。 */
function stopOfficialTask(ctx: OfficialActionsContext): void {
  const { options, toast } = ctx
  if (!options.canStop.value || options.pending.value) {
    return
  }
  options.begin('stop')
  if (!options.send('task/stop', {})) {
    options.settle()
    return
  }
  toast.info('已发送停止请求')
}

/**
 * 触发 IPv4 地址库精简（compact/start）。
 *
 * 无表单参数，仅发送空负载；同步置位 pending 防连点，发送失败立即复位。发送
 * 成功后清空旧的精简命中，等待后端 compact/hit 重建列表。
 */
function compactOfficialAddress(ctx: OfficialActionsContext): void {
  const { options, results, toast, guard } = ctx
  if (!options.canCompact.value) {
    return
  }
  guard(() => {
    options.begin('compact')
    if (!options.send('compact/start')) {
      options.settle()
      return
    }
    results.clear('compact')
    toast.success('已开始精简地址库')
  })
}

/** 清空官方结果、地址库精简命中与勾选。 */
function clearAllOfficialResults(ctx: OfficialActionsContext): void {
  clearOfficialResults(ctx)
  ctx.results.clear('compact')
  // 官方清空文案统一由此处的中性“已清空结果”负责，clearResults 不再单独提示。
  ctx.toast.info('已清空结果')
}

/**
 * 官方页任务动作。
 *
 * 所有上行均先校验参数（start/test）、同步置位 pending 再发送；发送失败立即
 * 复位 pending。地址库精简无表单参数，仅受连接/任务/pending 约束。清空处理官方
 * 三类结果与地址库精简命中，并本地隐藏旧进度。
 */
export function useOfficialActions(options: OfficialActionsOptions): OfficialActionsApi {
  const results = useResultsStore()
  const progress = useProgressStore()
  const toast = useToast()
  const guard = options.guard ?? ((proceed: () => void) => proceed())
  const ctx: OfficialActionsContext = { options, results, progress, toast, guard }

  return {
    startScan: () => startOfficialScan(ctx),
    testAll: () => runOfficialTest(ctx, 'all'),
    testSelected: () => runOfficialTest(ctx, 'selected'),
    testDC: (dc) => testOfficialDC(ctx, dc),
    compactAddress: () => compactOfficialAddress(ctx),
    stopTask: () => stopOfficialTask(ctx),
    clearAll: () => clearAllOfficialResults(ctx),
  }
}
