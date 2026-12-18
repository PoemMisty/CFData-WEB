import { ref } from 'vue'
import { defineStore } from 'pinia'
import {
  buildNsbScanBaseline,
  buildOfficialScanBaseline,
  restoredOfficialTestCount,
} from '../lib/progress'
import type {
  NSBResult,
  ScanResult,
  TaskSnapshot,
  TestResult,
} from '../lib/ws/protocol'
import type { SpeedOwner } from './results'

/**
 * 进度展示 store：保留扫描基准并叠加后续任务统计，同时记录测速结束清空提示。
 *
 * 状态保存在 Pinia 内存中（离页再进仍保留，刷新/重载清空）；由动作层在开始
 * 新扫描、清空结果等时机显式 reset，避免不同页面相互清空。所有快照写入均为
 * 浅拷贝，确保后续 store 更新不会反向修改已保留的历史快照。
 */
export const useProgressStore = defineStore('progress', () => {
  /** 官方最近一次扫描基准（仅官方扫描快照）。 */
  const officialScan = ref<TaskSnapshot | null>(null)
  /** 官方最近一次详细测试的 testCount；null 表示尚未测试。 */
  const officialTestCount = ref<number | null>(null)
  /** 官方最近一次测速快照（用于叠加测速统计）。 */
  const officialSpeed = ref<TaskSnapshot | null>(null)
  /** 非标最近一次扫描基准。 */
  const nsbScan = ref<TaskSnapshot | null>(null)
  /** 非标最近一次测速快照。 */
  const nsbSpeed = ref<TaskSnapshot | null>(null)
  /** 非标最近一次链路复验快照（供运行期独立卡片；结束后由任务状态决定隐藏）。 */
  const nsbReallink = ref<TaskSnapshot | null>(null)
  /**
   * 最近一次链路复验的保留项是否实际替换生效（完整性守卫通过且成功替换）。
   *
   * 复验卡片仅在运行期展示（此时保留/剔除均显示 `—`）；该标记供实时结束处理器与
   * 组件在终态快照下仍能区分成功替换与守卫失败（未应用/保留原表），避免误报成功。
   */
  const nsbReallinkApplied = ref(false)
  /**
   * 两个页面最近一次一键测速全部目标实测失败导致前端结果清空的状态。
   *
   * 与结果表清空分离保存：结果表可被用户手动恢复/清空，提示条也随恢复、新任务
   * 或清空结果显式清除。
   */
  const speedCleared = ref<Record<SpeedOwner, boolean>>({
    official: false,
    nsb: false,
  })

  /**
   * 记录官方扫描快照，作为后续测试/测速叠加基准。
   *
   * `startedAt` 变化表示新一轮扫描：同步丢弃上一轮详细测试与测速叠加，防止旧
   * 统计串入新扫描。
   */
  function recordOfficialScan(snapshot: TaskSnapshot): void {
    if (officialScan.value && officialScan.value.startedAt !== snapshot.startedAt) {
      officialTestCount.value = null
      officialSpeed.value = null
    }
    officialScan.value = { ...snapshot }
  }

  /** 记录官方详细测试的最新 testCount（扫描基准单独保留，不被 0 值覆盖）。 */
  function recordOfficialTest(snapshot: TaskSnapshot): void {
    officialTestCount.value = snapshot.testCount
  }

  /** 记录官方测速快照，供详情测试/后续展示叠加测速统计。 */
  function recordOfficialSpeed(snapshot: TaskSnapshot): void {
    officialSpeed.value = { ...snapshot }
  }

  /** 记录非标扫描基准；新一轮扫描（startedAt 变化）清空旧测速/复验叠加。 */
  function recordNsbScan(snapshot: TaskSnapshot): void {
    if (nsbScan.value && nsbScan.value.startedAt !== snapshot.startedAt) {
      nsbSpeed.value = null
      nsbReallink.value = null
      nsbReallinkApplied.value = false
    }
    nsbScan.value = { ...snapshot }
  }

  /** 记录非标测速快照。 */
  function recordNsbSpeed(snapshot: TaskSnapshot): void {
    nsbSpeed.value = { ...snapshot }
  }

  /**
   * 记录链路复验快照，供复验运行期独立卡片使用。
   *
   * 视图仅在任务仍处于运行中的 reallink 时显示卡片，成功/失败/停止结束即隐藏并
   * 恢复主线；新一轮复验（startedAt 变化）先清空上一轮“已应用”标记，避免旧成功
   * 状态串入新复验的运行/守卫失败阶段。
   */
  function recordNsbReallink(snapshot: TaskSnapshot): void {
    if (!nsbReallink.value || nsbReallink.value.startedAt !== snapshot.startedAt) {
      nsbReallinkApplied.value = false
    }
    nsbReallink.value = { ...snapshot }
  }

  /** 记录最近一次链路复验是否实际替换生效（由实时结束处理器按守卫结果写入）。 */
  function setNsbReallinkApplied(applied: boolean): void {
    nsbReallinkApplied.value = applied
  }

  /** 重置官方页全部进度保留状态与测速清空提示。 */
  function resetOfficial(): void {
    officialScan.value = null
    officialTestCount.value = null
    officialSpeed.value = null
    speedCleared.value.official = false
  }

  /** 重置非标页全部进度保留状态（含复验卡片）与测速清空提示。 */
  function resetNsb(): void {
    nsbScan.value = null
    nsbSpeed.value = null
    nsbReallink.value = null
    nsbReallinkApplied.value = false
    speedCleared.value.nsb = false
  }

  /** 仅重置链路复验卡片（开始新一轮复验时调用，不影响扫描/测速基准）。 */
  function resetNsbReallink(): void {
    nsbReallink.value = null
    nsbReallinkApplied.value = false
  }

  /**
   * 恢复官方上次结果后重建本页进度基准并清除旧叠加/失败提示。
   *
   * 丢弃旧详细测试/测速叠加，再按恢复的扫描/测试行建立非零基线；不触碰非标页
   * 保留状态。
   *
   * @param scans 已恢复的官方扫描行。
   * @param tests 已恢复的官方详细测试行。
   */
  function restoreOfficialProgress(scans: ScanResult[], tests: TestResult[]): void {
    officialScan.value = buildOfficialScanBaseline(scans)
    officialTestCount.value = restoredOfficialTestCount(tests)
    officialSpeed.value = null
    speedCleared.value.official = false
  }

  /**
   * 恢复非标上次结果后重建本页进度基准并清除旧叠加/复验卡片/失败提示。
   *
   * 丢弃旧测速与复验（含已应用标记），再按恢复的非标行建立扫描基线；不触碰官方页。
   *
   * @param results 已恢复的非标结果行。
   */
  function restoreNsbProgress(results: NSBResult[]): void {
    nsbScan.value = buildNsbScanBaseline(results)
    nsbSpeed.value = null
    nsbReallink.value = null
    nsbReallinkApplied.value = false
    speedCleared.value.nsb = false
  }

  /** 标记指定页面的一键测速结束全部失败后的清空状态。 */
  function markSpeedFailure(owner: SpeedOwner): void {
    speedCleared.value[owner] = true
  }

  /** 清除指定页面的测速结束清空提示（恢复、开始新任务、清空结果或手动关闭）。 */
  function clearSpeedFailure(owner: SpeedOwner): void {
    speedCleared.value[owner] = false
  }

  return {
    officialScan,
    officialTestCount,
    officialSpeed,
    nsbScan,
    nsbSpeed,
    nsbReallink,
    nsbReallinkApplied,
    speedCleared,
    recordOfficialScan,
    recordOfficialTest,
    recordOfficialSpeed,
    recordNsbScan,
    recordNsbSpeed,
    recordNsbReallink,
    setNsbReallinkApplied,
    resetOfficial,
    resetNsb,
    resetNsbReallink,
    restoreOfficialProgress,
    restoreNsbProgress,
    markSpeedFailure,
    clearSpeedFailure,
  }
})
