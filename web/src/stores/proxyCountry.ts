import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type { WsClient } from '../lib/ws/client'
import type { ProxyCountryPayload } from '../lib/ws/protocol'

/** 告警弹窗「强制继续」的倒计时秒数（v1 为 5 秒）。 */
export const PROXY_WARNING_COUNTDOWN_SECONDS = 5

/** 前端等待 system/proxy_country 回包的上限；超时按检测失败处理。 */
export const PROXY_COUNTRY_TIMEOUT_MS = 8000

/** 一次动作的守卫回调：`proceed` 放行，`cancel` 在用户停止/断线时复位本地状态。 */
export type ProxyGuardProceed = () => void
/** 取消回调；用于复位调用方在等待期间先行置位的 pending/loading。 */
export type ProxyGuardCancel = () => void

/**
 * 地区/代理检测 store：缓存检测结果并协调告警弹窗。
 *
 * 职责：
 * - 消费服务端连接后主动下发的 `system/proxy_country`（id 为空）；
 * - 在任务/测速/精简等动作前调用 `guard`，按需请求检测并决定是否放行；
 * - 告警时打开弹窗，倒计时结束后仅放行一次；停止/关闭取消本次动作。
 *
 * 不持有 WsClient：客户端由调用方（composable）传入，便于测试注入假客户端。
 * 不创建模块级状态；倒计时、在途检测与待放行/取消回调均为 store 实例内部状态。
 */
export const useProxyCountryStore = defineStore('proxyCountry', () => {
  const last = ref<ProxyCountryPayload | null>(null)
  const modalOpen = ref(false)
  const country = ref('')
  /** 是否因检测失败（8s 无响应/请求失败）而告警。 */
  const failed = ref(false)
  const secondsLeft = ref(0)
  const forceEnabled = computed(() => modalOpen.value && secondsLeft.value <= 0)

  let timer: ReturnType<typeof setInterval> | null = null
  let pendingProceed: ProxyGuardProceed | null = null
  let pendingCancel: ProxyGuardCancel | null = null
  /** 是否有一次检测请求在途；用于忽略重复点击触发的并发检测。 */
  let checking = false
  /**
   * 当前守卫的令牌；每次发起检测递增，`cancel` 或新守卫会使其失效。
   *
   * 用于避免页面卸载/断线取消后，仍在途的请求回包再触发 proceed/openWarning。
   */
  let guardToken = 0

  /** 清理倒计时计时器。 */
  function clearTimer(): void {
    if (timer) {
      clearInterval(timer)
      timer = null
    }
  }

  /** 启动 5 秒倒计时；归零后启用「强制继续」。 */
  function startCountdown(): void {
    clearTimer()
    secondsLeft.value = PROXY_WARNING_COUNTDOWN_SECONDS
    timer = setInterval(() => {
      if (secondsLeft.value > 0) {
        secondsLeft.value -= 1
      }
      if (secondsLeft.value <= 0) {
        clearTimer()
      }
    }, 1000)
  }

  /**
   * 缓存连接后主动下发（空 `id`）的检测结果。
   *
   * 仅用于缓存/后续展示，不在连接建立时主动弹窗：v2 的拦截以动作前 `guard` 的
   * 实时请求为准（避免 `runtime.skipGeo` 变更后沿用旧结论，也不在连接建立时打断
   * 用户）。动作请求的回包同样经此写入 `last`。
   */
  function applyResult(payload: ProxyCountryPayload): void {
    last.value = payload
  }

  /**
   * 复位弹窗状态并丢弃待放行/取消回调，但**不调用**取消回调。
   *
   * 供「强制继续」在放行前复位使用；用户取消路径见 `cancel`。
   */
  function reset(): void {
    clearTimer()
    modalOpen.value = false
    secondsLeft.value = 0
    failed.value = false
    pendingProceed = null
    pendingCancel = null
  }

  /** 打开告警弹窗并登记本次待放行/取消回调；已有弹窗时忽略新请求。 */
  function openWarning(
    payload: ProxyCountryPayload,
    detectionFailed: boolean,
    proceed: ProxyGuardProceed,
    cancel?: ProxyGuardCancel,
  ): void {
    if (modalOpen.value) {
      return
    }
    pendingProceed = proceed
    pendingCancel = cancel ?? null
    country.value = payload.cfCountry ?? ''
    failed.value = detectionFailed
    modalOpen.value = true
    startCountdown()
  }

  /**
   * 用户点击「强制继续」：倒计时结束前无效；届时仅放行本次动作。
   *
   * 放行后立即清空回调，下一次动作仍需重新检测，符合 v1「仅本次放行」。
   * 此处不复位调用方的 pending：proceed 内部会正常发送并沿用调用方先前置位的
   * pending，收到任务事件后再由调用方 settle。
   */
  function confirmForce(): void {
    if (!modalOpen.value || secondsLeft.value > 0 || !pendingProceed) {
      return
    }
    const proceed = pendingProceed
    reset()
    proceed()
  }

  /** 用户点击「停止」或关闭弹窗：丢弃待放行动作并调用取消回调复位调用方状态。 */
  function cancel(): void {
    // 使在途检测回包失效，避免取消后仍触发 proceed/openWarning。
    guardToken++
    const cancel = pendingCancel
    reset()
    if (cancel) {
      cancel()
    }
  }

  /**
   * 动作前守卫：检测通过才执行 proceed，告警/失败时挂起等待用户决定。
   *
   * - 无客户端或连接未就绪时放行，交由动作自身的连接校验拦截；
   * - 每次动作都重新请求 `system/proxy_country`（8s 超时），不缓存“永久放行”，
   *   避免 `runtime.skipGeo` 变更后沿用旧结论；服务端在 skipGeo 时回 SKIPPED；
   * - 已有检测在途或告警弹窗打开时忽略新的守卫，避免并发检测与覆盖待放行回调；
   * - 取消/断线时使在途回包失效；若调用方在等待期间已置位状态，可经 `cancel`
   *   回调复位（本仓库动作把 pending 置位放在 proceed 内，通常无需 cancel）。
   */
  function guard(client: WsClient | null, proceed: ProxyGuardProceed, cancel?: ProxyGuardCancel): void {
    if (!client || client.status !== 'open') {
      proceed()
      return
    }
    if (checking || modalOpen.value) {
      return
    }
    checking = true
    const token = ++guardToken
    client
      .request<ProxyCountryPayload>('system/proxy_country', undefined, {
        timeoutMs: PROXY_COUNTRY_TIMEOUT_MS,
      })
      .then((payload) => {
        // 已被取消（断线/离开页面）或被更新的守卫取代：忽略本次回包。
        if (token !== guardToken) {
          return
        }
        if (!payload || typeof payload.proxyWarning !== 'boolean') {
          throw new Error('代理检测响应无效')
        }
        applyResult(payload)
        if (payload.skipGeoCheck || !payload.proxyWarning) {
          proceed()
          return
        }
        openWarning(payload, false, proceed, cancel)
      })
      .catch(() => {
        if (token !== guardToken) {
          return
        }
        // 8s 无响应或请求失败：按检测失败告警，仍允许用户强制继续。
        openWarning({ cfCountry: '', proxyWarning: true }, true, proceed, cancel)
      })
      .finally(() => {
        checking = false
      })
  }

  return {
    last,
    modalOpen,
    country,
    failed,
    secondsLeft,
    forceEnabled,
    applyResult,
    guard,
    confirmForce,
    cancel,
  }
})
