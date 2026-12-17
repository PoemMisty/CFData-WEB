/*
 * 实时事件 → store reducer 绑定。
 *
 * 保持 store 与传输层解耦：这里只依赖各 store 暴露的最小方法集合，
 * 测试可传入真实 store 或同形状的假对象。所有订阅在返回的解绑函数中释放。
 *
 * 覆盖范围与延后项：
 * - 已绑定：system/log、system/error、config/*、各任务 progress/complete、
 *   task/snapshot、task/background、official/nsb/compact/reallink/speed 结果、
 *   nsb CSV、speed/url_status、remote/result。其中 `speed/result` 经
 *   `results.appendSpeed` 按目标归属路由到官方/非标分桶。
 *   `nsb/start_failed` 不入任何 store，由非标页 `useOfficialPending` 直接订阅
 *   复位 start pending 并提示，避免污染任务历史/进度。
 * - 延后接入：无。`system/version` 为带 `id` 的请求/响应（`system/version_check`
 *   经 `client.request` 消费，由设置页版本区块触发），不在此处订阅广播。
 *   代理读写同为带 `id` 的请求/响应（`proxy/get`/`proxy/set` 经 `client.request`，
 *   由 proxy store 在设置页消费），不在此处订阅 `proxy/data`/`proxy/saved` 广播，
 *   契约见 `web/src/lib/ws/protocol.ts` 与 `client.ts`。
 * - 安全：对 `system/log`（`message` 与 `scope`）与进入日志 sink 的 `system/error`
 *   统一调用 `redactProxyUserinfo`，防止后端回显的代理凭据进入日志面板或复制内容。
 *   带 `id` 的 `system/error` 由 client 直接消费、不会进入此 sink，因此无需在此处理。
 *
 * 分层例外（有意）：本文件是“事件 → store”适配器，为此仅以 `import type` 反向引用
 * `stores/results` 的 `ResultNamespace`/`ResultTypeMap`/`SpeedOwner` 类型。`import type`
 * 在编译期擦除，运行期不产生引用，故不构成实际的循环依赖；这是适配层所需的受控例外，
 * 不做类型下沉重构。
 */

import type { WsClient, Unsubscribe } from './client'
import type {
  ConfigDataPayload,
  ConfigFile,
  ConfigSavedPayload,
  CSVCompletePayload,
  CSVHeaderPayload,
  LogEntry,
  NSBResultPayload,
  ProxyCountryPayload,
  RemoteResultPayload,
  ResetConfigResult,
  ScanResultPayload,
  SpeedURLStatusPayload,
  SystemErrorPayload,
  TaskBackgroundPayload,
  TaskEndedPayload,
  TaskProgressPayload,
  TaskSnapshot,
  TaskSnapshotPayload,
  TestResultPayload,
} from './protocol'
import type { ResultNamespace, ResultTypeMap, SpeedOwner } from '../../stores/results'
import { redactProxyUserinfo } from '../proxy'

/** 日志 sink。 */
export interface LogSink {
  push(entry: LogEntry): void
}

/** 链路复验进度 sink：记录保留项是否实际替换原非标结果表。 */
export interface ReallinkProgressSink {
  /**
   * 写入最近一次链路复验是否已应用（成功替换为 true，守卫失败/失败/停止/异常为 false）。
   *
   * @param applied 是否实际替换生效。
   */
  setNsbReallinkApplied(applied: boolean): void
}

/** 任务 sink。 */
export interface TaskSink {
  applyProgress(snapshot: TaskSnapshot): void
  applySnapshot(snapshot: TaskSnapshot): void
  setBackground(snapshot: TaskSnapshot | null): void
  applyEnded(payload: TaskEndedPayload): void
}

/** 配置 sink。 */
export interface ConfigSink {
  applyConfig(config: ConfigFile, debugLogPath?: string): void
  /** 连接建立时的主动下发；存在脏编辑时不得覆盖。 */
  applyInit(config: ConfigFile, debugLogPath?: string): void
  applySaved(payload: ConfigSavedPayload): void
  applyReset(result: ResetConfigResult): void
}

/** 地区/代理检测 sink。 */
export interface ProxyCountrySink {
  /** 缓存连接后主动下发的检测结果。 */
  applyResult(payload: ProxyCountryPayload): void
}

/** 结果 sink。 */
export interface ResultsSink {
  append<N extends ResultNamespace>(namespace: N, item: ResultTypeMap[N]): void
  /** 按目标归属路由测速结果（官方/非标分桶）。 */
  appendSpeed(item: ResultTypeMap['officialSpeed']): SpeedOwner
  setSpeedUrl(payload: SpeedURLStatusPayload): void
  setRemote(payload: RemoteResultPayload): void
  setCsvHeader(payload: CSVHeaderPayload): void
  setCsv(payload: CSVCompletePayload): void
  /**
   * 链路复验成功后用保留项替换非标结果表（D1=A）。
   *
   * `expected` 为快照 `resultCount`；提供时作为完整性守卫，已收 `reallink` 条数
   * 与之不符（断线漏收）则不替换并返回 false，保留原表。
   */
  replaceNsbWithReallink(expected?: number): boolean
}

/** 链路复验结束提示的语气。 */
export type RealtimeNotifyTone = 'success' | 'error' | 'info'

/** bindRealtime 依赖的 store 集合。 */
export interface RealtimeStores {
  logs: LogSink
  task: TaskSink
  config: ConfigSink
  proxyCountry: ProxyCountrySink
  results: ResultsSink
  /**
   * 可选的链路复验进度 sink。
   *
   * 由实时结束处理器按 `replaceNsbWithReallink` 的返回值写入“已应用”标记，供非标
   * 组件/状态区分成功替换与完整性守卫失败（未应用、保留原表）语义；省略时不更新。
   */
  reallinkProgress?: ReallinkProgressSink
  /**
   * 可选的用户提示出口（例如 toast）。
   *
   * 链路复验的全部结束提示（成功/失败/停止/异常/完整性守卫失败）都集中在此出口，
   * 避免与页面生命周期重复弹出；`tone` 决定提示语气。省略时仅更新状态、不提示。
   */
  notify?: (message: string, tone: RealtimeNotifyTone) => void
}

/**
 * 创建 `reallink/complete` 处理器：应用结束状态、集中提示并在成功后替换结果表。
 *
 * `lastReallinkCommit` 闭包在工厂内，仅对同一次绑定生效。**去重键对所有终态
 * 生效**（成功、失败、stopped、panic、未知 phase）：同一 `startedAt` 的重复事件
 * 只处理一次，不二次替换、不重复提示。**不复用 `task.applyEnded` 的去重结果**：
 * 正常路径下后端先发 `task/ended`、后发 `reallink/complete`，二者
 * `startedAt|outcome` 相同，`task/ended` 会先被应用并使后者被 `applyEnded` 去重；
 * 若以去重返回值决定是否替换，成功路径将永远不替换。因此必须用独立的
 * `snapshot.startedAt` 键，且在进入任何结果分支前统一去重。
 *
 * 提示语义（恰好一次）：
 * - 非 complete：stopped 提示 info，其余（panic 等）提示 error；
 * - complete + 链路复验失败：提示 error，且不替换；
 * - complete + 未知 phase：按异常提示 error，且不替换（防御性）；
 * - complete + 链路复验完成：按完整性守卫结果提示 success/error，成功才替换。
 *
 * @param stores 已绑定的 store 集合；`notify` 省略时静默更新。
 * @returns 接收 `TaskEndedPayload` 的事件处理器。
 */
function createReallinkCompleteHandler(
  stores: RealtimeStores,
): (payload: TaskEndedPayload) => void {
  let lastReallinkCommit: string | null = null
  return (payload) => {
    stores.task.applyEnded(payload)
    // 统一去重必须早于任何结果分支：否则非成功终态的重复事件会重复提示。
    const key = payload.snapshot.startedAt
    if (key === lastReallinkCommit) {
      return
    }
    lastReallinkCommit = key
    if (payload.outcome !== 'complete') {
      stores.reallinkProgress?.setNsbReallinkApplied(false)
      if (payload.outcome === 'stopped') {
        stores.notify?.('链路复验已停止', 'info')
      } else {
        stores.notify?.(
          payload.error ? `任务异常：${payload.error}` : '任务异常结束',
          'error',
        )
      }
      return
    }
    if (payload.snapshot.phase === '链路复验失败') {
      // 后端业务失败/限流提前停止同样以 complete 结束；不替换原表。优先展示后端
      // 固定安全文案（如限流计数摘要，经脱敏），为空时回退既有固定失败文案。
      stores.reallinkProgress?.setNsbReallinkApplied(false)
      const rawMessage = payload.snapshot.message?.trim() ?? ''
      const message =
        rawMessage !== ''
          ? redactProxyUserinfo(rawMessage)
          : '链路复验失败，请查看服务端日志'
      stores.notify?.(message, 'error')
      return
    }
    if (payload.snapshot.phase !== '链路复验完成') {
      // 未知 phase 视为异常结束，避免把不明确的结果误替换进非标表。
      stores.reallinkProgress?.setNsbReallinkApplied(false)
      stores.notify?.('任务异常结束', 'error')
      return
    }
    // 传入 resultCount 做完整性守卫：断线漏收 result 时不整体覆盖原表。
    const ok = stores.results.replaceNsbWithReallink(payload.snapshot.resultCount)
    // 进度卡片按真实替换结果显示统计；守卫失败必须标记未应用，不能展示真实数字。
    stores.reallinkProgress?.setNsbReallinkApplied(ok)
    stores.notify?.(
      ok ? '链路复验完成' : '链路复验结果不完整，复验结果未应用，已保留原结果',
      ok ? 'success' : 'error',
    )
  }
}

/** 注册单条实时事件的类型安全包装（内部登记解绑函数）。 */
type RealtimeOn = <T>(type: string, handler: (data: T) => void) => void

/**
 * 注册日志与代理地区事件：日志在进入 sink 前统一脱敏 `message` 与 `scope`。
 *
 * @param on 事件登记函数。
 * @param stores 已绑定的 store 集合。
 */
function registerLogAndProxyEvents(on: RealtimeOn, stores: RealtimeStores): void {
  // 日志出口统一脱敏：后端可能回显含 userinfo 的代理地址，message 与 scope 均脱敏，
  // 避免凭据进入日志面板/复制内容。
  on<LogEntry>('system/log', (entry) =>
    stores.logs.push({
      ...entry,
      message: redactProxyUserinfo(entry.message),
      // scope 为可选字段：仅字符串才脱敏，其余（undefined 等）原样透传以保持类型安全。
      scope:
        typeof entry.scope === 'string' ? redactProxyUserinfo(entry.scope) : entry.scope,
    }),
  )
  on<SystemErrorPayload>('system/error', (payload) => {
    stores.logs.push({
      time: new Date().toISOString(),
      level: 'error',
      scope: 'system',
      message: redactProxyUserinfo(payload.message),
    })
  })
  on<ProxyCountryPayload>('system/proxy_country', (payload) =>
    stores.proxyCountry.applyResult(payload),
  )
}

/**
 * 注册配置事件：`config/init` 表示连接建立后的主动下发，存在脏编辑时由 store 保留草稿；
 * `config/data` 是显式请求的响应，仍直接覆盖（加载/重载语义）。
 *
 * @param on 事件登记函数。
 * @param stores 已绑定的 store 集合。
 */
function registerConfigEvents(on: RealtimeOn, stores: RealtimeStores): void {
  on<ConfigDataPayload>('config/init', (payload) =>
    stores.config.applyInit(payload.config, payload.debugLogPath),
  )
  on<ConfigDataPayload>('config/data', (payload) =>
    stores.config.applyConfig(payload.config, payload.debugLogPath),
  )
  on<ConfigSavedPayload>('config/saved', (payload) => stores.config.applySaved(payload))
  on<ResetConfigResult>('config/reset_result', (result) => stores.config.applyReset(result))
}

/**
 * 注册任务生命周期与链路复验事件：进度、结束、快照与后台状态按既有顺序绑定；
 * 链路复验结束由独立处理器工厂统一去重、提示并决定是否替换结果表。
 *
 * @param on 事件登记函数。
 * @param stores 已绑定的 store 集合。
 */
function registerTaskEvents(on: RealtimeOn, stores: RealtimeStores): void {
  for (const type of [
    'official/progress',
    'nsb/progress',
    'compact/progress',
    'reallink/progress',
    'speed/progress',
  ]) {
    on<TaskProgressPayload>(type, (payload) => stores.task.applyProgress(payload.snapshot))
  }

  for (const type of [
    'official/complete',
    'nsb/complete',
    'compact/complete',
    'speed/complete',
    'task/ended',
  ]) {
    on<TaskEndedPayload>(type, (payload) => stores.task.applyEnded(payload))
  }

  // 链路复验结束单独处理：应用结束状态、集中提示，并按 phase 决定是否替换结果表。
  // 处理器工厂把去重键闭包在内，避免主函数体量膨胀。
  on<TaskEndedPayload>('reallink/complete', createReallinkCompleteHandler(stores))

  on<TaskSnapshotPayload>('task/snapshot', (payload) => stores.task.applySnapshot(payload.snapshot))
  on<TaskBackgroundPayload>('task/background', (payload) =>
    stores.task.setBackground(payload.snapshot),
  )
}

/**
 * 注册结果与 CSV 事件：各扫描/测速结果按 namespace 追加，测速结果经
 * `appendSpeed` 路由到官方/非标分桶；远程结果与 CSV 事件写入结果 store。
 *
 * @param on 事件登记函数。
 * @param stores 已绑定的 store 集合。
 */
function registerResultEvents(on: RealtimeOn, stores: RealtimeStores): void {
  on<ScanResultPayload>('official/result', (payload) =>
    stores.results.append('officialScan', payload.result),
  )
  on<TestResultPayload>('official/test_result', (payload) =>
    stores.results.append('officialTest', payload.result),
  )
  on<NSBResultPayload>('nsb/result', (payload) => stores.results.append('nsb', payload.result))
  on<ScanResultPayload>('compact/hit', (payload) =>
    stores.results.append('compact', payload.result),
  )
  on<NSBResultPayload>('reallink/result', (payload) =>
    stores.results.append('reallink', payload.result),
  )
  on<TestResultPayload>('speed/result', (payload) => stores.results.appendSpeed(payload.result))

  on<SpeedURLStatusPayload>('speed/url_status', (payload) => stores.results.setSpeedUrl(payload))
  on<RemoteResultPayload>('remote/result', (payload) => stores.results.setRemote(payload))
  on<CSVHeaderPayload>('nsb/csv_header', (payload) => stores.results.setCsvHeader(payload))
  on<CSVCompletePayload>('nsb/csv_complete', (payload) => stores.results.setCsv(payload))
}

/**
 * 把 client 的实时事件绑定到各 store。
 *
 * 事件按日志/代理、配置、任务、结果的顺序注册，与历史绑定顺序一致；返回解绑函数
 * 统一释放全部订阅，重复绑定需调用方自行避免。
 */
export function bindRealtime(client: WsClient, stores: RealtimeStores): Unsubscribe {
  const unsubscribes: Unsubscribe[] = []
  const on: RealtimeOn = <T>(type: string, handler: (data: T) => void) => {
    unsubscribes.push(client.on<T>(type, (data) => handler(data)))
  }

  registerLogAndProxyEvents(on, stores)
  registerConfigEvents(on, stores)
  registerTaskEvents(on, stores)
  registerResultEvents(on, stores)

  return () => {
    for (const unsubscribe of unsubscribes) {
      unsubscribe()
    }
  }
}
