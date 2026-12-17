/*
 * 结果上传（GitHub/EdgeTunnel）状态与事件复位。
 *
 * 上传发送 `{ config: { output }, content }`：content 是前端按弹窗筛选/格式生成的
 * 最终正文，后端优先原样上传，因此弹窗筛选只影响本次上传；token/密码仅进入上行帧，
 * 不写日志/URL/toast。`remote/result`、连接断开或约 130s 超时都会复位 pending 并给出
 * 提示，避免按钮永久 loading；组件卸载/作用域销毁时清理超时定时器，避免卸载后误报超时。
 */

import { computed, onBeforeUnmount, reactive, ref, watch, type ComputedRef, type Ref } from 'vue'
import { buildExportConfig } from '../lib/export'
import type {
  ConfigFile,
  EdgeTunnelConfig,
  GitHubConfig,
  RemoteResultPayload,
} from '../lib/ws/protocol'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useResultsStore } from '../stores/results'
import { useToast } from './useToast'
import type { ResultExportFormApi } from './useResultExportForm'

/** 上传目标。 */
export type UploadTarget = 'github' | 'edgetunnel'

/**
 * 单次上传等待回包的超时时间（毫秒）。
 *
 * 后端上传上限为 2 分钟且 GitHub 可能重试，取 130s 留出缓冲，避免后端仍在传时
 * 前端提前提示“上传超时”。
 */
const UPLOAD_TIMEOUT_MS = 130_000

/** 空 GitHub 配置（配置缺失时的安全回退）。 */
function emptyGithub(): GitHubConfig {
  return {
    enabled: false,
    repo: '',
    branch: '',
    path: '',
    message: '',
    token: '',
    tokenFile: '',
    upload: '',
  }
}

/** 空 EdgeTunnel 配置。 */
function emptyEdgeTunnel(): EdgeTunnelConfig {
  return { enabled: false, host: '', password: '', mode: 'overwrite' }
}

/** 深拷贝配置对象，避免弹窗编辑污染 store。 */
function cloneGithub(value: GitHubConfig | undefined): GitHubConfig {
  return { ...emptyGithub(), ...(value ?? {}) }
}

/** 深拷贝 EdgeTunnel 配置。 */
function cloneEdgeTunnel(value: EdgeTunnelConfig | undefined): EdgeTunnelConfig {
  return { ...emptyEdgeTunnel(), ...(value ?? {}) }
}

/** 校验 GitHub 必填项，返回首个错误文案或 null。 */
function githubIssue(github: GitHubConfig): string | null {
  if (github.repo.trim() === '') {
    return '请填写 GitHub 仓库（owner/repo）'
  }
  if (github.branch.trim() === '') {
    return '请填写目标分支'
  }
  if (github.path.trim() === '') {
    return '请填写目标路径'
  }
  if (github.token.trim() === '' && github.tokenFile.trim() === '') {
    return '请填写 Token 或 Token 文件'
  }
  return null
}

/** 校验 EdgeTunnel 必填项。 */
function edgeIssue(edgeTunnel: EdgeTunnelConfig): string | null {
  if (edgeTunnel.host.trim() === '') {
    return '请填写 EdgeTunnel 主机地址'
  }
  if (edgeTunnel.password.trim() === '') {
    return '请填写 EdgeTunnel 密码'
  }
  return null
}

/** 构建只含 `output` 与前端正文的上传帧负载。 */
function outputPayload(
  form: ResultExportFormApi['form'],
  source: ResultExportFormApi['source']['value'],
  github: GitHubConfig,
  edgeTunnel: EdgeTunnelConfig,
  content: string,
): { config: { output: ConfigFile['output'] }; content: string } {
  const exportConfig = buildExportConfig(form)
  // 官方扫描结果无丢包/网速字段，与预览及后端扫描-only 行为一致：上传配置中清空这两项，
  // 避免后端在正文缺失回退重渲染时用隐藏条件把扫描行全部过滤掉。
  if (source === 'officialScan') {
    exportConfig.lossMax = null
    exportConfig.speedMin = null
  }
  return {
    config: {
      output: {
        export: exportConfig,
        github: cloneGithub(github),
        edgeTunnel: cloneEdgeTunnel(edgeTunnel),
      },
    },
    content,
  }
}

/** 上传配置本地副本与回填/编辑操作。 */
interface UploadConfigApi {
  github: GitHubConfig
  edgeTunnel: EdgeTunnelConfig
  savedGithub: Ref<GitHubConfig>
  savedEdgeTunnel: Ref<EdgeTunnelConfig>
  quickUpload: ComputedRef<string>
  reset: () => void
  patchGithub: (field: keyof GitHubConfig, value: string | boolean) => void
  patchEdge: (field: keyof EdgeTunnelConfig, value: string | boolean) => void
}

/** 创建上传配置本地副本；`reset` 从已保存配置回填且不写回。 */
function createUploadConfig(
  configStore: ReturnType<typeof useConfigStore>,
): UploadConfigApi {
  const github = reactive<GitHubConfig>(emptyGithub())
  const edgeTunnel = reactive<EdgeTunnelConfig>(emptyEdgeTunnel())
  const savedGithub = ref<GitHubConfig>(emptyGithub())
  const savedEdgeTunnel = ref<EdgeTunnelConfig>(emptyEdgeTunnel())
  const quickUpload = computed(() => (github.upload ?? '').trim())

  /** 从已保存配置回填上传表单。 */
  function reset(): void {
    const config = configStore.config
    savedGithub.value = cloneGithub(config?.output?.github)
    savedEdgeTunnel.value = cloneEdgeTunnel(config?.output?.edgeTunnel)
    Object.assign(github, cloneGithub(savedGithub.value))
    Object.assign(edgeTunnel, cloneEdgeTunnel(savedEdgeTunnel.value))
  }

  /** 更新 GitHub 字段。 */
  function patchGithub(field: keyof GitHubConfig, value: string | boolean): void {
    ;(github as Record<string, string | boolean>)[field] = value
  }

  /** 更新 EdgeTunnel 字段。 */
  function patchEdge(field: keyof EdgeTunnelConfig, value: string | boolean): void {
    ;(edgeTunnel as Record<string, string | boolean>)[field] = value
  }

  return { github, edgeTunnel, savedGithub, savedEdgeTunnel, quickUpload, reset, patchGithub, patchEdge }
}

/** 在途上传跟踪器。 */
interface UploadTracker {
  pending: Ref<UploadTarget | null>
  uploadError: Ref<string | null>
  settle: () => void
  sendUpload: (
    type: 'remote/github' | 'remote/edgetunnel',
    payload: { config: { output: ConfigFile['output'] }; content: string },
  ) => boolean
}

/** 创建 pending/超时控制器；发送成功启动约 130s 超时复位（覆盖后端 2 分钟上传）。 */
function createUploadTracker(
  connection: ReturnType<typeof useConnectionStore>,
  toast: ReturnType<typeof useToast>,
): UploadTracker {
  const pending = ref<UploadTarget | null>(null)
  const uploadError = ref<string | null>(null)
  let timer: ReturnType<typeof setTimeout> | null = null

  /** 清除超时定时器。 */
  function clearTimer(): void {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  /** 复位 pending 与超时定时器。 */
  function settle(): void {
    clearTimer()
    pending.value = null
  }

  /** 发送上行帧；成功置 pending 并启动超时复位。 */
  function sendUpload(
    type: 'remote/github' | 'remote/edgetunnel',
    payload: { config: { output: ConfigFile['output'] }; content: string },
  ): boolean {
    if (pending.value) {
      return false
    }
    if (!connection.connected) {
      uploadError.value = '未连接，无法上传'
      toast.error(uploadError.value)
      return false
    }
    const ok = connection.client?.send(type, payload) ?? false
    if (!ok) {
      uploadError.value = '发送失败：连接未就绪'
      toast.error(uploadError.value)
      return false
    }
    pending.value = type === 'remote/github' ? 'github' : 'edgetunnel'
    uploadError.value = null
    clearTimer()
    timer = setTimeout(() => {
      pending.value = null
      uploadError.value = '上传超时，请重试'
      toast.error(uploadError.value)
      timer = null
    }, UPLOAD_TIMEOUT_MS)
    return true
  }

  return { pending, uploadError, settle, sendUpload }
}

/** 监听 remote/result：仅处理当前 pending 目标并复位。 */
function watchRemote(
  results: ReturnType<typeof useResultsStore>,
  tracker: UploadTracker,
  toast: ReturnType<typeof useToast>,
): void {
  watch(
    () => results.lastRemote,
    (payload: RemoteResultPayload | null) => {
      if (!payload || tracker.pending.value !== payload.target) {
        return
      }
      tracker.settle()
      if (payload.success) {
        tracker.uploadError.value = null
        toast.success(payload.target === 'github' ? 'GitHub 上传成功' : 'EdgeTunnel 上传成功')
      } else {
        tracker.uploadError.value = payload.message
        toast.error(
          `${payload.target === 'github' ? 'GitHub' : 'EdgeTunnel'} 上传失败：${payload.message}`,
        )
      }
    },
  )
}

/** 监听连接断开：清空在途上传并提示重试。 */
function watchDisconnect(
  connection: ReturnType<typeof useConnectionStore>,
  tracker: UploadTracker,
  toast: ReturnType<typeof useToast>,
): void {
  watch(
    () => connection.connected,
    (connected) => {
      if (connected || !tracker.pending.value) {
        return
      }
      tracker.settle()
      tracker.uploadError.value = '连接已断开，请重试'
      toast.error(tracker.uploadError.value)
    },
  )
}

/** 上传状态与操作 API。 */
export interface ResultUploadApi {
  github: GitHubConfig
  edgeTunnel: EdgeTunnelConfig
  pending: Ref<UploadTarget | null>
  uploadError: Ref<string | null>
  githubResult: ComputedRef<RemoteResultPayload | null>
  edgeResult: ComputedRef<RemoteResultPayload | null>
  quickUpload: ComputedRef<string>
  connected: ComputedRef<boolean>
  reset: () => void
  uploadGithub: () => void
  uploadEdge: () => void
  patchGithub: (field: keyof GitHubConfig, value: string | boolean) => void
  patchEdge: (field: keyof EdgeTunnelConfig, value: string | boolean) => void
}

/** 上传操作集合。 */
interface UploadActions {
  reset: () => void
  uploadGithub: () => void
  uploadEdge: () => void
  patchGithub: (field: keyof GitHubConfig, value: string | boolean) => void
  patchEdge: (field: keyof EdgeTunnelConfig, value: string | boolean) => void
}

/** 上传动作共享上下文。 */
interface UploadActionsContext {
  formApi: ResultExportFormApi
  configApi: UploadConfigApi
  tracker: UploadTracker
  toast: ReturnType<typeof useToast>
}

/** 校验导出表单可上传（存在匹配行且表单校验通过）；失败时已设置错误并提示。 */
function checkUploadPreflight(ctx: UploadActionsContext): boolean {
  const { formApi, tracker, toast } = ctx
  if (formApi.rowCount.value === 0) {
    tracker.uploadError.value = '无匹配行，请调整筛选或来源后再上传'
    toast.error(tracker.uploadError.value)
    return false
  }
  return formApi.validate()
}

/** 记录并提示目标必填项校验失败原因。 */
function reportUploadIssue(ctx: UploadActionsContext, issue: string): void {
  ctx.tracker.uploadError.value = issue
  ctx.toast.error(issue)
}

/** 上传到 GitHub：export/github 取当前值，edgeTunnel 保留已保存值。 */
function runGithubUpload(ctx: UploadActionsContext): void {
  const { formApi, configApi, tracker } = ctx
  if (tracker.pending.value) {
    return
  }
  if (!checkUploadPreflight(ctx)) {
    return
  }
  const issue = githubIssue(configApi.github)
  if (issue) {
    reportUploadIssue(ctx, issue)
    return
  }
  tracker.sendUpload(
    'remote/github',
    outputPayload(
      formApi.form,
      formApi.source.value,
      configApi.github,
      configApi.savedEdgeTunnel.value,
      formApi.content.value,
    ),
  )
}

/** 上传到 EdgeTunnel：export/edgeTunnel 取当前值，github 保留已保存值。 */
function runEdgeUpload(ctx: UploadActionsContext): void {
  const { formApi, configApi, tracker } = ctx
  if (tracker.pending.value) {
    return
  }
  if (!checkUploadPreflight(ctx)) {
    return
  }
  const issue = edgeIssue(configApi.edgeTunnel)
  if (issue) {
    reportUploadIssue(ctx, issue)
    return
  }
  tracker.sendUpload(
    'remote/edgetunnel',
    outputPayload(
      formApi.form,
      formApi.source.value,
      configApi.savedGithub.value,
      configApi.edgeTunnel,
      formApi.content.value,
    ),
  )
}

/** 创建上传动作；所有入口先校验导出表单，再按目标校验必填项。 */
function createUploadActions(
  formApi: ResultExportFormApi,
  configApi: UploadConfigApi,
  tracker: UploadTracker,
  toast: ReturnType<typeof useToast>,
): UploadActions {
  const ctx: UploadActionsContext = { formApi, configApi, tracker, toast }

  /** 重置配置副本并清空在途状态（弹窗打开时调用）。 */
  function reset(): void {
    tracker.settle()
    tracker.uploadError.value = null
    configApi.reset()
  }

  /** 更新 GitHub 字段并清除旧错误。 */
  function patchGithub(field: keyof GitHubConfig, value: string | boolean): void {
    configApi.patchGithub(field, value)
    tracker.uploadError.value = null
  }

  /** 更新 EdgeTunnel 字段并清除旧错误。 */
  function patchEdge(field: keyof EdgeTunnelConfig, value: string | boolean): void {
    configApi.patchEdge(field, value)
    tracker.uploadError.value = null
  }

  return {
    reset,
    uploadGithub: () => runGithubUpload(ctx),
    uploadEdge: () => runEdgeUpload(ctx),
    patchGithub,
    patchEdge,
  }
}

/**
 * 创建上传状态。
 *
 * `formApi` 提供导出配置与校验；`reset` 在弹窗打开时从已保存配置回填本地副本，
 * 手动上传不写回 `config.output.*.enabled`（自动上传语义归 M5）。
 */
export function useResultUpload(formApi: ResultExportFormApi): ResultUploadApi {
  const results = useResultsStore()
  const configStore = useConfigStore()
  const connection = useConnectionStore()
  const toast = useToast()

  const configApi = createUploadConfig(configStore)
  const tracker = createUploadTracker(connection, toast)
  const actions = createUploadActions(formApi, configApi, tracker, toast)
  // 卸载时清除约 130s 超时定时器并复位 pending，避免组件销毁后仍弹全局“上传超时”提示。
  onBeforeUnmount(tracker.settle)
  const connected = computed(() => connection.connected)
  const githubResult = computed(() =>
    results.lastRemote?.target === 'github' ? results.lastRemote : null,
  )
  const edgeResult = computed(() =>
    results.lastRemote?.target === 'edgetunnel' ? results.lastRemote : null,
  )

  watchRemote(results, tracker, toast)
  watchDisconnect(connection, tracker, toast)

  return {
    github: configApi.github,
    edgeTunnel: configApi.edgeTunnel,
    pending: tracker.pending,
    uploadError: tracker.uploadError,
    githubResult,
    edgeResult,
    quickUpload: configApi.quickUpload,
    connected,
    reset: actions.reset,
    uploadGithub: actions.uploadGithub,
    uploadEdge: actions.uploadEdge,
    patchGithub: actions.patchGithub,
    patchEdge: actions.patchEdge,
  }
}
