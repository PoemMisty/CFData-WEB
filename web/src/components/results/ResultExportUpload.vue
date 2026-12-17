<script setup lang="ts">
import type { EdgeTunnelConfig, GitHubConfig, RemoteResultPayload } from '../../lib/ws/protocol'
import UiButton from '../ui/UiButton.vue'
import UiInput from '../ui/UiInput.vue'
import UiSelect from '../ui/UiSelect.vue'
import UiSwitch from '../ui/UiSwitch.vue'
import ResultRemoteStatus from './ResultRemoteStatus.vue'

defineProps<{
  /** GitHub 上传配置（弹窗本地副本）。 */
  github: GitHubConfig
  /** EdgeTunnel 上传配置（弹窗本地副本）。 */
  edgeTunnel: EdgeTunnelConfig
  /** 当前上传目标；用于防双击与 loading。 */
  pending: 'github' | 'edgetunnel' | null
  /** 连接是否可用；未连接禁用上传。 */
  connected: boolean
  /** 上传必填项错误。 */
  error: string
  /** 最近 GitHub 上传结果。 */
  githubResult: RemoteResultPayload | null
  /** 最近 EdgeTunnel 上传结果。 */
  edgeResult: RemoteResultPayload | null
  /** 服务端快速上传路径（output.github.upload）。 */
  quickUpload: string
  /** 当前筛选后是否有可上传行；false 时禁用上传并提示无匹配行。 */
  hasRows?: boolean
}>()

const emit = defineEmits<{
  (event: 'update-github', field: keyof GitHubConfig, value: string | boolean): void
  (event: 'update-edge', field: keyof EdgeTunnelConfig, value: string | boolean): void
  (event: 'upload-github'): void
  (event: 'upload-edge'): void
  (event: 'copy-url', url: string): void
}>()

const edgeModeOptions = [
  { label: '覆盖 (overwrite)', value: 'overwrite' },
  { label: '追加 (append)', value: 'append' },
]

/** 更新 GitHub 字段。 */
function gh(field: keyof GitHubConfig, value: string | boolean): void {
  emit('update-github', field, value)
}

/** 更新 EdgeTunnel 字段。 */
function edge(field: keyof EdgeTunnelConfig, value: string | boolean): void {
  emit('update-edge', field, value)
}
</script>

<template>
  <div class="result-export__upload">
    <p v-if="error" class="result-export__upload-error" role="alert">{{ error }}</p>
    <p v-if="!connected" class="result-export__upload-hint" role="status">
      未连接：建立连接后才能发送上传请求。
    </p>
    <p v-if="hasRows === false" class="result-export__upload-hint" role="status">
      无匹配行：请调整筛选或来源后再上传。
    </p>
    <p v-if="quickUpload" class="result-export__quick" data-testid="quick-upload">
      服务端快速上传路径：<code>{{ quickUpload }}</code>
      <span>（仅当未提供正文且设置该路径时，后端才读取该文件；否则回退按配置重渲染或最近落盘 CSV。）</span>
    </p>
    <p class="result-export__upload-note" data-testid="upload-enabled-note">
      上传携带当前来源经筛选/格式生成的正文，后端优先原样上传；未提供正文时才回退快速上传文件 → 按配置从内存重渲染 → 最近落盘 CSV。手动上传不受自动上传开关限制，也不会写回已保存配置。
    </p>

    <section class="result-export__panel result-export__github" aria-label="GitHub 上传">
      <header class="result-export__panel-head">
        <h3>GitHub 上传</h3>
        <UiSwitch
          :model-value="github.enabled"
          label="自动上传"
          hint="开启后任务结束自动上传；手动上传不受此开关限制。"
          @update:model-value="gh('enabled', $event)"
        />
      </header>
      <div class="result-export__grid">
        <UiInput
          data-upload-key="repo"
          :model-value="github.repo"
          label="仓库 (owner/repo)"
          hint="GitHub 仓库，格式 owner/repo。"
          placeholder="owner/repo"
          @update:model-value="gh('repo', $event)"
        />
        <UiInput
          data-upload-key="branch"
          :model-value="github.branch"
          label="目标分支"
          hint="推送目标分支，留空用仓库默认。"
          @update:model-value="gh('branch', $event)"
        />
        <UiInput
          data-upload-key="path"
          :model-value="github.path"
          label="目标路径"
          hint="仓库内文件路径，如 results/ip.txt。"
          placeholder="results/ip.txt"
          @update:model-value="gh('path', $event)"
        />
        <UiInput
          data-upload-key="message"
          :model-value="github.message"
          label="提交信息"
          hint="提交说明，留空用默认信息。"
          @update:model-value="gh('message', $event)"
        />
        <UiInput
          data-upload-key="token"
          :model-value="github.token"
          label="Token"
          type="password"
          autocomplete="new-password"
          hint="不写入日志/URL；建议改用 Token 文件。"
          @update:model-value="gh('token', $event)"
        />
        <UiInput
          data-upload-key="tokenFile"
          :model-value="github.tokenFile"
          label="Token 文件"
          hint="存放 token 的服务端文件路径（推荐）。"
          @update:model-value="gh('tokenFile', $event)"
        />
        <div class="result-export__wide">
          <UiInput
            data-upload-key="upload"
            :model-value="github.upload"
            label="快速上传文件"
            hint="仅当未提供正文时后端才读取该文件；留空回退按配置重渲染或最近落盘 CSV。"
            @update:model-value="gh('upload', $event)"
          />
        </div>
      </div>
      <div class="result-export__panel-actions">
        <UiButton
          class="result-export__github-submit"
          :disabled="!connected || pending !== null || hasRows === false"
          :loading="pending === 'github'"
          @click="emit('upload-github')"
        >
          上传到 GitHub
        </UiButton>
      </div>
      <ResultRemoteStatus
        v-if="githubResult"
        :result="githubResult"
        @copy-url="emit('copy-url', $event)"
      />
    </section>

    <section class="result-export__panel result-export__edge" aria-label="EdgeTunnel 上传">
      <header class="result-export__panel-head">
        <h3>EdgeTunnel 上传</h3>
        <UiSwitch
          :model-value="edgeTunnel.enabled"
          label="自动上传"
          hint="开启后任务结束自动上传；手动上传不受此开关限制。"
          @update:model-value="edge('enabled', $event)"
        />
      </header>
      <div class="result-export__grid">
        <UiInput
          data-upload-key="edgeHost"
          :model-value="edgeTunnel.host"
          label="主机地址"
          hint="EdgeTunnel 服务地址，含 http(s)://。"
          placeholder="https://"
          @update:model-value="edge('host', $event)"
        />
        <UiInput
          data-upload-key="edgePassword"
          :model-value="edgeTunnel.password"
          label="密码"
          type="password"
          autocomplete="new-password"
          hint="不写入日志/URL。"
          @update:model-value="edge('password', $event)"
        />
        <UiSelect
          data-upload-key="edgeMode"
          :model-value="edgeTunnel.mode"
          :options="edgeModeOptions"
          label="上传模式"
          hint="覆盖会替换远端文件，追加在末尾追加内容。"
          @update:model-value="edge('mode', $event)"
        />
      </div>
      <div class="result-export__panel-actions">
        <UiButton
          class="result-export__edge-submit"
          :disabled="!connected || pending !== null || hasRows === false"
          :loading="pending === 'edgetunnel'"
          @click="emit('upload-edge')"
        >
          上传到 EdgeTunnel
        </UiButton>
      </div>
      <ResultRemoteStatus
        v-if="edgeResult"
        :result="edgeResult"
        @copy-url="emit('copy-url', $event)"
      />
    </section>
  </div>
</template>

<style scoped>
.result-export__upload {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.result-export__upload-error {
  padding: var(--cf-space-2) var(--cf-space-3);
  border: 1px solid var(--cf-danger);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-danger-soft);
  color: var(--cf-danger);
  font-size: var(--cf-text-sm);
}

.result-export__upload-hint,
.result-export__quick,
.result-export__upload-note {
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
}

.result-export__quick code {
  color: var(--cf-text);
  word-break: break-all;
}

.result-export__panel {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
  padding: var(--cf-space-4);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-md);
  background: var(--cf-surface);
}

.result-export__panel-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: var(--cf-space-2);
}

.result-export__panel-head h3 {
  font-size: var(--cf-text-md);
}

.result-export__grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--cf-space-3) var(--cf-space-4);
}

.result-export__wide {
  grid-column: 1 / -1;
}

.result-export__panel-actions {
  display: flex;
  justify-content: flex-end;
}

@media (max-width: 560px) {
  .result-export__grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
