<script setup lang="ts">
import { computed } from 'vue'
import type { ConfigFile } from '../../lib/ws/protocol'
import type { ConfigErrors } from '../../lib/configValidation'
import { redactProxyUserinfo } from '../../lib/proxy'
import { useConnectionStore } from '../../stores/connection'
import { useProxyStore } from '../../stores/proxy'
import UiButton from '../ui/UiButton.vue'
import UiCard from '../ui/UiCard.vue'
import UiInput from '../ui/UiInput.vue'
import UiSwitch from '../ui/UiSwitch.vue'

const props = defineProps<{
  /** 完整配置；本组件只读取 network 分节。 */
  config: ConfigFile
  /** 全局错误映射（network 当前无校验规则）。 */
  errors: ConfigErrors
}>()

const emit = defineEmits<{ (event: 'update', path: string, value: unknown): void }>()

const connection = useConnectionStore()
const proxy = useProxyStore()

/** 当前运行时生效代理的展示文本；含 userinfo 时脱敏，空串表示直连。 */
const effectiveText = computed(() => {
  if (proxy.effective === null) {
    return '尚未读取'
  }
  if (proxy.effective === '') {
    return '直连（未配置代理）'
  }
  return redactProxyUserinfo(proxy.effective)
})

/** 最近一次 `proxy/saved` 消息（脱敏）。 */
const savedMessage = computed(() =>
  proxy.lastSaved?.message ? redactProxyUserinfo(proxy.lastSaved.message) : '',
)

/** 读取/应用失败文本（脱敏）；store 已做过一次，这里再兜底。 */
const errorMessage = computed(() =>
  proxy.lastError ? redactProxyUserinfo(proxy.lastError) : '',
)

/**
 * 运行时状态文案：按**最近完成的动作**（`lastAction`）选择读取/应用的成功或失败，
 * 避免上一次应用回执盖住本次读取成功。读取失败与应用失败均使用 `role=alert`。
 */
const status = computed<{ tone: 'success' | 'error'; text: string } | null>(() => {
  if (proxy.lastAction === 'set') {
    if (proxy.lastSaved && !proxy.lastSaved.success) {
      return { tone: 'error', text: `应用失败${savedMessage.value ? `：${savedMessage.value}` : ''}` }
    }
    if (proxy.lastError) {
      return { tone: 'error', text: errorMessage.value }
    }
    if (proxy.lastSaved?.success) {
      return {
        tone: 'success',
        text: `代理已应用${savedMessage.value ? `：${savedMessage.value}` : ''}`,
      }
    }
    return null
  }
  if (proxy.lastAction === 'get') {
    if (proxy.lastError) {
      return { tone: 'error', text: errorMessage.value }
    }
    return { tone: 'success', text: '已读取当前代理' }
  }
  return null
})

/** 转发路径更新。 */
function set(path: string, value: unknown): void {
  emit('update', path, value)
}

/** 读取后端运行时生效代理。 */
async function readProxy(): Promise<void> {
  await proxy.load()
}

/** 把当前输入的管理面代理应用到运行时（不写回持久化配置）。 */
async function applyProxy(): Promise<void> {
  await proxy.apply(props.config.network.proxy)
}
</script>

<template>
  <div class="settings-panel">
    <UiCard title="网络设置" subtitle="DNS 与管理面代理；扫描/测速业务拨号不受管理面代理影响。">
      <div class="settings-grid">
        <UiInput
          class="settings-grid__wide"
          :model-value="config.network.dns"
          label="DNS 服务器"
          hint="逗号分隔，如 223.5.5.5,8.8.8.8。"
          @update:model-value="set('network.dns', $event)"
        />
        <UiInput
          class="settings-grid__wide"
          :model-value="config.network.proxy"
          label="管理面代理"
          hint="可为空；保存后用于持久化配置，运行时生效需点击下方“应用当前输入”。"
          placeholder="socks5://127.0.0.1:1080"
          @update:model-value="set('network.proxy', $event)"
        />
        <div class="settings-grid__wide">
          <UiSwitch
            :model-value="config.network.dnsForced"
            label="强制使用自定义 DNS（兼容项）"
            hint="v2 全平台始终强制使用配置 DNS（默认内置 223.5.5.5,8.8.8.8）；此开关仅为旧配置兼容，不改变解析行为。"
            disabled
          />
        </div>
      </div>
    </UiCard>

    <UiCard
      title="运行时应用"
      subtitle="读取或应用后端当前运行期生效的管理面代理；与上方保存的持久化配置相互独立。"
    >
      <div class="network-proxy">
        <p class="network-proxy__effective">
          <span class="network-proxy__effective-label">当前生效：</span>
          <code class="network-proxy__effective-value">{{ effectiveText }}</code>
        </p>

        <div class="network-proxy__actions">
          <UiButton
            class="network-proxy__read"
            variant="secondary"
            size="sm"
            :disabled="!connection.connected || proxy.loadingSet"
            :loading="proxy.loadingGet"
            @click="readProxy"
          >
            读取当前代理
          </UiButton>
          <UiButton
            class="network-proxy__apply"
            variant="primary"
            size="sm"
            :disabled="!connection.connected || proxy.loadingGet"
            :loading="proxy.loadingSet"
            @click="applyProxy"
          >
            应用当前输入
          </UiButton>
        </div>

        <p v-if="!connection.connected" class="network-proxy__hint">
          未连接，无法读取或应用运行时代理。
        </p>
        <p
          v-else-if="status"
          class="network-proxy__status"
          :class="status.tone === 'error' ? 'network-proxy__status--error' : 'network-proxy__status--success'"
          :role="status.tone === 'error' ? 'alert' : 'status'"
        >
          {{ status.text }}
        </p>
      </div>
    </UiCard>
  </div>
</template>

<style scoped>
.settings-panel {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}

.network-proxy {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.network-proxy__effective {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--cf-space-2);
  font-size: var(--cf-text-sm);
}

.network-proxy__effective-label {
  color: var(--cf-text-muted);
}

.network-proxy__effective-value {
  min-width: 0;
  padding: 2px var(--cf-space-2);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface-alt);
  font-family: var(--cf-font-mono);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.network-proxy__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}

.network-proxy__actions :deep(.ui-button) {
  min-height: 32px;
}

.network-proxy__hint {
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
}

.network-proxy__status {
  font-size: var(--cf-text-sm);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.network-proxy__status--success {
  color: var(--cf-success);
}

.network-proxy__status--error {
  color: var(--cf-danger);
}
</style>
