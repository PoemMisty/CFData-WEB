<script setup lang="ts">
import { computed, ref } from 'vue'
import type { VersionInfoPayload } from '../../lib/ws/protocol'
import { useConnectionStore } from '../../stores/connection'
import { useToast } from '../../composables/useToast'
import UiButton from '../ui/UiButton.vue'
import UiCard from '../ui/UiCard.vue'

/** 从构建注入的 meta 读取版本号；占位符或空值返回空串。 */
function readVersion(): string {
  if (typeof document === 'undefined') {
    return ''
  }
  const content =
    document.querySelector('meta[name="cfdata-version"]')?.getAttribute('content') ?? ''
  const value = content.trim()
  if (!value || value.includes('__CFDATA_VERSION__')) {
    return ''
  }
  return value
}

const connection = useConnectionStore()
const toast = useToast()

/** 当前版本；meta 未注入（本地开发）时按 dev 展示。 */
const currentVersion = readVersion()
const currentLabel = currentVersion || 'dev'
/** 检查请求进行中，用于禁用按钮与展示 loading。 */
const checking = ref(false)
/** 最近一次成功的检查结果；失败时清空，避免展示过期信息。 */
const result = ref<VersionInfoPayload | null>(null)

/** 更新状态文案：有更新/已是最新。 */
const statusText = computed(() => {
  if (!result.value) {
    return ''
  }
  return result.value.hasUpdate ? '有可用更新' : '已是最新版本'
})

/** 仅允许 http(s) 链接，避免后端异常返回值触发脚本协议。 */
const releaseUrl = computed(() => {
  const url = result.value?.url ?? ''
  return /^https?:\/\//i.test(url) ? url : ''
})

/**
 * 检查更新。
 *
 * 通过 WS `system/version_check` 请求，成功展示 latest/hasUpdate/url；任何失败
 * （未连接、请求异常、负载非法）统一提示面向用户的固定文案，不暴露内部细节。
 */
async function checkUpdate(): Promise<void> {
  if (checking.value) {
    return
  }
  checking.value = true
  try {
    const client = connection.ensureClient()
    const payload = await client.request<VersionInfoPayload>('system/version_check')
    if (
      !payload ||
      typeof payload.latest !== 'string' ||
      typeof payload.hasUpdate !== 'boolean'
    ) {
      throw new Error('版本响应无效')
    }
    result.value = payload
  } catch {
    result.value = null
    toast.error('检查更新失败，请稍后重试')
  } finally {
    checking.value = false
  }
}
</script>

<template>
  <UiCard title="版本与更新" subtitle="检查 GitHub 上是否有新的 release。">
    <div class="version-settings">
      <p class="version-settings__current">
        <span class="version-settings__label">当前版本：</span>
        <code class="version-settings__value">{{ currentLabel }}</code>
      </p>

      <div class="version-settings__actions">
        <UiButton
          variant="secondary"
          size="sm"
          :disabled="!connection.connected || checking"
          :loading="checking"
          data-check-update
          @click="checkUpdate"
        >
          检查更新
        </UiButton>
      </div>

      <p v-if="!connection.connected" class="version-settings__hint">
        未连接，无法检查更新。
      </p>
      <p
        v-else-if="result"
        class="version-settings__status"
        :class="result.hasUpdate ? 'version-settings__status--update' : 'version-settings__status--latest'"
        role="status"
      >
        <span>{{ statusText }}</span>
        <span class="version-settings__latest">最新版本：{{ result.latest }}</span>
        <a
          v-if="releaseUrl"
          class="version-settings__link"
          :href="releaseUrl"
          target="_blank"
          rel="noopener noreferrer"
        >
          查看 release
        </a>
      </p>
    </div>
  </UiCard>
</template>

<style scoped>
.version-settings {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.version-settings__current {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--cf-space-2);
  font-size: var(--cf-text-sm);
}

.version-settings__label {
  color: var(--cf-text-muted);
}

.version-settings__value {
  min-width: 0;
  padding: 2px var(--cf-space-2);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface-alt);
  font-family: var(--cf-font-mono);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.version-settings__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}

.version-settings__actions :deep(.ui-button) {
  min-height: 32px;
}

.version-settings__hint {
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
}

.version-settings__status {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--cf-space-2);
  font-size: var(--cf-text-sm);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.version-settings__status--update {
  color: var(--cf-info);
}

.version-settings__status--latest {
  color: var(--cf-success);
}

.version-settings__latest {
  color: var(--cf-text-muted);
}

.version-settings__link {
  color: var(--cf-primary);
  text-decoration: underline;
}
</style>
