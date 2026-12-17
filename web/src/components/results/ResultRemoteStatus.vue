<script setup lang="ts">
import type { RemoteResultPayload } from '../../lib/ws/protocol'
import UiBadge from '../ui/UiBadge.vue'

defineProps<{
  /** 最近一次上传结果。 */
  result: RemoteResultPayload
}>()

const emit = defineEmits<{ (event: 'copy-url', url: string): void }>()

/** 复制成功上传返回的 URL。 */
function copyUrl(url: string): void {
  emit('copy-url', url)
}
</script>

<template>
  <div
    class="result-export__remote"
    :class="result.success ? 'is-success' : 'is-error'"
    :role="result.success ? 'status' : 'alert'"
  >
    <div class="result-export__remote-head">
      <UiBadge :tone="result.success ? 'success' : 'danger'">
        {{ result.success ? '上传成功' : '上传失败' }}
      </UiBadge>
      <span class="result-export__remote-message">{{ result.message }}</span>
    </div>
    <div v-if="result.success && result.url" class="result-export__remote-url">
      <code>{{ result.url }}</code>
      <button
        type="button"
        class="result-export__copy-url"
        @click="copyUrl(result.url!)"
      >
        复制链接
      </button>
    </div>
  </div>
</template>

<style scoped>
.result-export__remote {
  padding: var(--cf-space-2) var(--cf-space-3);
  border-radius: var(--cf-radius-sm);
  font-size: var(--cf-text-sm);
}

.result-export__remote.is-success {
  background: var(--cf-success-soft);
}

.result-export__remote.is-error {
  background: var(--cf-danger-soft);
}

.result-export__remote-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-2);
}

.result-export__remote-url {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-2);
  margin-top: var(--cf-space-2);
}

.result-export__remote-url code {
  word-break: break-all;
  color: var(--cf-text);
}

.result-export__copy-url {
  min-height: 24px;
  padding: 0 var(--cf-space-2);
  border: 1px solid var(--cf-border-control);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface);
  color: var(--cf-text);
  font-size: var(--cf-text-xs);
}
</style>
