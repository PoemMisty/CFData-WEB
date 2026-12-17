<script setup lang="ts">
import type { ToastItem } from '../../stores/toast'

defineProps<{ toast: ToastItem }>()
const emit = defineEmits<{ (event: 'dismiss', id: number): void }>()
</script>

<template>
  <div
    class="ui-toast"
    :class="`ui-toast--${toast.tone}`"
    :role="toast.tone === 'error' ? 'alert' : 'status'"
  >
    <span class="ui-toast__marker" aria-hidden="true" />
    <p class="ui-toast__message">{{ toast.message }}</p>
    <button
      type="button"
      class="ui-toast__close"
      aria-label="关闭提示"
      @click="emit('dismiss', toast.id)"
    >
      <span aria-hidden="true">×</span>
    </button>
  </div>
</template>

<style scoped>
.ui-toast {
  display: flex;
  align-items: flex-start;
  gap: var(--cf-space-3);
  min-width: 260px;
  max-width: min(420px, calc(100vw - 32px));
  padding: var(--cf-space-3) var(--cf-space-4);
  background: var(--cf-elevated);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-md);
  box-shadow: var(--cf-shadow-lg);
}

.ui-toast__marker {
  width: 8px;
  height: 8px;
  margin-top: 7px;
  flex: none;
  border-radius: var(--cf-radius-full);
  background: var(--cf-info);
}

.ui-toast--success .ui-toast__marker {
  background: var(--cf-success);
}

.ui-toast--error .ui-toast__marker {
  background: var(--cf-danger);
}

.ui-toast__message {
  flex: 1 1 auto;
  min-width: 0;
  font-size: var(--cf-text-sm);
  color: var(--cf-text);
  overflow-wrap: anywhere;
}

.ui-toast__close {
  flex: none;
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--cf-radius-xs);
  font-size: 18px;
  line-height: 1;
  color: var(--cf-text-muted);
}

.ui-toast__close:hover {
  background: var(--cf-surface-alt);
  color: var(--cf-text);
}
</style>
