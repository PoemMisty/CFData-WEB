<script setup lang="ts">
import { nextTick } from 'vue'

const props = withDefaults(
  defineProps<{
    /** 提示语气：warning 用于状态提醒，danger 用于错误。 */
    tone?: 'warning' | 'danger'
    /** 可访问角色；持久状态提示默认 status。 */
    role?: 'status' | 'alert'
    /**
     * 关闭后要聚焦的结果区稳定目标选择器（该目标需可编程聚焦，通常 `tabindex="-1"`）。
     *
     * 关闭按钮触发父组件卸载横幅后，在下一 DOM tick 聚焦该目标，避免焦点落到
     * `body`；省略时不主动移动焦点。
     */
    closeFocusTarget?: string
  }>(),
  { tone: 'warning', role: 'status' },
)

const emit = defineEmits<{
  /** 点击关闭按钮时触发；由使用方清除提示状态。 */
  (event: 'close'): void
}>()

/**
 * 关闭横幅并把焦点交还给结果区稳定目标。
 *
 * 先触发 `close` 让父组件清除提示状态，`await nextTick()` 等待横幅按 `v-if`
 * 卸载后再聚焦目标；目标缺失或已失效时静默跳过，不抛出异常。
 */
async function close(): Promise<void> {
  emit('close')
  await nextTick()
  if (!props.closeFocusTarget) {
    return
  }
  const target = document.querySelector<HTMLElement>(props.closeFocusTarget)
  if (target && target.isConnected) {
    target.focus({ preventScroll: true })
  }
}
</script>

<template>
  <div
    class="ui-notice-banner"
    :class="`ui-notice-banner--${tone}`"
    :role="role"
  >
    <p class="ui-notice-banner__message">
      <slot />
    </p>
    <button
      type="button"
      class="ui-notice-banner__close"
      aria-label="关闭状态提示"
      @click="close"
    >
      <span aria-hidden="true">×</span>
    </button>
  </div>
</template>

<style scoped>
.ui-notice-banner {
  display: flex;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
  padding: var(--cf-space-3) var(--cf-space-4);
  border: 1px solid var(--cf-warning);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-warning-soft);
  color: var(--cf-warning);
  font-size: var(--cf-text-sm);
  line-height: var(--cf-leading-normal);
}

.ui-notice-banner--danger {
  border-color: var(--cf-danger);
  background: var(--cf-danger-soft);
  color: var(--cf-danger);
}

.ui-notice-banner__message {
  flex: 1 1 220px;
  min-width: 0;
  margin: 0;
  overflow-wrap: anywhere;
}

.ui-notice-banner__close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  width: 28px;
  height: 28px;
  margin: -4px -6px -4px 0;
  padding: 0;
  border: 1px solid currentColor;
  border-radius: var(--cf-radius-full);
  background: transparent;
  color: inherit;
  font-size: 16px;
  line-height: 1;
  cursor: pointer;
}

.ui-notice-banner__close:hover {
  background: var(--cf-surface);
}

.ui-notice-banner__close:focus-visible {
  outline: 2px solid var(--cf-focus-ring);
  outline-offset: 2px;
}
</style>
