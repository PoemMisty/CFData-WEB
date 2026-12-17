<script lang="ts">
/** 标签页条目。 */
export interface TabItem {
  label: string
  value: string
  disabled?: boolean
}
</script>

<script setup lang="ts">
import { ref } from 'vue'

const props = defineProps<{
  items: TabItem[]
  modelValue: string
  /**
   * 元素 id 前缀：tab 为 `${idPrefix}-tab-${value}`，
   * 并通过 `aria-controls` 指向 `${idPrefix}-panel-${value}`。
   */
  idPrefix: string
}>()

const emit = defineEmits<{ (event: 'update:modelValue', value: string): void }>()

const tabRefs = ref<HTMLButtonElement[]>([])

/** 选中指定标签。 */
function select(item: TabItem): void {
  if (item.disabled) {
    return
  }
  emit('update:modelValue', item.value)
}

/** 左右方向键在标签间移动焦点并选中，符合 WAI-ARIA tabs 基本行为。 */
function onKeydown(event: KeyboardEvent, index: number): void {
  if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') {
    return
  }
  event.preventDefault()
  const delta = event.key === 'ArrowRight' ? 1 : -1
  const count = props.items.length
  for (let step = 1; step <= count; step += 1) {
    const next = (index + delta * step + count) % count
    const item = props.items[next]
    if (item && !item.disabled) {
      select(item)
      tabRefs.value[next]?.focus()
      return
    }
  }
}
</script>

<template>
  <div class="ui-tabs" role="tablist">
    <button
      v-for="(item, index) in items"
      :key="item.value"
      :id="`${idPrefix}-tab-${item.value}`"
      ref="tabRefs"
      type="button"
      role="tab"
      class="ui-tabs__tab"
      :class="{ 'is-active': item.value === modelValue }"
      :aria-selected="item.value === modelValue"
      :aria-controls="`${idPrefix}-panel-${item.value}`"
      :tabindex="item.value === modelValue ? 0 : -1"
      :disabled="item.disabled"
      @click="select(item)"
      @keydown="onKeydown($event, index)"
    >
      {{ item.label }}
    </button>
  </div>
</template>

<style scoped>
.ui-tabs {
  display: inline-flex;
  gap: var(--cf-space-1);
  padding: var(--cf-space-1);
  background: var(--cf-surface-alt);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-sm);
}

.ui-tabs__tab {
  height: 32px;
  padding: 0 var(--cf-space-3);
  border-radius: var(--cf-radius-xs);
  font-size: var(--cf-text-sm);
  font-weight: 600;
  color: var(--cf-text-muted);
  transition:
    background-color var(--cf-transition-fast),
    color var(--cf-transition-fast),
    box-shadow var(--cf-transition-fast);
}

.ui-tabs__tab:hover:not(:disabled) {
  color: var(--cf-text);
}

.ui-tabs__tab.is-active {
  background: var(--cf-surface);
  color: var(--cf-text);
  box-shadow: var(--cf-shadow-sm);
}

.ui-tabs__tab:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
</style>
