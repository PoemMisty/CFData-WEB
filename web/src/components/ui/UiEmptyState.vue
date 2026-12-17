<script setup lang="ts">
withDefaults(
  defineProps<{
    title: string
    description?: string
  }>(),
  {
    description: '',
  },
)
</script>

<template>
  <div class="ui-empty">
    <div class="ui-empty__icon" aria-hidden="true">
      <slot name="icon">
        <svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.4">
          <rect x="8" y="10" width="32" height="28" rx="6" />
          <path d="M8 18h32" />
          <path d="M16 26h10" stroke-linecap="round" />
          <path d="M16 32h16" stroke-linecap="round" />
        </svg>
      </slot>
    </div>
    <h3 class="ui-empty__title">{{ title }}</h3>
    <p v-if="description" class="ui-empty__description">{{ description }}</p>
    <div v-if="$slots.action" class="ui-empty__action">
      <slot name="action" />
    </div>
    <slot />
  </div>
</template>

<style scoped>
.ui-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: var(--cf-space-3);
  padding: var(--cf-space-8) var(--cf-space-4);
}

.ui-empty__icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 64px;
  height: 64px;
  margin-bottom: var(--cf-space-1);
  border-radius: var(--cf-radius-lg);
  color: var(--cf-primary);
  background: var(--cf-primary-soft);
}

.ui-empty__icon :deep(svg) {
  width: 32px;
  height: 32px;
}

.ui-empty__title {
  font-size: var(--cf-text-lg);
}

.ui-empty__description {
  max-width: 44ch;
  font-size: var(--cf-text-sm);
}

/* action slot 可能含多个操作按钮：作为弹性容器统一提供间距，窄屏自动换行且保持居中。 */
.ui-empty__action {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: var(--cf-space-3);
  max-width: 100%;
  margin-top: var(--cf-space-2);
}
</style>
