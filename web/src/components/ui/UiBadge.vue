<script setup lang="ts">
/** 徽标语气。 */
type BadgeTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info'

withDefaults(defineProps<{ tone?: BadgeTone; dot?: boolean }>(), {
  tone: 'neutral',
  dot: false,
})
</script>

<template>
  <span class="ui-badge" :class="`ui-badge--${tone}`">
    <span v-if="dot" class="ui-badge__dot" aria-hidden="true" />
    <slot />
  </span>
</template>

<style scoped>
.ui-badge {
  display: inline-flex;
  align-items: center;
  gap: var(--cf-space-2);
  height: 24px;
  padding: 0 var(--cf-space-3);
  border-radius: var(--cf-radius-full);
  font-size: var(--cf-text-xs);
  font-weight: 600;
  line-height: 1;
  white-space: nowrap;
  border: 1px solid transparent;
}

.ui-badge__dot {
  width: 6px;
  height: 6px;
  border-radius: var(--cf-radius-full);
  background: currentColor;
}

.ui-badge--neutral {
  color: var(--cf-text-muted);
  background: var(--cf-surface-alt);
  border-color: var(--cf-border);
}

.ui-badge--success {
  color: var(--cf-success);
  background: var(--cf-success-soft);
}

.ui-badge--warning {
  color: var(--cf-warning);
  background: var(--cf-warning-soft);
}

.ui-badge--danger {
  color: var(--cf-danger);
  background: var(--cf-danger-soft);
}

.ui-badge--info {
  color: var(--cf-info);
  background: var(--cf-info-soft);
}
</style>
