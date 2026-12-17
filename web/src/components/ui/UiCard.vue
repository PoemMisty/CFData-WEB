<script setup lang="ts">
/** 卡片容器：可选用标题/副标题或 header 插槽，body 默认插槽，footer 插槽。 */
withDefaults(
  defineProps<{
    title?: string
    subtitle?: string
    elevated?: boolean
    padding?: 'none' | 'sm' | 'md'
  }>(),
  {
    title: '',
    subtitle: '',
    elevated: false,
    padding: 'md',
  },
)
</script>

<template>
  <section class="ui-card" :class="{ 'ui-card--elevated': elevated }">
    <header v-if="title || subtitle || $slots.header" class="ui-card__header">
      <slot name="header">
        <div class="ui-card__titles">
          <h3 v-if="title" class="ui-card__title">{{ title }}</h3>
          <p v-if="subtitle" class="ui-card__subtitle">{{ subtitle }}</p>
        </div>
      </slot>
      <div v-if="$slots.actions" class="ui-card__actions">
        <slot name="actions" />
      </div>
    </header>

    <div class="ui-card__body" :class="`ui-card__body--${padding}`">
      <slot />
    </div>

    <footer v-if="$slots.footer" class="ui-card__footer">
      <slot name="footer" />
    </footer>
  </section>
</template>

<style scoped>
.ui-card {
  display: flex;
  flex-direction: column;
  background: var(--cf-surface);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-lg);
  overflow: hidden;
}

.ui-card--elevated {
  box-shadow: var(--cf-shadow-md);
  border-color: transparent;
}

.ui-card__header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--cf-space-4);
  padding: var(--cf-space-5) var(--cf-space-5) 0;
}

.ui-card__titles {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-1);
  min-width: 0;
}

.ui-card__title {
  font-size: var(--cf-text-lg);
}

.ui-card__subtitle {
  font-size: var(--cf-text-sm);
}

.ui-card__actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
  flex: none;
}

.ui-card__body {
  flex: 1 1 auto;
  min-width: 0;
}

.ui-card__body--none {
  padding: 0;
}

.ui-card__body--sm {
  padding: var(--cf-space-3) var(--cf-space-4);
}

.ui-card__body--md {
  padding: var(--cf-space-5);
}

.ui-card__header + .ui-card__body {
  padding-top: var(--cf-space-4);
}

.ui-card__footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: var(--cf-space-3);
  padding: var(--cf-space-4) var(--cf-space-5);
  border-top: 1px solid var(--cf-border);
  background: var(--cf-surface-alt);
}
</style>
