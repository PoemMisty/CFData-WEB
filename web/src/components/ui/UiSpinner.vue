<script setup lang="ts">
/** 加载指示器尺寸。 */
type SpinnerSize = 'sm' | 'md' | 'lg'

withDefaults(defineProps<{ size?: SpinnerSize; label?: string }>(), {
  size: 'md',
  label: '加载中',
})
</script>

<template>
  <span class="ui-spinner" :class="`ui-spinner--${size}`" role="status" :aria-label="label">
    <span class="ui-spinner__circle" aria-hidden="true" />
  </span>
</template>

<style scoped>
.ui-spinner {
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.ui-spinner__circle {
  display: block;
  border-radius: var(--cf-radius-full);
  border-style: solid;
  border-color: var(--cf-spinner-track, var(--cf-border-control-hover));
  border-top-color: var(--cf-spinner-arc, var(--cf-primary));
  animation: ui-spinner-rotate 720ms linear infinite;
}

.ui-spinner--sm .ui-spinner__circle {
  width: 14px;
  height: 14px;
  border-width: 2px;
}

.ui-spinner--md .ui-spinner__circle {
  width: 20px;
  height: 20px;
  border-width: 2px;
}

.ui-spinner--lg .ui-spinner__circle {
  width: 28px;
  height: 28px;
  border-width: 3px;
}

/*
 * 加载指示器属于必要的反馈动画：在 reduce-motion 下仍保持旋转，避免用户把
 * “静止的圆环”误判为卡死。全局 reduce-motion 规则用 `*` + !important 把动画
 * 压到 0.001ms/1 次；这里用特异性更高的类选择器 + !important 覆盖回无限旋转，
 * 其余动效继续遵守 reduce-motion，不在此处改动。
 */
@media (prefers-reduced-motion: reduce) {
  .ui-spinner__circle {
    animation-duration: 720ms !important;
    animation-iteration-count: infinite !important;
  }
}

@keyframes ui-spinner-rotate {
  to {
    transform: rotate(360deg);
  }
}
</style>
