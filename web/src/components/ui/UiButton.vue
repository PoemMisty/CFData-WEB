<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import UiSpinner from './UiSpinner.vue'

/** 按钮外观。 */
type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger'
/** 按钮尺寸。 */
type ButtonSize = 'sm' | 'md'
/** 原生按钮类型。 */
type ButtonType = 'button' | 'submit' | 'reset'

const props = withDefaults(
  defineProps<{
    variant?: ButtonVariant
    size?: ButtonSize
    type?: ButtonType
    loading?: boolean
    disabled?: boolean
  }>(),
  {
    variant: 'primary',
    size: 'md',
    type: 'button',
    loading: false,
    disabled: false,
  },
)

const emit = defineEmits<{ (event: 'click', payload: MouseEvent): void }>()

/** loading 期间同样视为禁用，避免重复提交。 */
const isDisabled = computed(() => props.disabled || props.loading)

/** 按钮根元素，用于 loading 前后恢复焦点。 */
const buttonEl = ref<HTMLButtonElement | null>(null)

/** 本次点击是否由键盘（click.detail===0）激活；仅键盘路径在 loading 结束后回焦。 */
let keyboardActivated = false
/** loading 开始时按钮持有焦点且允许结束后恢复。 */
let shouldRestoreFocus = false
/** loading 期间是否在按钮外发生 pointerdown（用户主动点击背景/其它区域）。 */
let pointerMovedAway = false
/** loading 期间挂载的 document pointerdown 监听（捕获阶段）。 */
let pointerListener: ((event: PointerEvent) => void) | null = null

/** 判断 pointerdown 目标是否位于按钮之外。 */
function isOutsideButton(target: EventTarget | null): boolean {
  return !(target instanceof Node && buttonEl.value?.contains(target))
}

/** 移除背景 pointerdown 监听（幂等）。 */
function detachPointerListener(): void {
  if (pointerListener) {
    document.removeEventListener('pointerdown', pointerListener, true)
    pointerListener = null
  }
}

// flush 默认为 pre：在 DOM 更新（disabled 生效）前记录焦点与激活来源。
watch(
  () => props.loading,
  (loading) => {
    if (loading) {
      // 仅键盘激活且按钮仍持有焦点才视为“应恢复”；用户主动移焦不抢回。
      shouldRestoreFocus = keyboardActivated && document.activeElement === buttonEl.value
      keyboardActivated = false
      pointerMovedAway = false
      detachPointerListener()
      pointerListener = (event) => {
        if (isOutsideButton(event.target)) {
          pointerMovedAway = true
        }
      }
      document.addEventListener('pointerdown', pointerListener, true)
      return
    }
    detachPointerListener()
    if (!shouldRestoreFocus) {
      return
    }
    shouldRestoreFocus = false
    // 用户点击背景（pointerdown 在按钮外）即视为主动移焦，不夺回。
    if (pointerMovedAway) {
      pointerMovedAway = false
      return
    }
    void nextTick(() => {
      // 仅当焦点仍在 body（未 Tab/点击其它可聚焦项）时恢复。
      if (document.activeElement === document.body) {
        buttonEl.value?.focus()
      }
    })
  },
)

// 组件卸载时移除可能残留的 document 监听。
onBeforeUnmount(detachPointerListener)

/** 拦截禁用/加载中的点击，否则记录激活来源并向上抛出。 */
function handleClick(event: MouseEvent): void {
  if (isDisabled.value) {
    event.preventDefault()
    return
  }
  // detail===0 表示键盘（Enter/Space）或程序化触发；鼠标点击为 >=1。
  keyboardActivated = event.detail === 0
  emit('click', event)
}
</script>

<template>
  <button
    ref="buttonEl"
    :type="type"
    class="ui-button"
    :class="[`ui-button--${variant}`, `ui-button--${size}`, { 'ui-button--loading': loading }]"
    :disabled="isDisabled"
    :aria-busy="loading"
    @click="handleClick"
  >
    <UiSpinner v-if="loading" size="sm" class="ui-button__spinner" />
    <span class="ui-button__content"><slot /></span>
  </button>
</template>

<style scoped>
.ui-button {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: var(--cf-space-2);
  border-radius: var(--cf-radius-sm);
  border: 1px solid transparent;
  font-weight: 600;
  line-height: 1;
  white-space: nowrap;
  transition:
    background-color var(--cf-transition-fast),
    border-color var(--cf-transition-fast),
    color var(--cf-transition-fast),
    box-shadow var(--cf-transition-fast),
    transform var(--cf-transition-fast);
}

.ui-button:active:not(:disabled) {
  transform: translateY(1px);
}

.ui-button:disabled {
  cursor: not-allowed;
  opacity: 0.6;
}

/*
 * loading 时按钮本身保持不透明：避免整体 opacity 把 spinner 与按钮背景一起
 * 合成到页面背景上导致对比度跌破 3:1。
 */
.ui-button.ui-button--loading:disabled {
  opacity: 1;
}

.ui-button--sm {
  height: 32px;
  padding: 0 var(--cf-space-3);
  font-size: var(--cf-text-sm);
}

.ui-button--md {
  height: 40px;
  padding: 0 var(--cf-space-4);
  font-size: var(--cf-text-sm);
}

.ui-button--primary {
  background: var(--cf-primary);
  color: var(--cf-primary-contrast);
  box-shadow: var(--cf-shadow-sm);
}

.ui-button--primary:hover:not(:disabled) {
  background: var(--cf-primary-hover);
}

.ui-button--primary:active:not(:disabled) {
  background: var(--cf-primary-active);
}

.ui-button--secondary {
  background: var(--cf-surface);
  color: var(--cf-text);
  border-color: var(--cf-border);
}

.ui-button--secondary:hover:not(:disabled) {
  border-color: var(--cf-border-strong);
  background: var(--cf-surface-alt);
}

.ui-button--ghost {
  background: transparent;
  color: var(--cf-text-muted);
}

.ui-button--ghost:hover:not(:disabled) {
  background: var(--cf-surface-alt);
  color: var(--cf-text);
}

.ui-button--danger {
  background: var(--cf-danger);
  color: var(--cf-danger-contrast);
  box-shadow: var(--cf-shadow-sm);
}

.ui-button--danger:hover:not(:disabled) {
  filter: brightness(1.05);
}

/* loading 时 spinner 绝对定位，内容仅透明保留占位，保证外宽/高度与空闲态一致。 */
.ui-button__spinner {
  position: absolute;
  top: 50%;
  left: 50%;
  transform: translate(-50%, -50%);
  flex: none;
}

/* 实心主色/危险按钮：顶弧用 contrast 前景色，轨道用专用高对比令牌。 */
.ui-button--primary .ui-button__spinner {
  --cf-spinner-arc: var(--cf-primary-contrast);
  --cf-spinner-track: var(--cf-spinner-track-on-solid);
}

.ui-button--danger .ui-button__spinner {
  --cf-spinner-arc: var(--cf-danger-contrast);
  --cf-spinner-track: var(--cf-spinner-track-on-solid);
}

.ui-button--loading .ui-button__content {
  opacity: 0;
}

.ui-button__content {
  display: inline-flex;
  align-items: center;
  gap: var(--cf-space-2);
}
</style>
