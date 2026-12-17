<script setup lang="ts">
import { useId } from 'vue'

const props = withDefaults(
  defineProps<{
    /** 当前开关状态；true 为“开启”，false 为“关闭”。 */
    modelValue: boolean
    /** 字段名，同时作为开关的可访问名称。 */
    label: string
    /** 可选的说明文字，展示在控件之后（与 UiInput 的 label→control→hint 顺序一致）。 */
    hint?: string
    /** 是否禁用；禁用时胶囊与字段名均不可点击且不抛出更新事件。 */
    disabled?: boolean
  }>(),
  {
    hint: '',
    disabled: false,
  },
)

const emit = defineEmits<{ (event: 'update:modelValue', value: boolean): void }>()

/** label 与 hint 的唯一 id，用于 aria-labelledby / aria-describedby 关联。 */
const labelId = useId()
const hintId = `${labelId}-hint`

/**
 * 切换开关状态。
 *
 * 禁用时直接返回，避免通过字段名或键盘绕过原生 button 的 disabled 发出更新。
 * 胶囊按钮自身已禁用，但字段名是独立可点击元素，因此这里必须显式拦截。
 */
function toggle(): void {
  if (props.disabled) {
    return
  }
  emit('update:modelValue', !props.modelValue)
}
</script>

<template>
  <div class="ui-switch-field" :class="{ 'is-disabled': disabled }">
    <!--
      双段滑动胶囊：视觉参考顶部主题切换（App.vue .theme-switch）。
      字段名在上、控件按内容宽度（约 120–140px）居中于两段文字之下，提示仍在控件之后。
    -->
    <span :id="labelId" class="ui-switch-field__label" @click="toggle">{{ label }}</span>
    <button
      type="button"
      role="switch"
      class="ui-switch-field__switch"
      :class="{ 'is-checked': modelValue }"
      :aria-checked="modelValue"
      :aria-labelledby="labelId"
      :aria-describedby="hint ? hintId : undefined"
      :disabled="disabled"
      @click="toggle"
    >
      <!-- 滑块位于文字下层，靠 z-index 保证两段文案始终清晰可读。 -->
      <span class="ui-switch-field__thumb" aria-hidden="true" />
      <span
        class="ui-switch-field__segment ui-switch-field__segment--off"
        :class="{ 'is-active': !modelValue }"
      >
        关闭
      </span>
      <span
        class="ui-switch-field__segment ui-switch-field__segment--on"
        :class="{ 'is-active': modelValue }"
      >
        开启
      </span>
    </button>
    <p v-if="hint" :id="hintId" class="ui-switch-field__hint">{{ hint }}</p>
  </div>
</template>

<style scoped>
.ui-switch-field {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: var(--cf-space-2);
  min-width: 0;
}

.ui-switch-field__label {
  font-size: var(--cf-text-sm);
  font-weight: 600;
  color: var(--cf-text);
  cursor: pointer;
  user-select: none;
  transition: color var(--cf-transition-fast);
}

/* 禁用态：字段名降为弱化色，提示不可交互（与胶囊的透明度/光标一致）。 */
.ui-switch-field.is-disabled .ui-switch-field__label {
  color: var(--cf-text-muted);
  cursor: not-allowed;
}

.ui-switch-field__hint {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

/*
 * 胶囊本体：高度固定 32px、宽度由两段文字撑开（fit-content），不再占满整行。
 * 2px 内边距为滑块留出贴边留白；边框与主题切换一致使用 --cf-border。
 */
.ui-switch-field__switch {
  position: relative;
  display: inline-flex;
  align-items: stretch;
  box-sizing: border-box;
  height: 32px;
  padding: 2px;
  gap: 0;
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-full);
  background: var(--cf-surface-alt);
  cursor: pointer;
  transition:
    border-color var(--cf-transition-fast),
    opacity var(--cf-transition-fast);
}

/* 键盘焦点环与主题切换/站点一致：2px 焦点色 + 2px 偏移，不额外放大整块外环。 */
.ui-switch-field__switch:focus-visible {
  outline: 2px solid var(--cf-focus-ring);
  outline-offset: 2px;
}

.ui-switch-field__switch:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

/*
 * 白色滑块：宽/高相对胶囊内边（padding box）各减去 2px 贴边。
 * left:2px + translateX(100%) 后恰好覆盖右半段，与两段等宽文字对齐。
 */
.ui-switch-field__thumb {
  position: absolute;
  top: 2px;
  left: 2px;
  width: calc(50% - 2px);
  height: calc(100% - 4px);
  box-sizing: border-box;
  border-radius: var(--cf-radius-full);
  background: var(--cf-surface);
  box-shadow: var(--cf-shadow-sm);
  transition: transform var(--cf-transition-fast);
  z-index: 0;
  pointer-events: none;
}

.ui-switch-field__switch.is-checked .ui-switch-field__thumb {
  transform: translateX(100%);
}

/* 两段等宽文案：各约 60px，合起来让胶囊约 126px 宽且不撑满整行。 */
.ui-switch-field__segment {
  position: relative;
  z-index: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 60px;
  height: 100%;
  font-size: var(--cf-text-xs);
  font-weight: 500;
  color: var(--cf-text-muted);
  user-select: none;
  transition: color var(--cf-transition-fast);
}

/* 选中段文字加深并加粗，明确当前状态；未选中段保持弱化色。 */
.ui-switch-field__segment.is-active {
  color: var(--cf-text);
  font-weight: 600;
}
</style>
