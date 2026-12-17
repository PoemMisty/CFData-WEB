<script setup lang="ts">
import { useId } from 'vue'

const props = withDefaults(
  defineProps<{
    /** 当前开关状态。 */
    modelValue: boolean
    /** 字段名，同时作为开关的可访问名称。 */
    label?: string
    /** 可选说明，展示在开关下方；全站表单字段统一要求提供。 */
    hint?: string
    /** 是否禁用。 */
    disabled?: boolean
  }>(),
  {
    label: '',
    hint: '',
    disabled: false,
  },
)

const emit = defineEmits<{ (event: 'update:modelValue', value: boolean): void }>()

/** label 与 hint 的唯一 id，用于 aria-labelledby / aria-describedby 关联。 */
const labelId = useId()
const hintId = `${labelId}-hint`

/** 切换开关状态。 */
function toggle(): void {
  if (props.disabled) {
    return
  }
  emit('update:modelValue', !props.modelValue)
}
</script>

<template>
  <div class="ui-switch">
    <div class="ui-switch__row">
      <button
        type="button"
        role="switch"
        class="ui-switch__control"
        :class="{ 'is-checked': modelValue }"
        :aria-checked="modelValue"
        :aria-labelledby="label ? labelId : undefined"
        :aria-describedby="hint ? hintId : undefined"
        :disabled="disabled"
        @click="toggle"
      >
        <span class="ui-switch__thumb" aria-hidden="true" />
      </button>
      <span
        v-if="label"
        :id="labelId"
        class="ui-switch__label"
        :class="{ 'is-disabled': disabled }"
        @click="toggle"
      >
        {{ label }}
      </span>
    </div>
    <p v-if="hint" :id="hintId" class="ui-switch__hint">{{ hint }}</p>
  </div>
</template>

<style scoped>
.ui-switch {
  display: inline-flex;
  flex-direction: column;
  align-items: flex-start;
  gap: var(--cf-space-2);
  min-width: 0;
}

.ui-switch__row {
  display: inline-flex;
  align-items: center;
  gap: var(--cf-space-3);
}

.ui-switch__hint {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.ui-switch__control {
  position: relative;
  width: 44px;
  height: 24px;
  flex: none;
  /* 可见边界：OFF 轨道用 --cf-border-control 填充并提供 1px 同色边框，
   * 使白色拇指对轨道 ≥3:1（WCAG 1.4.11）；ON 仍以 accent 填充。 */
  border: 1px solid var(--cf-border-control);
  box-sizing: border-box;
  border-radius: var(--cf-radius-full);
  background: var(--cf-border-control);
  transition: background-color var(--cf-transition-fast);
}

.ui-switch__control.is-checked {
  background: var(--cf-switch-on);
  border-color: var(--cf-switch-on);
}

.ui-switch__control:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.ui-switch__thumb {
  position: absolute;
  top: 2px;
  left: 2px;
  width: 18px;
  height: 18px;
  box-sizing: border-box;
  /* 1px 边界让拇指轮廓可辨识（颜色与轨道同为 control 色，靠白色填充对比）。 */
  border: 1px solid var(--cf-border-control);
  border-radius: var(--cf-radius-full);
  background: var(--cf-control-knob);
  box-shadow: var(--cf-shadow-sm);
  transition: transform var(--cf-transition-fast);
}

.ui-switch__control.is-checked .ui-switch__thumb {
  border-color: var(--cf-switch-on);
  transform: translateX(20px);
}

.ui-switch__label {
  font-size: var(--cf-text-sm);
  color: var(--cf-text);
  cursor: pointer;
  user-select: none;
}

.ui-switch__label.is-disabled {
  color: var(--cf-text-muted);
  cursor: not-allowed;
  opacity: 0.7;
}
</style>
