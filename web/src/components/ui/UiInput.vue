<script setup lang="ts">
import { useId } from 'vue'

const props = withDefaults(
  defineProps<{
    modelValue: string
    label?: string
    hint?: string
    error?: string
    type?: 'text' | 'password' | 'number' | 'url' | 'email' | 'search'
    placeholder?: string
    disabled?: boolean
    autocomplete?: string
    /** 原生数字输入下限（仅 type=number 生效，透传给 input）。 */
    min?: number
    /** 原生数字输入上限。 */
    max?: number
    /** 原生步进值；可传 "any" 或小数。 */
    step?: number | string
    /** 移动端键盘提示，如 decimal。 */
    inputmode?: 'none' | 'text' | 'tel' | 'url' | 'email' | 'numeric' | 'decimal' | 'search'
  }>(),
  {
    label: '',
    hint: '',
    error: '',
    type: 'text',
    placeholder: '',
    disabled: false,
    autocomplete: 'off',
  },
)

const emit = defineEmits<{ (event: 'update:modelValue', value: string): void }>()

const inputId = useId()
const hintId = `${inputId}-hint`
const errorId = `${inputId}-error`

/** 把原生输入事件转为 v-model 更新。 */
function handleInput(event: Event): void {
  emit('update:modelValue', (event.target as HTMLInputElement).value)
}
</script>

<template>
  <div class="ui-input" :class="{ 'ui-input--invalid': !!props.error }">
    <label v-if="label" class="ui-input__label" :for="inputId">{{ label }}</label>
    <input
      :id="inputId"
      class="ui-input__control"
      :type="type"
      :value="modelValue"
      :placeholder="placeholder"
      :disabled="disabled"
      :autocomplete="autocomplete"
      :min="min"
      :max="max"
      :step="step"
      :inputmode="inputmode"
      :aria-invalid="!!error"
      :aria-describedby="error ? errorId : hint ? hintId : undefined"
      @input="handleInput"
    />
    <p v-if="error" :id="errorId" class="ui-input__message ui-input__message--error">
      {{ error }}
    </p>
    <p v-else-if="hint" :id="hintId" class="ui-input__message">{{ hint }}</p>
  </div>
</template>

<style scoped>
.ui-input {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  min-width: 0;
}

.ui-input__label {
  font-size: var(--cf-text-sm);
  font-weight: 600;
  color: var(--cf-text);
}

.ui-input__control {
  height: 40px;
  width: 100%;
  padding: 0 var(--cf-space-3);
  color: var(--cf-text);
  background: var(--cf-surface);
  border: 1px solid var(--cf-border-control);
  border-radius: var(--cf-radius-sm);
  transition:
    border-color var(--cf-transition-fast),
    box-shadow var(--cf-transition-fast);
}

.ui-input__control::placeholder {
  color: var(--cf-text-muted);
  opacity: 0.7;
}

.ui-input__control:hover:not(:disabled) {
  border-color: var(--cf-border-control-hover);
}

.ui-input__control:focus {
  outline: none;
  border-color: var(--cf-primary);
  box-shadow: 0 0 0 3px var(--cf-primary-soft);
}

.ui-input__control:disabled {
  background: var(--cf-surface-alt);
  cursor: not-allowed;
  opacity: 0.7;
}

.ui-input--invalid .ui-input__control {
  border-color: var(--cf-danger);
}

/* 无效态 hover 仍需 danger：提高优先级，避免被通用 :hover 规则覆盖。 */
.ui-input--invalid .ui-input__control:hover:not(:disabled) {
  border-color: var(--cf-danger);
}

.ui-input--invalid .ui-input__control:focus {
  box-shadow: 0 0 0 3px var(--cf-danger-soft);
}

.ui-input__message {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.ui-input__message--error {
  color: var(--cf-danger);
}
</style>
