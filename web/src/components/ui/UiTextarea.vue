<script setup lang="ts">
import { useId } from 'vue'

const props = withDefaults(
  defineProps<{
    /** 文本域当前值。 */
    modelValue: string
    /** 字段标签；为空时不渲染 label。 */
    label?: string
    /** 辅助说明；存在错误时让位给错误文本。 */
    hint?: string
    /** 字段级错误文本；非空即进入无效态。 */
    error?: string
    /** 占位文案。 */
    placeholder?: string
    /** 可见行数，决定初始高度。 */
    rows?: number
    /** 是否禁用编辑。 */
    disabled?: boolean
  }>(),
  {
    label: '',
    hint: '',
    error: '',
    placeholder: '',
    rows: 6,
    disabled: false,
  },
)

const emit = defineEmits<{ (event: 'update:modelValue', value: string): void }>()

const inputId = useId()
const hintId = `${inputId}-hint`
const errorId = `${inputId}-error`

/** 把原生输入事件转成 v-model 更新。 */
function handleInput(event: Event): void {
  emit('update:modelValue', (event.target as HTMLTextAreaElement).value)
}
</script>

<template>
  <div class="ui-textarea" :class="{ 'ui-textarea--invalid': !!props.error }">
    <label v-if="label" class="ui-textarea__label" :for="inputId">{{ label }}</label>
    <textarea
      :id="inputId"
      class="ui-textarea__control"
      :value="modelValue"
      :placeholder="placeholder"
      :disabled="disabled"
      :rows="rows"
      :aria-invalid="!!error"
      :aria-describedby="error ? errorId : hint ? hintId : undefined"
      @input="handleInput"
    />
    <p v-if="error" :id="errorId" class="ui-textarea__message ui-textarea__message--error">
      {{ error }}
    </p>
    <p v-else-if="hint" :id="hintId" class="ui-textarea__message">{{ hint }}</p>
  </div>
</template>

<style scoped>
.ui-textarea {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  min-width: 0;
}

.ui-textarea__label {
  font-size: var(--cf-text-sm);
  font-weight: 600;
  color: var(--cf-text);
}

.ui-textarea__control {
  width: 100%;
  min-height: 96px;
  padding: var(--cf-space-2) var(--cf-space-3);
  color: var(--cf-text);
  background: var(--cf-surface);
  border: 1px solid var(--cf-border-control);
  border-radius: var(--cf-radius-sm);
  font-family: var(--cf-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: var(--cf-text-sm);
  line-height: 1.5;
  resize: vertical;
  transition:
    border-color var(--cf-transition-fast),
    box-shadow var(--cf-transition-fast);
}

.ui-textarea__control::placeholder {
  color: var(--cf-text-muted);
  opacity: 0.7;
}

.ui-textarea__control:hover:not(:disabled) {
  border-color: var(--cf-border-control-hover);
}

.ui-textarea__control:focus {
  outline: none;
  border-color: var(--cf-primary);
  box-shadow: 0 0 0 3px var(--cf-primary-soft);
}

.ui-textarea__control:disabled {
  background: var(--cf-surface-alt);
  cursor: not-allowed;
  opacity: 0.7;
}

.ui-textarea--invalid .ui-textarea__control {
  border-color: var(--cf-danger);
}

.ui-textarea--invalid .ui-textarea__control:hover:not(:disabled) {
  border-color: var(--cf-danger);
}

.ui-textarea--invalid .ui-textarea__control:focus {
  box-shadow: 0 0 0 3px var(--cf-danger-soft);
}

.ui-textarea__message {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.ui-textarea__message--error {
  color: var(--cf-danger);
}
</style>
