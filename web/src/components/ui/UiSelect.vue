<script lang="ts">
/** 下拉选项。 */
export interface SelectOption {
  label: string
  value: string
  disabled?: boolean
}
</script>

<script setup lang="ts">
import { computed, useId } from 'vue'

const props = withDefaults(
  defineProps<{
    modelValue: string
    options: SelectOption[]
    label?: string
    hint?: string
    error?: string
    placeholder?: string
    disabled?: boolean
    /**
     * 非空不匹配值的兜底展示文案生成器。
     *
     * `modelValue` 不在 `options` 中（如后端持久化的旧值/非法端口）时，渲染
     * 原生 `disabled` 选项展示该文案并保留原值，避免静默落空或误显首项；
     * 省略时使用“不支持的选项：<value>”。
     */
    fallbackLabel?: (value: string) => string
  }>(),
  {
    label: '',
    hint: '',
    error: '',
    placeholder: '',
    disabled: false,
    fallbackLabel: (value: string) => `不支持的选项：${value}`,
  },
)

const emit = defineEmits<{ (event: 'update:modelValue', value: string): void }>()

const selectId = useId()
const hintId = `${selectId}-hint`
const errorId = `${selectId}-error`

/** 当前值是否与某个选项匹配；空值交给 placeholder 处理，不追加兜底项。 */
const matched = computed(
  () =>
    props.modelValue === '' || props.options.some((option) => option.value === props.modelValue),
)

/** 不匹配值的可见兜底文案。 */
const fallbackText = computed(() => props.fallbackLabel(props.modelValue))

/** 把原生 change 事件转为 v-model 更新。 */
function handleChange(event: Event): void {
  emit('update:modelValue', (event.target as HTMLSelectElement).value)
}
</script>

<template>
  <div class="ui-select" :class="{ 'ui-select--invalid': !!props.error }">
    <label v-if="label" class="ui-select__label" :for="selectId">{{ label }}</label>
    <div class="ui-select__wrap">
      <select
        :id="selectId"
        class="ui-select__control"
        :value="modelValue"
        :disabled="disabled"
        :aria-invalid="!!error"
        :aria-describedby="error ? errorId : hint ? hintId : undefined"
        @change="handleChange"
      >
        <option v-if="placeholder" value="" disabled>{{ placeholder }}</option>
        <option v-if="!matched" :value="modelValue" disabled>{{ fallbackText }}</option>
        <option
          v-for="option in options"
          :key="option.value"
          :value="option.value"
          :disabled="option.disabled"
        >
          {{ option.label }}
        </option>
      </select>
      <span class="ui-select__chevron" aria-hidden="true" />
    </div>
    <p v-if="error" :id="errorId" class="ui-select__message ui-select__message--error">
      {{ error }}
    </p>
    <p v-else-if="hint" :id="hintId" class="ui-select__message">{{ hint }}</p>
  </div>
</template>

<style scoped>
.ui-select {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  min-width: 0;
}

.ui-select__label {
  font-size: var(--cf-text-sm);
  font-weight: 600;
  color: var(--cf-text);
}

.ui-select__wrap {
  position: relative;
}

.ui-select__control {
  height: 40px;
  width: 100%;
  appearance: none;
  padding: 0 var(--cf-space-8) 0 var(--cf-space-3);
  color: var(--cf-text);
  background: var(--cf-surface);
  border: 1px solid var(--cf-border-control);
  border-radius: var(--cf-radius-sm);
  cursor: pointer;
  transition:
    border-color var(--cf-transition-fast),
    box-shadow var(--cf-transition-fast);
}

.ui-select__control:hover:not(:disabled) {
  border-color: var(--cf-border-control-hover);
}

.ui-select__control:focus {
  outline: none;
  border-color: var(--cf-primary);
  box-shadow: 0 0 0 3px var(--cf-primary-soft);
}

.ui-select__control:disabled {
  background: var(--cf-surface-alt);
  cursor: not-allowed;
  opacity: 0.7;
}

.ui-select__chevron {
  position: absolute;
  top: 50%;
  right: var(--cf-space-3);
  width: 8px;
  height: 8px;
  border-right: 2px solid var(--cf-text-muted);
  border-bottom: 2px solid var(--cf-text-muted);
  transform: translateY(-70%) rotate(45deg);
  pointer-events: none;
}

.ui-select--invalid .ui-select__control {
  border-color: var(--cf-danger);
}

/* 无效态 hover 仍需 danger：提高优先级，避免被通用 :hover 规则覆盖。 */
.ui-select--invalid .ui-select__control:hover:not(:disabled) {
  border-color: var(--cf-danger);
}

.ui-select__message {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.ui-select__message--error {
  color: var(--cf-danger);
}
</style>
