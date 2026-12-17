<script setup lang="ts">
import { ref, watch } from 'vue'
import UiInput from '../ui/UiInput.vue'

const props = withDefaults(
  defineProps<{
    /** 数值；null 表示输入为空或当前文本不是合法数字。 */
    modelValue: number | null
    label?: string
    hint?: string
    error?: string
    min?: number
    max?: number
    step?: number | string
    disabled?: boolean
    placeholder?: string
    /** 点路径，渲染为 data-path，便于测试定位。 */
    path?: string
  }>(),
  {
    label: '',
    hint: '',
    error: '',
    step: 'any',
    disabled: false,
    placeholder: '',
    path: '',
  },
)

const emit = defineEmits<{ (event: 'update:modelValue', value: number | null): void }>()

/**
 * 输入框原始文本。
 *
 * 不能用“数值 → 字符串”单向派生：用户输入 `-`、`1.` 等中间态会被立即规范化，
 * 导致光标跳动。这里保留原始文本，仅在外部值变化且与当前文本不一致时同步。
 */
const raw = ref(props.modelValue === null ? '' : String(props.modelValue))

/** 解析文本：空或非法均返回 null，绝不静默转为 0。 */
function parseNumber(text: string): number | null {
  const trimmed = text.trim()
  if (trimmed === '') {
    return null
  }
  const parsed = Number(trimmed)
  return Number.isFinite(parsed) ? parsed : null
}

watch(
  () => props.modelValue,
  (next) => {
    // 文本已表示同一数值时保留用户输入，避免格式化打断编辑。
    if (parseNumber(raw.value) === next) {
      return
    }
    raw.value = next === null ? '' : String(next)
  },
)

/** 输入变化：保留原始文本，向上抛出解析值或 null。 */
function handleInput(value: string): void {
  raw.value = value
  emit('update:modelValue', parseNumber(value))
}
</script>

<template>
  <div class="number-field" :data-path="path || undefined">
    <UiInput
      :model-value="raw"
      type="number"
      :label="label"
      :hint="hint"
      :error="error"
      :min="min"
      :max="max"
      :step="step"
      :disabled="disabled"
      :placeholder="placeholder"
      inputmode="decimal"
      @update:model-value="handleInput"
    />
  </div>
</template>

<style scoped>
.number-field {
  min-width: 0;
}
</style>
