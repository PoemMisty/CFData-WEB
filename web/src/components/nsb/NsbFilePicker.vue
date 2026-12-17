<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { readNSBUploadFiles } from '../../lib/nsbFile'
import UiButton from '../ui/UiButton.vue'

const props = withDefaults(
  defineProps<{
    /** 已选文件名（逗号分隔），仅用于展示；空表示未选。 */
    fileName?: string
    /** 字段标签。 */
    label?: string
    /** 辅助说明；存在错误时让位给错误文本。 */
    hint?: string
    /** 外部字段级错误（如校验要求必选或文件超限）。 */
    error?: string
    /** 是否禁用选择。 */
    disabled?: boolean
    /** 是否允许多选。 */
    multiple?: boolean
  }>(),
  {
    fileName: '',
    label: '选择文件',
    hint: '',
    error: '',
    disabled: false,
    multiple: true,
  },
)

const emit = defineEmits<{
  (event: 'select', payload: { text: string; fileName: string }): void
  (event: 'error', message: string): void
}>()

/** 与后端格式能力对齐的可选文件类型。 */
const ACCEPT = '.txt,.csv,.list,.conf,.ini,.yaml,.yml,.json,.md,.log,text/*'

const inputRef = ref<HTMLInputElement | null>(null)
const localError = ref('')
const inputId = useId()
const messageId = `${inputId}-message`

/** 外部错误优先，其次本地读取/大小错误。 */
const message = computed(() => props.error || localError.value)

/** 已选文件名切片，用于渲染 chips；空串时为空数组。 */
const chips = computed(() =>
  props.fileName
    .split(', ')
    .map((name) => name.trim())
    .filter((name) => name !== ''),
)

// 外部清空已选文件（如切换输入模式）时同步重置原生 input，便于再次选择同一文件。
watch(
  () => props.fileName,
  (name) => {
    if (name === '' && inputRef.value) {
      inputRef.value.value = ''
    }
  },
)

/** 触发隐藏的原生文件选择框。 */
function openPicker(): void {
  if (props.disabled) {
    return
  }
  inputRef.value?.click()
}

/** 原生 change：读取选中文件并向上抛出规范化后的文本。 */
async function handleChange(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const files = Array.from(input.files ?? [])
  if (files.length === 0) {
    emit('select', { text: '', fileName: '' })
    return
  }
  const result = await readNSBUploadFiles(files)
  if (result.error) {
    localError.value = result.error
    // 只抛 error，不同时抛空 select：父组件若先清空再收到空 select 会把 fileError
    // 覆盖掉，导致混合模式静默退化为只用文本。清空内容由父组件的 error 处理器完成。
    emit('error', result.error)
    // 清空原生值，便于用户重选同一文件重试。
    input.value = ''
    return
  }
  localError.value = ''
  emit('select', { text: result.text, fileName: result.fileName })
}

/**
 * 清除已选文件与错误；重置原生 input 值以允许再次选择同一文件。
 *
 * 即使当前只有错误（超限等）没有文件名，也发出空 select，父组件据此同时清空
 * fileError，使错误提示与清除按钮一起消失。
 */
function clear(): void {
  if (inputRef.value) {
    inputRef.value.value = ''
  }
  localError.value = ''
  emit('select', { text: '', fileName: '' })
}
</script>

<template>
  <div class="nsb-file-picker" :class="{ 'nsb-file-picker--invalid': !!message }">
    <label class="nsb-file-picker__label" :for="inputId">{{ label }}</label>
    <!--
      原生 file input 视觉隐藏但保留可聚焦与键盘可达；页面用统一风格按钮触发，
      避免暴露浏览器默认的 “Choose Files / No file chosen” 外观。
    -->
    <input
      :id="inputId"
      ref="inputRef"
      class="nsb-file-picker__native"
      type="file"
      :accept="ACCEPT"
      :multiple="multiple"
      :disabled="disabled"
      :aria-invalid="!!message"
      :aria-describedby="message || hint ? messageId : undefined"
      @change="handleChange"
    />
    <div class="nsb-file-picker__row">
      <UiButton
        variant="secondary"
        size="sm"
        class="nsb-file-picker__trigger"
        :disabled="disabled"
        :aria-describedby="message || hint ? messageId : undefined"
        @click="openPicker"
      >
        选择文件
      </UiButton>
      <UiButton
        v-if="fileName || message"
        variant="ghost"
        size="sm"
        class="nsb-file-picker__clear"
        :disabled="disabled"
        @click="clear"
      >
        清除
      </UiButton>
      <span v-if="!fileName && !message" class="nsb-file-picker__empty">未选择文件</span>
    </div>
    <ul v-if="chips.length" class="nsb-file-picker__chips" aria-label="已选文件">
      <li v-for="(name, index) in chips" :key="`${name}-${index}`" class="nsb-file-picker__chip">
        {{ name }}
      </li>
    </ul>
    <p
      v-if="message"
      :id="messageId"
      class="nsb-file-picker__message nsb-file-picker__message--error"
    >
      {{ message }}
    </p>
    <p v-else-if="hint" :id="messageId" class="nsb-file-picker__message">{{ hint }}</p>
  </div>
</template>

<style scoped>
.nsb-file-picker {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  min-width: 0;
}

.nsb-file-picker__label {
  font-size: var(--cf-text-sm);
  font-weight: 600;
  color: var(--cf-text);
}

/*
 * 视觉隐藏但保留可聚焦：1px 裁剪法不会移除元素的可访问性。原生 input 仍可被
 * 屏幕阅读器与键盘访问，也可被测试/自动化按 label 定位。
 */
.nsb-file-picker__native {
  position: absolute;
  width: 1px;
  height: 1px;
  margin: -1px;
  padding: 0;
  border: 0;
  overflow: hidden;
  clip: rect(0 0 0 0);
  clip-path: inset(50%);
  white-space: nowrap;
}

.nsb-file-picker__native:focus-visible + .nsb-file-picker__row .nsb-file-picker__trigger {
  outline: 2px solid var(--cf-focus-ring);
  outline-offset: 2px;
}

.nsb-file-picker__row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-2);
  min-width: 0;
}

.nsb-file-picker__empty {
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
}

.nsb-file-picker__chips {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
  min-width: 0;
  margin: 0;
  padding: 0;
  list-style: none;
}

.nsb-file-picker__chip {
  display: inline-flex;
  align-items: center;
  max-width: 100%;
  padding: 2px var(--cf-space-2);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-full);
  background: var(--cf-surface-alt);
  color: var(--cf-text);
  font-size: var(--cf-text-xs);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.nsb-file-picker__message {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.nsb-file-picker__message--error {
  color: var(--cf-danger);
}
</style>
