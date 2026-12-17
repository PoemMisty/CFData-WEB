<script setup lang="ts">
/*
 * 测速地址输入：预设下拉 + 手动输入 + 可用性标记。
 *
 * 预设固定为 自动选择 / CF / 内置 / 手动输入；内置源地址由 lib/speed.ts 提供，
 * 可用性来自 `speed/url_status` 快照（已测且不可用时追加“（不可用）”）。组件直接
 * 读取结果 store 中的快照，未连接时快照为 null，仅显示预设文案。
 */
import { computed, ref, watch } from 'vue'
import {
  SPEED_PRESET_ORDER,
  SPEED_URL_AUTO,
  speedPresetLabel,
  speedUrlForPreset,
  speedUrlPreset,
  type SpeedUrlPreset,
} from '../../lib/speed'
import { useResultsStore } from '../../stores/results'
import UiButton from '../ui/UiButton.vue'
import UiInput from '../ui/UiInput.vue'
import UiSelect from '../ui/UiSelect.vue'

const props = withDefaults(
  defineProps<{
    /** 当前测速地址原文（可能是 auto 或自定义 URL）。 */
    modelValue: string
    /** 下拉标签，默认“测速网址”；当前调用点均为该单行文案，多行会破坏 ↺ 占位对齐。 */
    label?: string
    /** 辅助说明；手动输入时移入输入框。 */
    hint?: string
    /** 字段级错误；手动输入时移入输入框。 */
    error?: string
    /** 禁用编辑。 */
    disabled?: boolean
    /** 手动输入框占位符。 */
    placeholder?: string
  }>(),
  {
    label: '测速网址',
    hint: '',
    error: '',
    disabled: false,
    placeholder: 'https://',
  },
)

const emit = defineEmits<{ (event: 'update:modelValue', value: string): void }>()

const results = useResultsStore()

/**
 * 是否处于“手动输入”模式。
 *
 * 手动输入允许为空（交由后端回退默认），而空串按自动处理，因此不能只由
 * modelValue 推断；用本地标记保留用户选择。外部把地址改为已知预设或自定义值时由
 * watch 重新同步。
 */
const customSelected = ref(speedUrlPreset(props.modelValue) === 'custom')

/** 当前预设：手动模式优先；否则由地址推断。 */
const preset = computed<SpeedUrlPreset>(() =>
  customSelected.value ? 'custom' : speedUrlPreset(props.modelValue),
)

/**
 * 手动输入值。
 *
 * 切到其它预设再切回“手动输入”时需要保留用户上次输入，因此单独缓存；外部把
 * modelValue 改为新的自定义地址时同步刷新，避免缓存与 props 漂移。
 */
const customValue = ref(preset.value === 'custom' ? props.modelValue : '')

/** 最近一次由本组件上报的值；用于区分外部变更与自身更新。 */
let lastEmitted: string | null = null

/** 上报并记录来源，供 watch 判断是否为本组件自身触发。 */
function emitValue(value: string): void {
  lastEmitted = value
  emit('update:modelValue', value)
}

watch(
  () => props.modelValue,
  (value) => {
    const next = speedUrlPreset(value)
    if (next === 'custom') {
      customValue.value = value
      customSelected.value = true
      return
    }
    // 自身切换到“手动输入”会上报空串，此时保持手动模式，避免被误判为自动。
    if (lastEmitted === value) {
      lastEmitted = null
      return
    }
    customSelected.value = false
  },
)

/** 下拉选项；手动输入项按缓存地址计算可用性标记。 */
const options = computed(() =>
  SPEED_PRESET_ORDER.map((item) => ({
    label: speedPresetLabel(item, results.speedUrl, item === 'custom' ? customValue.value : ''),
    value: item,
  })),
)

/** 切换预设：手动输入保留缓存值，其余映射到固定地址。 */
function handleSelect(value: string): void {
  const next = value as SpeedUrlPreset
  if (next === 'custom') {
    customSelected.value = true
    emitValue(customValue.value)
    return
  }
  customSelected.value = false
  emitValue(speedUrlForPreset(next))
}

/** 手动输入变化：同步缓存并上报。 */
function handleCustomInput(value: string): void {
  customValue.value = value
  customSelected.value = true
  emitValue(value)
}

/** 重置为自动选择。 */
function reset(): void {
  customSelected.value = false
  emitValue(SPEED_URL_AUTO)
}
</script>

<template>
  <div class="speed-url-field">
    <div class="speed-url-field__row">
      <UiSelect
        class="speed-url-field__select"
        :model-value="preset"
        :options="options"
        :label="label"
        :hint="preset === 'custom' ? '' : hint"
        :error="preset === 'custom' ? '' : error"
        :disabled="disabled"
        @update:model-value="handleSelect"
      />
      <!--
        对齐前提：label 必须单行，且占位标签字号/字重/继承行高与 .ui-select__label
        一致，才能让 ↺ 与下拉控件同顶同高。若调用点传入超长/多行 label，UiSelect
        标签会变高而占位仍单行，导致 ↺ 下移；当前调用点均为“测速网址”，多行场景
        需另行按标签实际高度对齐。
      -->
      <div class="speed-url-field__action">
        <!-- 与 UiSelect 标签同字号/字重/行高的不可见占位，使 ↺ 与选择框控件（而非下方 hint/error）同顶同高。 -->
        <span v-if="label" class="speed-url-field__action-label" aria-hidden="true">&nbsp;</span>
        <UiButton
          variant="ghost"
          size="sm"
          class="speed-url-field__reset"
          :disabled="disabled"
          title="恢复自动选择"
          aria-label="恢复自动选择"
          @click="reset"
        >
          ↺
        </UiButton>
      </div>
    </div>
    <UiInput
      v-if="preset === 'custom'"
      :model-value="customValue"
      label="自定义测速地址"
      :hint="hint"
      :error="error"
      :placeholder="placeholder"
      :disabled="disabled"
      @update:model-value="handleCustomInput"
    />
  </div>
</template>

<style scoped>
.speed-url-field {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
  min-width: 0;
}

.speed-url-field__row {
  display: flex;
  /* 关键：不让 ↺ 与整个 UiSelect（含下方 hint/error）底部对齐，而是用占位标签把
     按钮顶到与选择框控件同顶同高；hint/error 仍保留在控件下方。 */
  align-items: flex-start;
  gap: var(--cf-space-2);
}

.speed-url-field__select {
  flex: 1 1 auto;
  min-width: 0;
}

.speed-url-field__action {
  display: flex;
  flex-direction: column;
  flex: 0 0 auto;
  gap: var(--cf-space-2);
}

/* 与 .ui-select__label 同字号/字重/行高，仅占位不显示，使按钮对齐控件。
   约束：仅当 label 单行且下面三项与 .ui-select__label 一致时才成立；若未来出现多行
   label 调用点，UiSelect 标签会变高而占位仍单行，需按标签实际高度另行处理。 */
.speed-url-field__action-label {
  font-size: var(--cf-text-sm);
  font-weight: 600;
  visibility: hidden;
}

/* 重置按钮固定 40×40，与下拉控件同高；固定宽度避免文字换行时抖动。 */
.speed-url-field__reset {
  flex: 0 0 auto;
  width: 40px;
  height: 40px;
  font-size: var(--cf-text-lg);
  line-height: 1;
}
</style>
