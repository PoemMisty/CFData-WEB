<script setup lang="ts">
import type { SpeedConfig } from '../../lib/ws/protocol'
import type { ConfigErrors } from '../../lib/configValidation'
import NumberField from './NumberField.vue'
import SpeedUrlField from './SpeedUrlField.vue'

defineProps<{
  /** 当前测速分节；官方与非标各一份。 */
  modelValue: SpeedConfig
  /** 该分节的点路径前缀，如 official.speed。 */
  prefix: 'official.speed' | 'nsb.speed'
  /** 全局错误映射，按键读取本分节错误。 */
  errors: ConfigErrors
}>()

const emit = defineEmits<{ (event: 'update', path: string, value: unknown): void }>()

/** 转发路径更新。 */
function set(path: string, value: unknown): void {
  emit('update', path, value)
}
</script>

<template>
  <div class="speed-fields settings-grid">
    <div class="settings-grid__wide">
      <SpeedUrlField
        :model-value="modelValue.url"
        label="测速网址"
        :hint="'auto 表示自动选择内置测速源；留空同样回退自动。'"
        @update:model-value="set(`${prefix}.url`, $event)"
      />
    </div>
    <NumberField
      :model-value="modelValue.threads"
      :label="'测速并发'"
      hint="0 表示由业务层决定（官方默认不单独启用）。"
      :min="0"
      :step="1"
      :path="`${prefix}.threads`"
      :error="errors[`${prefix}.threads`]"
      @update:model-value="set(`${prefix}.threads`, $event)"
    />
    <NumberField
      :model-value="modelValue.minMB"
      label="测速下限(MB/s)"
      hint="低于该速度视为不合格；0 表示不设下限。"
      :min="0"
      :step="0.1"
      :path="`${prefix}.minMB`"
      :error="errors[`${prefix}.minMB`]"
      @update:model-value="set(`${prefix}.minMB`, $event)"
    />
    <NumberField
      :model-value="modelValue.limit"
      label="测速结果上限"
      hint="0 表示关闭测速。"
      :min="0"
      :step="1"
      :path="`${prefix}.limit`"
      :error="errors[`${prefix}.limit`]"
      @update:model-value="set(`${prefix}.limit`, $event)"
    />
  </div>
</template>
