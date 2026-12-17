<script setup lang="ts">
import type { ExportForm } from '../../lib/export'
import { EXPORT_FIELDS } from '../../lib/export'
import type { ExportSourceOption } from '../../lib/resultsExport'
import NumberField from '../settings/NumberField.vue'
import UiButton from '../ui/UiButton.vue'
import UiInput from '../ui/UiInput.vue'
import UiSelect from '../ui/UiSelect.vue'
import UiSwitch from '../ui/UiSwitch.vue'

defineProps<{
  /** 当前来源。 */
  source: string
  /** 全部来源（含可用性与行数）。 */
  sources: ExportSourceOption[]
  /** 导出表单。 */
  form: ExportForm
  /** 字段错误（键为 format/ipType/qualified/startRow/endRow）。 */
  errors: Partial<Record<string, string>>
  /** 当前实际选中的字段 key。 */
  selectedFields: string[]
}>()

const emit = defineEmits<{
  (event: 'update:source', value: string): void
  (event: 'update', patch: Partial<ExportForm>): void
  (event: 'toggle-field', key: string): void
  (event: 'field-preset', preset: string): void
}>()

const formatOptions = [
  { label: 'TXT', value: 'txt' },
  { label: 'CSV', value: 'csv' },
]
const ipTypeOptions = [
  { label: '全部', value: 'all' },
  { label: '仅 IPv4', value: 'ipv4' },
  { label: '仅 IPv6', value: 'ipv6' },
]
const qualifiedOptions = [
  { label: '全部', value: 'all' },
  { label: '仅合格', value: 'qualified' },
  { label: '仅不合格', value: 'unqualified' },
]

/** 转发局部表单更新。 */
function patch(values: Partial<ExportForm>): void {
  emit('update', values)
}
</script>

<template>
  <div class="result-export__config">
    <div class="result-export__grid">
      <div class="result-export__wide" data-testid="export-source">
        <UiSelect
          :model-value="source"
          :options="sources.map((item) => ({ label: `${item.label}（${item.count} 行）`, value: item.value, disabled: !item.available }))"
          label="结果来源"
          hint="列出全部来源，暂无结果的来源置灰不可选；来源可随时切换。"
          @update:model-value="emit('update:source', $event)"
        />
      </div>
      <div data-result-key="format">
        <UiSelect
          :model-value="form.format"
          :options="formatOptions"
          label="导出格式"
          hint="TXT 或 CSV；决定分隔符与字段格式。"
          :error="errors.format"
          @update:model-value="patch({ format: $event })"
        />
      </div>
      <UiInput
        :model-value="form.file"
        label="文件名"
        hint="留空使用默认名；仅保留文件名，不写入目录。"
        placeholder="cfdata-results"
        @update:model-value="patch({ file: $event })"
      />
      <div data-result-key="startRow">
        <NumberField
          :model-value="form.startRow"
          label="开始行"
          hint="从 1 起计，含端点。"
          :min="1"
          :step="1"
          :error="errors.startRow"
          @update:model-value="patch({ startRow: $event })"
        />
      </div>
      <div data-result-key="endRow">
        <NumberField
          :model-value="form.endRow"
          label="结束行"
          hint="0 表示直至末尾。"
          :min="0"
          :step="1"
          :error="errors.endRow"
          @update:model-value="patch({ endRow: $event })"
        />
      </div>
      <div data-result-key="ipType">
        <UiSelect
          :model-value="form.ipType"
          :options="ipTypeOptions"
          label="IP 类型"
          hint="导出时按地址族筛选结果。"
          :error="errors.ipType"
          @update:model-value="patch({ ipType: $event })"
        />
      </div>
      <div data-result-key="qualified">
        <UiSelect
          :model-value="form.qualified"
          :options="qualifiedOptions"
          label="合格筛选"
          hint="按测速是否达标筛选结果。"
          :error="errors.qualified"
          @update:model-value="patch({ qualified: $event })"
        />
      </div>
      <div data-result-key="latencyMax">
        <NumberField
          :model-value="form.latencyMax"
          label="延迟上限"
          hint="单位 ms；留空或 0 关闭，仅保留延迟小于该值的行。"
          :min="0"
          :step="1"
          :error="errors.latencyMax"
          @update:model-value="patch({ latencyMax: $event })"
        />
      </div>
      <div v-if="source !== 'officialScan'" data-result-key="lossMax">
        <NumberField
          :model-value="form.lossMax"
          label="丢包率上限"
          hint="单位 %；留空关闭，0 仅保留 0%，其余保留不超过该值的行。"
          :min="0"
          :max="100"
          step="any"
          :error="errors.lossMax"
          @update:model-value="patch({ lossMax: $event })"
        />
      </div>
      <div v-if="source !== 'officialScan'" data-result-key="speedMin">
        <NumberField
          :model-value="form.speedMin"
          label="网速下限"
          hint="单位 MB/s；留空或 0 关闭，仅保留网速大于该值的行。"
          :min="0"
          step="any"
          :error="errors.speedMin"
          @update:model-value="patch({ speedMin: $event })"
        />
      </div>
      <div data-result-key="separator">
        <UiInput
          :model-value="form.separator"
          label="TXT 分隔符"
          hint="留空默认 -；「空格」表示空格。"
          @update:model-value="patch({ separator: $event })"
        />
      </div>
      <div class="result-export__wide result-export__switch">
        <UiSwitch
          :model-value="form.v6Bracket"
          label="TXT 导出 IPv6 加方括号"
          hint="开启后 IPv6 输出为 [addr]:port 形式。"
          @update:model-value="patch({ v6Bracket: $event })"
        />
      </div>
      <div class="result-export__wide">
        <UiInput
          :model-value="form.custom"
          label="自定义字段"
          hint="格式：标题:内容 或 key=标题:内容，多项用逗号分隔。"
          placeholder="备注:示例,site=站点:example"
          @update:model-value="patch({ custom: $event })"
        />
      </div>
    </div>

    <section class="result-export__fields" aria-label="字段选择">
      <div class="result-export__fields-head">
        <span class="result-export__fields-title">导出字段</span>
        <div class="result-export__presets">
          <UiButton size="sm" variant="secondary" @click="emit('field-preset', 'compact')">
            紧凑
          </UiButton>
          <UiButton size="sm" variant="secondary" @click="emit('field-preset', 'all')">
            全部
          </UiButton>
          <UiButton size="sm" variant="secondary" @click="emit('field-preset', 'ipport')">
            仅 ip:port
          </UiButton>
        </div>
      </div>
      <p class="result-export__fields-hint">勾选需要导出的列；上方预设会覆盖当前选择。</p>
      <div class="result-export__field-list">
        <label v-for="field in EXPORT_FIELDS" :key="field.key" class="result-export__field">
          <input
            type="checkbox"
            :checked="selectedFields.includes(field.key)"
            @change="emit('toggle-field', field.key)"
          />
          <span>{{ field.label }}</span>
        </label>
      </div>
    </section>
  </div>
</template>

<style scoped>
.result-export__config {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}

.result-export__grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--cf-space-3) var(--cf-space-4);
}

.result-export__wide {
  grid-column: 1 / -1;
}

.result-export__switch {
  display: flex;
  align-items: center;
}

.result-export__fields {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
}

.result-export__fields-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: var(--cf-space-2);
}

.result-export__fields-title {
  font-size: var(--cf-text-sm);
  font-weight: 600;
}

/* 字段选择说明：与表单 hint 风格一致。 */
.result-export__fields-hint {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.result-export__presets {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}

.result-export__field-list {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(120px, 1fr));
  gap: var(--cf-space-1) var(--cf-space-3);
  padding: var(--cf-space-2) var(--cf-space-3);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface-alt);
  max-height: 180px;
  overflow-y: auto;
}

.result-export__field {
  display: inline-flex;
  align-items: center;
  gap: var(--cf-space-2);
  min-height: 24px;
  font-size: var(--cf-text-sm);
  color: var(--cf-text);
  cursor: pointer;
}

.result-export__field input {
  width: 16px;
  height: 16px;
  accent-color: var(--cf-primary);
}

@media (max-width: 560px) {
  .result-export__grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
