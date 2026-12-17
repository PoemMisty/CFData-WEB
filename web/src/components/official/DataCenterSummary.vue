<script setup lang="ts">
import { computed } from 'vue'
import { dcLabel, type DataCenterSummary } from '../../lib/official'
import UiButton from '../ui/UiButton.vue'
import UiTable from '../ui/UiTable.vue'

const props = defineProps<{
  /** 按数据中心聚合后的汇总行。 */
  rows: DataCenterSummary[]
  /** 是否允许发起测试（连接、任务与 pending 共同约束）。 */
  canTest: boolean
  /** 是否允许发起测速（连接、任务与 pending 共同约束）。 */
  canSpeed: boolean
  /** 已有测试结果、可发起测速的归一化数据中心键。 */
  speedableDcs: string[]
}>()

const emit = defineEmits<{
  (event: 'test', dc: string): void
  (event: 'speed', dc: string): void
}>()

/** 表格列；操作列承载“测试/测速”按钮。 */
const columns = [
  { key: 'dc', label: '数据中心' },
  { key: 'dcCountry', label: '国家地区' },
  { key: 'city', label: '城市' },
  { key: 'minLatencyStr', label: '最低延迟' },
  { key: 'ipCount', label: 'IP 数' },
  { key: 'actions', label: '操作' },
]

/** 转换为 UiTable 需要的通用行结构；数据中心列用 dcLabel 处理未知。 */
const tableRows = computed(() =>
  props.rows.map((row) => ({
    dc: row.dc,
    dcLabel: dcLabel(row.dc),
    dcCountry: display(row.dcCountry),
    city: display(row.city),
    minLatencyStr: row.minLatencyStr,
    ipCount: row.ipCount,
  })),
)

/** 行级 data-dc，使用已归一化的键，便于测试与定位。 */
function rowAttrs(row: Record<string, unknown>): Record<string, string> {
  return { 'data-dc': String(row.dc ?? '') }
}

/**
 * 该 DC 是否已有测试结果；已有结果才进入测速阶段。
 *
 * 每行同一时刻只渲染一个按钮：未测速阶段显示“测试”，已测速阶段显示“测速”。
 */
function speedable(dc: string): boolean {
  return props.speedableDcs.includes(dc)
}

/** 空值统一显示短横线。 */
function display(value: unknown): string {
  const text = String(value ?? '').trim()
  return text === '' ? '-' : text
}
</script>

<template>
  <div class="dc-summary" data-testid="dc-summary">
    <UiTable
      :columns="columns"
      :rows="tableRows as unknown as Array<Record<string, unknown>>"
      row-key="dc"
      caption="数据中心汇总"
      :row-attrs="rowAttrs"
      :interactive="false"
    >
      <template #cell="{ row, column }">
        <span v-if="column.key === 'dc'">{{ row.dcLabel }}</span>
        <template v-else-if="column.key === 'actions'">
          <div class="dc-summary__actions">
            <!-- 未到测速阶段只渲染“测试”；已有测试结果后只渲染“测速”，同一时刻仅一个操作。 -->
            <UiButton
              v-if="!speedable(String(row.dc))"
              size="sm"
              class="dc-summary__test"
              :aria-label="`测试数据中心 ${row.dcLabel}`"
              :disabled="!canTest"
              @click.stop="emit('test', String(row.dc))"
            >
              测试
            </UiButton>
            <UiButton
              v-else
              variant="secondary"
              size="sm"
              class="dc-summary__speed"
              :aria-label="`测速数据中心 ${row.dcLabel}`"
              :disabled="!canSpeed"
              :title="canSpeed ? undefined : '当前不可测速'"
              @click.stop="emit('speed', String(row.dc))"
            >
              测速
            </UiButton>
          </div>
        </template>
        <template v-else>{{ row[column.key] }}</template>
      </template>
    </UiTable>
  </div>
</template>

<style scoped>
.dc-summary {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.dc-summary__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}

/* 窄屏把操作列固定在右侧，保证“测试/测速”无需横向滚动即可见。 */
.dc-summary :deep(.ui-table th:last-child),
.dc-summary :deep(.ui-table td:last-child) {
  position: sticky;
  right: 0;
  z-index: 1;
  box-shadow: inset 8px 0 8px -8px var(--cf-border);
}

.dc-summary :deep(.ui-table thead th:last-child) {
  background: var(--cf-surface-alt);
}

.dc-summary :deep(.ui-table tbody td:last-child) {
  background: var(--cf-surface);
}
</style>
