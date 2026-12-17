<script setup lang="ts">
import { computed, ref } from 'vue'
import type { TestResult } from '../../lib/ws/protocol'
import {
  lossRateText,
  QUALITY_STATUS_META,
  qualifiedStatus,
  speedDisplay,
  withRowKeys,
  type QualityStatus,
  type TestFilter,
} from '../../lib/official'
import {
  matchLatencyFilter,
  matchLossFilter,
  matchSpeedFilter,
} from '../../lib/export'
import { formatCopyIpPort, ipDetailUrl } from '../../lib/ipDisplay'
import NumberField from '../settings/NumberField.vue'
import UiBadge from '../ui/UiBadge.vue'
import UiButton from '../ui/UiButton.vue'
import UiSelect from '../ui/UiSelect.vue'
import UiTable from '../ui/UiTable.vue'

const props = defineProps<{
  /** 当前展示（已过滤、已排序）的测试结果。 */
  rows: TestResult[]
  /** 合格阈值，用于计算状态列。 */
  minMb: number
  /** 当前过滤条件。 */
  filter: TestFilter
  /** 任务运行、未连接或本地 pending 时禁用测速操作。 */
  speedDisabled: boolean
  /** 是否仍有未测速行；为 false 时隐藏“继续测速”。 */
  hasUntested?: boolean
  /** 无行时展示文案（过滤为空时使用“无匹配结果”）。 */
  emptyText?: string
  /** 当前 DC 下拉筛选值；`all` 表示全部数据中心。 */
  dcFilter: string
  /** DC 下拉选项；首项通常为 `{ value: 'all', label: '全部数据中心' }`。 */
  dcOptions: { value: string; label: string }[]
}>()

const emit = defineEmits<{
  (event: 'update:filter', value: TestFilter): void
  (event: 'update:dcFilter', value: string): void
  (event: 'speed', row: TestResult): void
  (event: 'speed-all'): void
  (event: 'speed-continue'): void
  (event: 'copy', value: string): void
}>()

/** 表格列；端口用于区分同 IP 多端口。 */
const columns = [
  { key: 'ip', label: 'IP' },
  { key: 'port', label: '端口' },
  { key: 'lossRate', label: '丢包率' },
  { key: 'minLatency', label: '最小延迟' },
  { key: 'maxLatency', label: '最大延迟' },
  { key: 'avgLatency', label: '平均延迟' },
  { key: 'speed', label: '测速' },
  { key: 'status', label: '状态' },
]

const filterOptions = [
  { label: '全部结果', value: 'all' },
  { label: '仅合格', value: 'qualified' },
  { label: '仅不合格', value: 'unqualified' },
]

/**
 * 延迟/丢包/网速数值过滤（仅影响本表展示）。
 *
 * null 表示关闭；延迟/网速为 0 亦关闭，丢包 0 表示仅 0% 丢包。数值过滤与父级
 * 合格/DC 过滤叠加（AND），不改动测速目标或结果数据。
 */
const latencyMax = ref<number | null>(null)
const lossMax = ref<number | null>(null)
const speedMin = ref<number | null>(null)

const displayRows = computed(() =>
  props.rows.filter(
    (row) =>
      matchLatencyFilter(row.avgLatency, latencyMax.value) &&
      matchLossFilter(lossRateText(Number(row.lossRate)), lossMax.value) &&
      matchSpeedFilter(row.speed, speedMin.value),
  ),
)
const tableRows = computed(() => withRowKeys(displayRows.value))
/** 本地数值过滤导致空表时优先提示“无匹配结果”。 */
const tableEmptyText = computed(() => {
  if (displayRows.value.length === 0 && props.rows.length > 0) {
    return '无匹配结果'
  }
  return props.emptyText ?? '详细测试结果将在此显示'
})

/** 计算单行状态，阈值语义与导出层一致。 */
function statusOf(row: TestResult): QualityStatus {
  return qualifiedStatus(row.speed, props.minMb)
}

/** 点击 IP 按钮复制的文本：IPv4 为 ip:port，IPv6 为 [ip]:port。 */
function copyValue(row: Record<string, unknown>): string {
  return formatCopyIpPort(
    String(row.ip ?? ''),
    row.port as string | number | undefined,
  )
}

/**
 * 行级蒙版属性：仅合格/不合格行附加 class 与 data-quality，未测速行不挂蒙版。
 *
 * 蒙版 class 供 scoped 样式直接绘制在 td 背景层（位于内容下方），不遮挡文字/徽标；
 * data-quality 供测试与无障碍/调试定位，不新增任何“合格/不合格”文字徽标（状态列保持现状）。
 */
function rowAttrs(row: Record<string, unknown>): Record<string, string> {
  const status = statusOf(row as unknown as TestResult)
  if (status === 'untested') {
    return { 'data-quality': 'untested' }
  }
  return {
    'data-quality': status,
    class: status === 'qualified' ? 'row-qualified' : 'row-unqualified',
  }
}
</script>

<template>
  <div class="test-results">
    <div class="test-results__toolbar">
      <div class="test-results__filters" aria-label="过滤">
        <div class="test-results__filter-group">
          <UiSelect
            class="test-results__filter"
            :model-value="filter"
            :options="filterOptions"
            label="合格过滤"
            hint="按测速是否达标过滤展示行。"
            @update:model-value="emit('update:filter', $event as TestFilter)"
          />
          <UiSelect
            class="test-results__filter test-results__dc-filter"
            :model-value="dcFilter"
            :options="dcOptions"
            label="数据中心"
            hint="只筛选下方测试结果；一键测速/继续测速跟随所选数据中心。"
            @update:model-value="emit('update:dcFilter', $event)"
          />
        </div>
        <div class="test-results__filter-group">
          <NumberField
            class="test-results__filter"
            :model-value="latencyMax"
            label="延迟上限"
            hint="单位 ms；留空或 0 关闭，仅影响展示。"
            :min="0"
            :step="1"
            placeholder="不限"
            @update:model-value="latencyMax = $event"
          />
          <NumberField
            class="test-results__filter"
            :model-value="lossMax"
            label="丢包率上限"
            hint="单位 %；留空关闭，0 仅保留 0%。"
            :min="0"
            :max="100"
            step="any"
            placeholder="不限"
            @update:model-value="lossMax = $event"
          />
          <NumberField
            class="test-results__filter"
            :model-value="speedMin"
            label="网速下限"
            hint="单位 MB/s；留空或 0 关闭，仅影响展示。"
            :min="0"
            step="any"
            placeholder="不限"
            @update:model-value="speedMin = $event"
          />
        </div>
      </div>
    </div>
    <div class="test-results__actions">
      <UiButton size="sm" :disabled="speedDisabled" @click="emit('speed-all')">
        一键测速
      </UiButton>
      <UiButton
        v-if="hasUntested !== false"
        variant="secondary"
        size="sm"
        :disabled="speedDisabled"
        @click="emit('speed-continue')"
      >
        继续测速
      </UiButton>
    </div>
    <UiTable
      :columns="columns"
      :rows="tableRows as unknown as Array<Record<string, unknown>>"
      row-key="key"
      caption="官方详细测试结果"
      :empty-text="tableEmptyText"
      :row-attrs="rowAttrs"
      :interactive="false"
    >
      <template #cell="{ row, column }">
        <span v-if="column.key === 'ip'" class="ip-cell">
          <button
            type="button"
            class="official-ip"
            :title="`复制 ${copyValue(row)}`"
            @click.stop="emit('copy', copyValue(row))"
          >
            {{ row.ip }}
          </button>
          <a
            class="ip-detail-link"
            :href="ipDetailUrl(String(row.ip ?? ''))"
            target="_blank"
            rel="noopener noreferrer"
            title="前往 ippure.com 查看 IP 详情"
            aria-label="前往 ippure.com 查看 IP 详情"
            @click.stop
          >ⓘ</a>
        </span>
        <template v-else-if="column.key === 'lossRate'">
          {{ lossRateText(Number(row.lossRate)) }}
        </template>
        <template v-else-if="column.key === 'speed'">
          <span class="test-results__speed">{{ speedDisplay(String(row.speed ?? '')) }}</span>
          <UiButton
            variant="ghost"
            size="sm"
            class="test-results__speed-btn"
            :disabled="speedDisabled"
            @click="emit('speed', row as unknown as TestResult)"
          >
            {{ String(row.speed ?? '').trim() ? '重新测速' : '测速' }}
          </UiButton>
        </template>
        <template v-else-if="column.key === 'status'">
          <UiBadge :tone="QUALITY_STATUS_META[statusOf(row as unknown as TestResult)].tone">
            {{ QUALITY_STATUS_META[statusOf(row as unknown as TestResult)].text }}
          </UiBadge>
        </template>
        <template v-else>{{ row[column.key] }}</template>
      </template>
    </UiTable>
  </div>
</template>

<style scoped>
.test-results {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.test-results__toolbar {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
}

.test-results__filters {
  display: flex;
  flex: 1 1 auto;
  flex-direction: column;
  gap: var(--cf-space-3);
  min-width: 0;
}

/*
 * 每个分组内部使用等宽网格；auto-fill 使两个分组（2 项与 3 项）基于同一容器
 * 得到相同列宽，空余列保留空轨道，不与相邻组错位。顶部对齐使各控件标签/输入框
 * 顶部一致，hint 向下延伸。
 */
.test-results__filter-group {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(220px, 100%), 1fr));
  align-items: start;
  gap: var(--cf-space-3);
  min-width: 0;
  width: 100%;
}

/* 控件根节点随网格单元格铺满；不在单项上设 flex/max-width，避免同行长短不一。 */
.test-results__filter {
  min-width: 0;
}

.test-results__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}

/* 窄屏：筛选与按钮各占整行，下拉整行铺满，按钮均分不溢出。 */
@media (max-width: 560px) {
  .test-results__toolbar {
    flex-direction: column;
    align-items: stretch;
  }

  .test-results__filters {
    flex-direction: column;
    align-items: stretch;
  }

  .test-results__filter-group {
    grid-template-columns: minmax(0, 1fr);
    align-items: stretch;
  }

  .test-results__filter {
    width: 100%;
    max-width: none;
  }

  .test-results__actions {
    width: 100%;
  }

  .test-results__actions > .ui-button {
    flex: 1 1 auto;
  }
}

.test-results__speed {
  margin-right: var(--cf-space-2);
  font-variant-numeric: tabular-nums;
}

.official-ip {
  display: inline-flex;
  align-items: center;
  min-height: 24px;
  padding: 0 var(--cf-space-1);
  border: 0;
  background: none;
  color: var(--cf-primary);
  font: inherit;
  font-family: var(--cf-font-mono);
  text-decoration: underline;
  cursor: pointer;
}

/* IP 单元格横向排列复制按钮与详情标记；间距始终由 .ip-detail-link 的 margin 预留，显隐切换不改变布局位、避免列宽抖动。 */
.ip-cell {
  display: inline-flex;
  align-items: center;
}

/*
 * 整行合格/不合格蒙版：直接绘制在 td 背景层（位于文字/徽标/按钮下方），
 * 不再使用覆盖内容的 ::after，避免半透明着色降低前景对比度。
 * 颜色统一取主题令牌，自动适配明暗主题；未测速行不附加 row-* class，无蒙版。
 * 详情标记始终保留 24px 宽 + 4px 间距的布局位，避免 hover/focus 时列宽与后续列跳动：
 * 仅收紧本表单元格水平内边距（16px→12px），保证 1280 宽度下含常驻占位仍无横向溢出。
 */
.test-results :deep(.ui-table th),
.test-results :deep(.ui-table td) {
  padding-left: var(--cf-space-3);
  padding-right: var(--cf-space-3);
}

:deep(tr.row-qualified td) {
  background-color: var(--cf-row-qualified-mask);
}

:deep(tr.row-unqualified td) {
  background-color: var(--cf-row-unqualified-mask);
}

/*
 * ippure 详情链接：默认仅透明隐藏，始终保留 24px 宽 + 4px 间距的布局位，
 * 避免 hover/focus 切换时挤压 IP 列宽导致表头/后续列跳动；行 hover/focus-within
 * 或自身 focus-visible 时只切换 opacity/pointer-events/color，不改变宽度与布局。
 * 隐藏态禁用指针命中避免误点；保留元素在 Tab 顺序中，保证键盘可达与 focus 轮廓可见。
 */
.ip-detail-link {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  min-width: 24px;
  height: 24px;
  margin-left: var(--cf-space-1);
  padding: 0;
  border: 0;
  background: none;
  color: var(--cf-text-muted);
  font: inherit;
  line-height: 1;
  text-decoration: none;
  cursor: pointer;
  opacity: 0;
  pointer-events: none;
  transition: opacity var(--cf-transition-fast), color var(--cf-transition-fast);
}

:deep(tr:hover) .ip-detail-link,
:deep(tr:focus-within) .ip-detail-link,
.ip-detail-link:focus-visible {
  opacity: 1;
  pointer-events: auto;
}

.ip-detail-link:hover,
.ip-detail-link:focus-visible {
  color: var(--cf-primary);
}
</style>
