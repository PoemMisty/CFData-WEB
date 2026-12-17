<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  cellText,
  isUntestedSpeed,
  nsbColumns,
  nsbSpeedStatus,
  withNSBRowKeys,
  type NSBIPTypeFilter,
  type NSBQualifiedFilter,
} from '../../lib/nsb'
import type { QualityStatus } from '../../lib/official'
import {
  matchLatencyFilter,
  matchLossFilter,
  matchSpeedFilter,
} from '../../lib/export'
import {
  formatCopyIpPort,
  ipDetailUrl,
  sourceDomainLabel,
} from '../../lib/ipDisplay'
import type { NSBResult } from '../../lib/ws/protocol'
import NumberField from '../settings/NumberField.vue'
import UiButton from '../ui/UiButton.vue'
import UiSelect from '../ui/UiSelect.vue'
import UiTable from '../ui/UiTable.vue'

const props = defineProps<{
  /** 当前展示（已排序、已过滤）的非标结果。 */
  rows: NSBResult[]
  /** 精简/完整列模式。 */
  compact: boolean
  /** IP 类型过滤条件。 */
  ipTypeFilter: NSBIPTypeFilter
  /** 合格过滤条件。 */
  qualifiedFilter: NSBQualifiedFilter
  /** 任务运行、未连接或本地 pending 时禁用测速操作。 */
  speedDisabled: boolean
  /** 非标测速合格阈值（MB/s），与结果过滤/导出层口径一致；由页面传入 form.speedMinMB ?? 0.1。 */
  minMb: number
  /** 是否仍有未测速行；为 false 时隐藏“继续测速”。 */
  hasUntested?: boolean
  /** 无行时展示文案（过滤为空时使用“无匹配结果”）。 */
  emptyText?: string
}>()

const emit = defineEmits<{
  (event: 'update:ipTypeFilter', value: NSBIPTypeFilter): void
  (event: 'update:qualifiedFilter', value: NSBQualifiedFilter): void
  (event: 'speed', row: NSBResult): void
  (event: 'speed-all'): void
  (event: 'speed-continue'): void
  (event: 'copy', value: string): void
}>()

const ipTypeOptions = [
  { label: '全部类型', value: 'all' },
  { label: '仅 IPv4', value: 'ipv4' },
  { label: '仅 IPv6', value: 'ipv6' },
]

const qualifiedOptions = [
  { label: '全部结果', value: 'all' },
  { label: '仅合格', value: 'qualified' },
  { label: '仅不合格', value: 'unqualified' },
]

/**
 * 延迟/丢包/网速数值过滤（仅影响本表展示）。
 *
 * null 表示关闭；延迟/网速为 0 亦关闭，丢包 0 表示仅 0% 丢包。不改动测速目标或
 * 非标结果数据。
 */
const latencyMax = ref<number | null>(null)
const lossMax = ref<number | null>(null)
const speedMin = ref<number | null>(null)

const displayRows = computed(() =>
  props.rows.filter(
    (row) =>
      matchLatencyFilter(row.latency, latencyMax.value) &&
      matchLossFilter(row.lossRate, lossMax.value) &&
      matchSpeedFilter(row.speed, speedMin.value),
  ),
)
const columns = computed(() => nsbColumns(props.compact))
const tableRows = computed(() => withNSBRowKeys(displayRows.value))
/** 本地数值过滤导致空表时优先提示“无匹配结果”。 */
const tableEmptyText = computed(() => {
  if (displayRows.value.length === 0 && props.rows.length > 0) {
    return '无匹配结果'
  }
  return props.emptyText ?? '非标结果将在此显示'
})

/** 逐行测速按钮文案：空/`-`/`未测速` 统一显示“测速”，否则“重新测速”。 */
function speedButtonLabel(text: unknown): string {
  return isUntestedSpeed(text as string | null | undefined) ? '测速' : '重新测速'
}

/** 逐行合格状态：优先后端 speedQualified，否则按 minMb 阈值判定；未测速返回 untested。 */
function statusOf(row: Record<string, unknown>): QualityStatus {
  return nsbSpeedStatus(
    row.speed as string | null | undefined,
    row.speedQualified as boolean | undefined,
    props.minMb,
  )
}

/** 点击 IP 按钮复制的文本：IPv4 为 ip:port，IPv6 为 [ip]:port。 */
function copyValue(row: Record<string, unknown>): string {
  return formatCopyIpPort(String(row.ip ?? ''), row.port as string | undefined)
}

/**
 * 行级蒙版属性：仅合格/不合格行附加 class 与 data-quality，未测速行不挂蒙版。
 *
 * 非标表不新增“合格/不合格”文字徽标，合格与否仅由行蒙版颜色表达。
 */
function rowAttrs(row: Record<string, unknown>): Record<string, string> {
  const status = statusOf(row)
  if (status === 'untested') {
    return { 'data-quality': 'untested' }
  }
  return {
    'data-quality': status,
    class: status === 'qualified' ? 'row-qualified' : 'row-unqualified',
  }
}

/** 来源域名标记文本；无来源、来源等于解析 IP 或来源不含字母时返回 null 不渲染。 */
function originLabel(row: Record<string, unknown>): string | null {
  return sourceDomainLabel(
    row.originalInput as string | undefined,
    String(row.ip ?? ''),
  )
}
</script>

<template>
  <div class="nsb-results">
    <div class="nsb-results__toolbar">
      <div class="nsb-results__filters">
        <UiSelect
          class="nsb-results__filter"
          :model-value="ipTypeFilter"
          :options="ipTypeOptions"
          label="IP 类型过滤"
          hint="仅影响表格展示，不改动任务数据。"
          @update:model-value="emit('update:ipTypeFilter', $event as NSBIPTypeFilter)"
        />
        <UiSelect
          class="nsb-results__filter"
          :model-value="qualifiedFilter"
          :options="qualifiedOptions"
          label="合格过滤"
          hint="按测速是否达标过滤展示行。"
          @update:model-value="emit('update:qualifiedFilter', $event as NSBQualifiedFilter)"
        />
        <NumberField
          class="nsb-results__filter"
          :model-value="latencyMax"
          label="延迟上限"
          hint="单位 ms；留空或 0 关闭，仅影响展示。"
          :min="0"
          :step="1"
          placeholder="不限"
          @update:model-value="latencyMax = $event"
        />
        <NumberField
          class="nsb-results__filter"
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
          class="nsb-results__filter"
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
    <div class="nsb-results__actions">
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
      caption="非标优选结果"
      :empty-text="tableEmptyText"
      :row-attrs="rowAttrs"
      :interactive="false"
    >
      <template #cell="{ row, column }">
        <span v-if="column.key === 'ip'" class="ip-cell">
          <button
            type="button"
            class="nsb-ip"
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
          <span
            v-if="originLabel(row)"
            class="ip-origin-marker"
            role="img"
            tabindex="0"
            :title="`来源域名: ${originLabel(row)}`"
            :aria-label="`来源域名: ${originLabel(row)}`"
            @click.stop
          >ⓗ</span>
        </span>
        <template v-else-if="column.key === 'speed'">
          <span class="nsb-results__speed">{{ cellText(row.speed) }}</span>
          <UiButton
            variant="ghost"
            size="sm"
            class="nsb-results__speed-btn"
            :disabled="speedDisabled"
            @click="emit('speed', row as unknown as NSBResult)"
          >
            {{ speedButtonLabel(row.speed) }}
          </UiButton>
        </template>
        <template v-else>{{ cellText(row[column.key]) }}</template>
      </template>
    </UiTable>
  </div>
</template>

<style scoped>
.nsb-results {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.nsb-results__toolbar {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
}

.nsb-results__filters {
  display: grid;
  /*
   * 等宽筛选栅格：auto-fill 固定轨道数，换行后剩余列保留空轨道而不被拉伸，
   * 因此首行 3 项与次行 2 项的实际控件宽度完全一致。min(220px,100%) 兼容极窄屏。
   */
  grid-template-columns: repeat(auto-fill, minmax(min(220px, 100%), 1fr));
  flex: 1 1 auto;
  /* 顶部对齐：各下拉 hint 行数不同时，标签/控件顶部仍对齐，hint 向下延伸。 */
  align-items: flex-start;
  gap: var(--cf-space-3);
  min-width: 0;
}

/* 控件根节点随网格单元格铺满；不在单项上设 flex/max-width，避免同行长短不一。 */
.nsb-results__filter {
  min-width: 0;
}

.nsb-results__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}

/* 窄屏：筛选与按钮各占整行，下拉整行铺满，按钮均分不溢出（与官方页一致）。 */
@media (max-width: 560px) {
  .nsb-results__toolbar {
    flex-direction: column;
    align-items: stretch;
  }

  .nsb-results__filters {
    grid-template-columns: minmax(0, 1fr);
    align-items: stretch;
  }

  .nsb-results__filter {
    width: 100%;
    max-width: none;
  }

  .nsb-results__actions {
    width: 100%;
  }

  .nsb-results__actions > .ui-button {
    flex: 1 1 auto;
  }
}

.nsb-results__speed {
  margin-right: var(--cf-space-2);
  font-variant-numeric: tabular-nums;
}

.nsb-ip {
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

/* IP 单元格横向排列复制按钮、ippure 详情链接与条件来源域名标记；两者间距固定保留。 */
.ip-cell {
  display: inline-flex;
  align-items: center;
}

/*
 * 整行合格/不合格蒙版：直接绘制在 td 背景层（位于文字/徽标/按钮下方），
 * 不再使用覆盖内容的 ::after，避免半透明着色降低前景对比度。
 * 颜色统一取主题令牌，自动适配明暗主题；未测速行不附加 row-* class，无蒙版。
 */
:deep(tr.row-qualified td) {
  background-color: var(--cf-row-qualified-mask);
}

:deep(tr.row-unqualified td) {
  background-color: var(--cf-row-unqualified-mask);
}

/*
 * 悬浮标记（ⓘ / ⓗ）：默认仅透明隐藏，始终保留 24px 宽 + 4px 间距的布局位，
 * 使列宽由最宽行统一、hover 切换含/不含 ⓗ 的行时表头与各列不抖动。
 * 行 hover/focus-within 或标记自身 focus-visible 时只切换 opacity/pointer-events/color，
 * 不改变宽度/间距/布局。隐藏时禁用指针命中避免透明区域误点；触控设备不常驻显示，
 * 依赖长按等原生触发；两者保留在 Tab 顺序中，保证键盘聚焦与 focus 轮廓可见。
 */
.ip-detail-link,
.ip-origin-marker {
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
  opacity: 0;
  pointer-events: none;
  transition: opacity var(--cf-transition-fast), color var(--cf-transition-fast);
}

.ip-detail-link {
  cursor: pointer;
}

.ip-origin-marker {
  cursor: default;
}

:deep(tr:hover) .ip-detail-link,
:deep(tr:hover) .ip-origin-marker,
:deep(tr:focus-within) .ip-detail-link,
:deep(tr:focus-within) .ip-origin-marker,
.ip-detail-link:focus-visible,
.ip-origin-marker:focus-visible {
  opacity: 1;
  pointer-events: auto;
}

.ip-detail-link:hover,
.ip-detail-link:focus-visible {
  color: var(--cf-primary);
}
</style>
