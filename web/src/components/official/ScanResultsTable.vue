<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { ScanResult } from '../../lib/ws/protocol'
import { scanIps, withRowKeys } from '../../lib/official'
import { matchLatencyFilter } from '../../lib/export'
import { formatCopyIpPort } from '../../lib/ipDisplay'
import NumberField from '../settings/NumberField.vue'
import UiTable from '../ui/UiTable.vue'

const props = defineProps<{
  /** 已排序的扫描结果。 */
  results: ScanResult[]
  /** 已勾选 IP 列表（v-model:selected）。 */
  selected: string[]
}>()

const emit = defineEmits<{
  (event: 'update:selected', value: string[]): void
  (event: 'copy', value: string): void
}>()

/** 表格列；顺序与信息架构一致。 */
const columns = [
  { key: 'ip', label: 'IP' },
  { key: 'port', label: '端口' },
  { key: 'dc', label: '数据中心' },
  { key: 'dcCountry', label: '国家' },
  { key: 'region', label: '地区' },
  { key: 'city', label: '城市' },
  { key: 'latencyStr', label: '延迟' },
]

/**
 * 延迟上限（ms）本地筛选值；null/0 关闭。
 *
 * 影响表格展示与“全选”范围，不写回配置：过滤只决定哪些行可见、可被全选；过滤变化
 * 会把已选收敛到可见行（隐藏行移出选中），因此扫描表过滤会缩小详细测试目标。
 */
const latencyMax = ref<number | null>(null)

const displayResults = computed(() =>
  props.results.filter((row) => matchLatencyFilter(row.latencyStr, latencyMax.value)),
)
const selectedSet = computed(() => new Set(props.selected))
const tableRows = computed(() => withRowKeys(displayResults.value))

/**
 * 过滤变化时把已选收敛到可见行。
 *
 * 先在无过滤时“全选”、再缩小过滤范围时，隐藏行必须移出选中，否则它们仍会进入
 * 详细测试目标（`useOfficialActions` 直接上送 `selected`）。`immediate` 保证挂载时
 * 也做一次收敛（例如外部传入含已隐藏 IP 的选择）。仅在确实移除了元素时才 emit，
 * 避免无谓回写；`displayResults` 不依赖 `selected`，因此不会自触发循环。
 */
watch(
  displayResults,
  (visible) => {
    const visibleIps = new Set(scanIps(visible))
    const next = props.selected.filter((ip) => visibleIps.has(ip))
    if (next.length !== props.selected.length) {
      emit('update:selected', next)
    }
  },
  { immediate: true },
)

/**
 * 当前**可见**行是否已全部选中。
 *
 * 过滤生效时只统计过滤后的可见行：隐藏行不参与“全选”判定，也不会被自动选中，
 * 确保隐藏行不进入测试目标。
 */
const allSelected = computed(
  () =>
    displayResults.value.length > 0 &&
    displayResults.value.every((row) => selectedSet.value.has(row.ip)),
)
/** 本地延迟过滤导致空表时给出“无匹配结果”，避免误解为没有扫描结果。 */
const emptyText = computed(() => {
  if (displayResults.value.length === 0 && props.results.length > 0) {
    return '无匹配结果'
  }
  return '扫描结果将在此显示'
})

/** 写入单个 IP 的选中状态。 */
function setSelected(ip: string, checked: boolean): void {
  const next = new Set(props.selected)
  if (checked) {
    next.add(ip)
  } else {
    next.delete(ip)
  }
  emit('update:selected', Array.from(next))
}

/** checkbox 变化：以原生勾选状态为准。 */
function toggle(ip: string, event: Event): void {
  setSelected(ip, (event.target as HTMLInputElement).checked)
}

/** 行点击切换勾选；交互控件（复选框/复制按钮）自行处理，避免重复切换。 */
function onRowClick(row: Record<string, unknown>, _index: number, event: MouseEvent): void {
  if ((event.target as HTMLElement | null)?.closest('button, a, input, label')) {
    return
  }
  const ip = String(row.ip)
  setSelected(ip, !selectedSet.value.has(ip))
}

/**
 * 全选/清空**当前可见**扫描结果。
 *
 * 过滤生效时只把可见行写入选中集合（替换为可见行集合），隐藏行不会进入测试目标；
 * 若可见行已全部选中则清空选择。过滤隐藏全部行时退化为清空（允许移除残留选中），
 * 与 `allSelected` 同源，按钮文案始终为“全选/清空选择”，不再出现“含已过滤”的歧义提示。
 */
function toggleAll(): void {
  if (displayResults.value.length === 0) {
    // 无可见行时“全选”无意义，语义上等同清空，确保可一键移除隐藏行的残留选中。
    emit('update:selected', [])
    return
  }
  emit('update:selected', allSelected.value ? [] : scanIps(displayResults.value))
}

/** 空值统一显示为短横线。 */
function display(value: unknown): string {
  const text = String(value ?? '').trim()
  return text === '' ? '-' : text
}

/** 点击 IP 按钮复制的文本：IPv4 为 ip:port，IPv6 为 [ip]:port。 */
function copyValue(row: Record<string, unknown>): string {
  return formatCopyIpPort(
    String(row.ip ?? ''),
    row.port as string | number | undefined,
  )
}
</script>

<template>
  <div class="scan-results">
    <div class="scan-results__toolbar">
      <div class="scan-results__filters">
        <NumberField
          :model-value="latencyMax"
          label="延迟上限"
          hint="单位 ms；留空或 0 关闭，影响展示与全选范围（只选可见行）。"
          :min="0"
          :step="1"
          placeholder="不限"
          @update:model-value="latencyMax = $event"
        />
      </div>
      <div class="scan-results__actions">
        <span class="scan-results__selected">已选 {{ selected.length }}</span>
        <button
          type="button"
          class="scan-results__toggle"
          :disabled="results.length === 0"
          @click="toggleAll"
        >
          {{ allSelected ? '清空选择' : '全选' }}
        </button>
      </div>
    </div>
    <UiTable
      :columns="columns"
      :rows="tableRows as unknown as Array<Record<string, unknown>>"
      row-key="key"
      caption="官方扫描结果"
      :empty-text="emptyText"
      @row-click="onRowClick"
    >
      <template #cell="{ row, column }">
        <label v-if="column.key === 'ip'" class="scan-results__check">
          <input
            type="checkbox"
            :checked="selectedSet.has(String(row.ip))"
            :aria-label="`选择 ${row.ip}`"
            @change="toggle(String(row.ip), $event)"
          />
        </label>
        <button
          v-if="column.key === 'ip'"
          type="button"
          class="official-ip"
          :title="`复制 ${copyValue(row)}`"
          @click.stop="emit('copy', copyValue(row))"
        >
          {{ row.ip }}
        </button>
        <span v-else>{{ display(row[column.key]) }}</span>
      </template>
    </UiTable>
  </div>
</template>

<style scoped>
.scan-results {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.scan-results__toolbar {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
  font-size: var(--cf-text-sm);
}

.scan-results__filters {
  /*
   * 等宽筛选栅格：与官方测试/非标结果筛选使用同一列宽策略（auto-fill + 220px 下限），
   * 单控件也不为拉伸而改变列宽，保持跨页一致。
   */
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(220px, 100%), 1fr));
  flex: 1 1 200px;
  align-items: flex-start;
  gap: var(--cf-space-3);
  min-width: 0;
}

.scan-results__filters > * {
  min-width: 0;
}

.scan-results__actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
}

/* 窄屏：筛选与操作各占整行，避免横向溢出。 */
@media (max-width: 560px) {
  .scan-results__toolbar {
    flex-direction: column;
    align-items: stretch;
  }

  .scan-results__filters {
    grid-template-columns: minmax(0, 1fr);
    align-items: stretch;
  }

  .scan-results__filters > * {
    width: 100%;
    max-width: none;
  }

  .scan-results__actions {
    justify-content: space-between;
  }
}

.scan-results__selected {
  color: var(--cf-text-muted);
}

.scan-results__toggle {
  min-height: 24px;
  padding: 0 var(--cf-space-3);
  border: 1px solid var(--cf-border-control);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface);
  color: var(--cf-text);
  font-size: var(--cf-text-sm);
  cursor: pointer;
}

.scan-results__toggle:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

/* 整块标签作为触控目标：移动端最小 24×24，提升复选框命中率。 */
.scan-results__check {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 24px;
  min-height: 24px;
  margin-right: var(--cf-space-2);
  cursor: pointer;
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
</style>
