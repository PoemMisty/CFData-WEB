<script setup lang="ts">
import { computed } from 'vue'
import type { CSVCompletePayload, LastResultPayload } from '../../lib/ws/protocol'
import UiBadge from '../ui/UiBadge.vue'
import UiButton from '../ui/UiButton.vue'
import UiModal from '../ui/UiModal.vue'

const props = defineProps<{
  /** 是否打开弹窗。 */
  open: boolean
  /** 上次结果负载；null 表示尚未加载。 */
  payload: LastResultPayload | null
}>()

const emit = defineEmits<{
  (event: 'close'): void
  (event: 'restore', payload: LastResultPayload): void
  (event: 'download', csv: CSVCompletePayload): void
}>()

/** CSV 预览最多展示的数据行数。 */
const PREVIEW_LIMIT = 20

/** 状态徽标展示信息。 */
interface CsvBadge {
  label: string
  tone: 'success' | 'warning' | 'danger' | 'neutral'
  title: string
}

/** 一套待展示/下载的 CSV（官方两套、非标单套）。 */
interface CsvEntry {
  /** 稳定 key（scan/test/nsb）。 */
  key: string
  /** 中文标题。 */
  title: string
  /** CSV 完成信息；null 表示该套未落盘。 */
  csv: CSVCompletePayload | null
}

/** 已知失败状态原始值（其余非成功值按未知回退“完成”）。 */
const FAILURE_STATUSES = new Set(['failed', 'fail', 'error', 'failure'])

/**
 * 将后端状态映射为中文徽标。
 *
 * 语义与 `ResultExportCsvPanel` 保持一致（成功兼容 `ok`/`success`、`partial` 为
 * “部分完成”、已知失败为“失败”、其余非空回退“完成”），避免同一份 CSV 在不同
 * 弹窗出现不一致的标签。
 */
function csvBadge(status: string): CsvBadge {
  const raw = status.trim()
  const normalized = raw.toLowerCase()
  if (normalized === 'ok' || normalized === 'success') {
    return { label: '成功', tone: 'success', title: raw }
  }
  if (normalized === 'partial') {
    return { label: '部分完成', tone: 'warning', title: raw }
  }
  if (FAILURE_STATUSES.has(normalized)) {
    return { label: '失败', tone: 'danger', title: raw }
  }
  return { label: '完成', tone: 'neutral', title: raw }
}

/**
 * 待展示的 CSV 套数：官方固定扫描/详细测试两套，非标单套。
 */
const csvEntries = computed<CsvEntry[]>(() => {
  const payload = props.payload
  if (!payload) {
    return []
  }
  if (payload.mode === 'official') {
    return [
      { key: 'scan', title: '扫描 CSV', csv: payload.scanCsv ?? null },
      { key: 'test', title: '详细测试 CSV', csv: payload.testCsv ?? null },
    ]
  }
  return [{ key: 'nsb', title: 'CSV', csv: payload.csv ?? null }]
})

/** 模式中文名。 */
const modeLabel = computed(() => (props.payload?.mode === 'nsb' ? '非标' : '官方'))

/** 两套 CSV（或单套）合计数据行数。 */
const totalRows = computed(() =>
  csvEntries.value.reduce((sum, entry) => sum + (entry.csv?.rows.length ?? 0), 0),
)

/** 某套 CSV 的状态徽标。 */
function entryBadge(entry: CsvEntry): CsvBadge {
  return csvBadge(entry.csv?.status ?? '')
}

/** 某套 CSV 的文件名展示；未落盘时明确标注。 */
function entryFileName(csv: CSVCompletePayload | null): string {
  const file = (csv?.file ?? '').trim()
  return file === '' ? '未落盘' : file
}

/** 某套 CSV 是否提供了可下载文件名；写盘失败时 file 为空串，应禁用下载。 */
function hasFile(csv: CSVCompletePayload | null): boolean {
  return (csv?.file ?? '').trim() !== ''
}

/** 某套 CSV 的预览表头。 */
function previewHeaders(csv: CSVCompletePayload | null): string[] {
  return csv?.headers ?? []
}

/** 某套 CSV 的预览数据行（最多前 20 行）。 */
function previewRows(csv: CSVCompletePayload | null): string[][] {
  return csv ? csv.rows.slice(0, PREVIEW_LIMIT) : []
}

/** 某套 CSV 是否还有更多行被截断。 */
function hasMore(csv: CSVCompletePayload | null): boolean {
  return (csv?.rows.length ?? 0) > PREVIEW_LIMIT
}

/** 请求下载指定套 CSV。 */
function onDownload(csv: CSVCompletePayload | null): void {
  if (csv) {
    emit('download', csv)
  }
}

/** 请求恢复到结果表。 */
function onRestore(): void {
  if (props.payload) {
    emit('restore', props.payload)
  }
}
</script>

<template>
  <UiModal :open="open" title="上次结果" size="lg" @close="emit('close')">
    <div v-if="payload" class="last-result" :data-mode="payload.mode">
      <section class="last-result__summary" aria-label="上次结果摘要">
        <header class="last-result__summary-head">
          <h3>摘要</h3>
        </header>
        <dl class="last-result__facts">
          <div class="last-result__fact">
            <dt>模式</dt>
            <dd>{{ modeLabel }}</dd>
          </div>
          <div class="last-result__fact">
            <dt>文件数据行合计</dt>
            <dd>{{ totalRows }}</dd>
          </div>
        </dl>
        <p v-if="csvEntries.length > 1" class="last-result__summary-hint">
          两套 CSV 行数相加（同一 IP 可能重复计数）
        </p>
      </section>

      <section
        v-for="entry in csvEntries"
        :key="entry.key"
        class="last-result__preview-card"
        :data-csv="entry.key"
        :aria-label="`${entry.title} 预览`"
      >
        <header class="last-result__preview-head">
          <h3>{{ entry.title }}</h3>
          <UiBadge
            v-if="entry.csv && hasFile(entry.csv)"
            :tone="entryBadge(entry).tone"
            :title="entryBadge(entry).title || undefined"
          >
            {{ entryBadge(entry).label }}
          </UiBadge>
          <UiBadge v-else tone="neutral">未落盘</UiBadge>
        </header>

        <dl class="last-result__facts">
          <div class="last-result__fact">
            <dt>文件名</dt>
            <dd><code>{{ entryFileName(entry.csv) }}</code></dd>
          </div>
          <div class="last-result__fact">
            <dt>合格数</dt>
            <dd>{{ entry.csv?.qualifiedCount ?? 0 }}</dd>
          </div>
          <div class="last-result__fact">
            <dt>数据行数</dt>
            <dd>{{ entry.csv?.rows.length ?? 0 }}</dd>
          </div>
        </dl>

        <p v-if="entry.csv && entry.csv.rows.length > 0" class="last-result__preview-count">
          <template v-if="hasMore(entry.csv)">
            仅预览前 {{ previewRows(entry.csv).length }} 行（共 {{ entry.csv.rows.length }} 行）
          </template>
          <template v-else>共 {{ entry.csv.rows.length }} 行</template>
        </p>

        <div
          v-if="entry.csv && previewHeaders(entry.csv).length > 0"
          class="last-result__table-scroll"
        >
          <table class="last-result__table">
            <caption>{{ entry.title }} 预览（最多 {{ PREVIEW_LIMIT }} 行）</caption>
            <thead>
              <tr>
                <th v-for="(header, index) in previewHeaders(entry.csv)" :key="index" scope="col">
                  {{ header }}
                </th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(row, rowIndex) in previewRows(entry.csv)" :key="rowIndex">
                <td v-for="(cell, cellIndex) in row" :key="cellIndex">
                  {{ cell ?? '' }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="last-result__hint">本次结果未落盘，暂无可预览的 CSV。</p>

        <div class="last-result__csv-actions">
          <UiButton
            variant="secondary"
            class="last-result__download"
            :aria-label="`下载${entry.title}`"
            :disabled="!hasFile(entry.csv)"
            @click="onDownload(entry.csv)"
          >
            下载 CSV
          </UiButton>
        </div>
      </section>
    </div>

    <template #footer>
      <UiButton variant="ghost" class="last-result__close" @click="emit('close')">
        关闭
      </UiButton>
      <UiButton class="last-result__restore" :disabled="!payload?.available" @click="onRestore">
        恢复到结果表
      </UiButton>
    </template>
  </UiModal>
</template>

<style scoped>
.last-result {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}

.last-result__summary,
.last-result__preview-card {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  padding: var(--cf-space-4);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-md);
  background: var(--cf-surface);
}

.last-result__summary-head,
.last-result__preview-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: var(--cf-space-2);
}

.last-result__summary-head h3,
.last-result__preview-head h3 {
  font-size: var(--cf-text-md);
}

.last-result__preview-count {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.last-result__summary-hint {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.last-result__facts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: var(--cf-space-2) var(--cf-space-4);
  margin: 0;
}

.last-result__fact {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.last-result__fact dt {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.last-result__fact dd {
  margin: 0;
  font-size: var(--cf-text-sm);
  color: var(--cf-text);
  overflow-wrap: anywhere;
}

.last-result__fact code {
  color: var(--cf-text);
  overflow-wrap: anywhere;
}

.last-result__csv-actions {
  display: flex;
  justify-content: flex-end;
}

/* 横向滚动容器：宽表不压缩列宽，避免内容挤压。 */
.last-result__table-scroll {
  overflow-x: auto;
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-sm);
}

.last-result__table {
  border-collapse: collapse;
  width: 100%;
  font-size: var(--cf-text-xs);
}

.last-result__table caption {
  padding: var(--cf-space-2);
  color: var(--cf-text-muted);
  text-align: left;
  caption-side: top;
}

.last-result__table th,
.last-result__table td {
  padding: var(--cf-space-2) var(--cf-space-3);
  border-bottom: 1px solid var(--cf-border);
  white-space: nowrap;
  text-align: left;
}

.last-result__table thead th {
  background: var(--cf-surface-alt);
  color: var(--cf-text-muted);
  font-weight: 600;
}

.last-result__table tbody tr:last-child td {
  border-bottom: 0;
}

.last-result__hint {
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
  overflow-wrap: anywhere;
}
</style>
