<script setup lang="ts">
import { computed } from 'vue'
import type { CSVCompletePayload, CSVHeaderPayload } from '../../lib/ws/protocol'
import UiBadge from '../ui/UiBadge.vue'
import UiButton from '../ui/UiButton.vue'

const props = defineProps<{
  /** 后端最近一次 CSV 表头（可能为空，用作预览）。 */
  header: CSVHeaderPayload | null
  /** 后端最近一次 CSV 完成信息（为空表示尚未生成）。 */
  csv: CSVCompletePayload | null
}>()

const emit = defineEmits<{ (event: 'download'): void }>()

/** 状态徽标展示信息：中文文案、语气与原始值提示。 */
interface CsvBadge {
  label: string
  tone: 'success' | 'warning' | 'danger' | 'neutral'
  title: string
}

/** 已知失败状态原始值（其余非成功值按未知回退“完成”）。 */
const FAILURE_STATUSES = new Set(['failed', 'fail', 'error', 'failure'])

/** 表头预览文本。 */
function headerPreview(header: CSVHeaderPayload | null): string {
  if (!header || header.headers.length === 0) {
    return ''
  }
  return header.headers.join(', ')
}

/**
 * 将后端状态映射为中文徽标。
 *
 * 成功兼容 `ok`/`success`；`partial` 为“部分完成”（warning）；已知失败为“失败”
 * （danger）；其余未知非空状态回退“完成”（neutral），避免误标为危险。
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

/** 当前 CSV 完成状态对应的徽标。 */
const badge = computed(() => csvBadge(props.csv?.status ?? ''))

/** 后端是否提供了可下载的文件名；写盘失败时 file 为空串，应禁用下载。 */
const hasFile = computed(() => (props.csv?.file ?? '').trim() !== '')
</script>

<template>
  <section class="result-export__csv" aria-label="后端最近结果 CSV">
    <header class="result-export__csv-head">
      <h3>后端最近结果 CSV</h3>
      <UiBadge v-if="csv" :tone="badge.tone" :title="badge.title || undefined">
        {{ badge.label }}
      </UiBadge>
    </header>
    <template v-if="csv">
      <p class="result-export__csv-line">
        文件：<code>{{ csv.file || '未命名' }}</code>
        · 合格 {{ csv.qualifiedCount }} 行
      </p>
      <p v-if="hasFile" class="result-export__csv-line">{{ csv.message }}</p>
      <p v-else class="result-export__csv-line">本次结果未落盘，暂无可下载的后端 CSV</p>
      <div class="result-export__csv-actions">
        <UiButton
          variant="secondary"
          class="result-export__csv-download"
          :disabled="!hasFile"
          @click="emit('download')"
        >
          下载后端 CSV
        </UiButton>
      </div>
    </template>
    <template v-else>
      <p class="result-export__csv-line">
        后端尚未生成结果 CSV；完成官方或非标扫描/测试后可在此下载。
      </p>
      <p v-if="headerPreview(header)" class="result-export__csv-preview">
        表头预览：{{ headerPreview(header) }}
      </p>
    </template>
  </section>
</template>

<style scoped>
.result-export__csv {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  padding: var(--cf-space-4);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-md);
  background: var(--cf-surface);
}

.result-export__csv-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: var(--cf-space-2);
}

.result-export__csv-head h3 {
  font-size: var(--cf-text-md);
}

.result-export__csv-line {
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
  overflow-wrap: anywhere;
  word-break: normal;
}

.result-export__csv-line code {
  color: var(--cf-text);
  overflow-wrap: anywhere;
  word-break: normal;
}

.result-export__csv-preview {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
  overflow-wrap: anywhere;
  word-break: normal;
}

.result-export__csv-actions {
  display: flex;
  justify-content: flex-end;
}
</style>
