<script setup lang="ts">
import { computed } from 'vue'
import type { ScanResult } from '../../lib/ws/protocol'
import { withRowKeys } from '../../lib/official'
import { formatCopyIpPort } from '../../lib/ipDisplay'
import UiTable from '../ui/UiTable.vue'

const props = defineProps<{
  /** 地址库精简命中的 IP:端口结果，按到达顺序展示。 */
  results: ScanResult[]
}>()

const emit = defineEmits<{
  (event: 'copy', value: string): void
}>()

/** 精简命中仅含 IP 与端口；其余扫描字段为空，故单独展示两列。 */
const columns = [
  { key: 'ip', label: 'IP' },
  { key: 'port', label: '端口' },
]

const tableRows = computed(() => withRowKeys(props.results))

/** 点击 IP 按钮复制的文本：IPv4 为 ip:port，IPv6 为 [ip]:port。 */
function copyValue(row: Record<string, unknown>): string {
  return formatCopyIpPort(
    String(row.ip ?? ''),
    row.port as string | number | undefined,
  )
}
</script>

<template>
  <div class="compact-results">
    <UiTable
      :columns="columns"
      :rows="tableRows as unknown as Array<Record<string, unknown>>"
      row-key="key"
      caption="地址库精简命中"
      empty-text="暂无精简命中"
      :interactive="false"
    >
      <template #cell="{ row, column }">
        <button
          v-if="column.key === 'ip'"
          type="button"
          class="compact-results__ip"
          :title="`复制 ${copyValue(row)}`"
          @click="emit('copy', copyValue(row))"
        >
          {{ row.ip }}
        </button>
        <span v-else>{{ row[column.key] }}</span>
      </template>
    </UiTable>
  </div>
</template>

<style scoped>
.compact-results {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.compact-results__ip {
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
