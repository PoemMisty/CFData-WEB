<script setup lang="ts">
/** 表格列定义。 */
interface TableColumn {
  key: string
  label: string
  align?: 'left' | 'center' | 'right'
  width?: string
}

const props = withDefaults(
  defineProps<{
    columns: TableColumn[]
    rows: Array<Record<string, unknown>>
    rowKey?: string
    caption?: string
    emptyText?: string
    /** 是否提供行点击暗示（hover 背景/指针）；无行点击行为的表应设 false。 */
    interactive?: boolean
    /**
     * 可选：为每行返回额外 HTML 属性（如 `data-*`）。
     *
     * 供调用方标注行级测试定位/无障碍信息；返回空对象表示不附加属性。
     */
    rowAttrs?: (row: Record<string, unknown>, index: number) => Record<string, string>
  }>(),
  {
    rowKey: '',
    caption: '',
    emptyText: '暂无数据',
    interactive: true,
    rowAttrs: undefined,
  },
)

const emit = defineEmits<{
  (event: 'row-click', row: Record<string, unknown>, index: number, payload: MouseEvent): void
}>()

/** 行唯一键；未指定 rowKey 时退回索引。 */
function keyOf(row: Record<string, unknown>, index: number): string | number {
  if (props.rowKey && row[props.rowKey] !== undefined) {
    return String(row[props.rowKey])
  }
  return index
}

/** 向上抛出整行点击事件（含原生事件，供调用方判断点击目标）。 */
function handleRowClick(row: Record<string, unknown>, index: number, event: MouseEvent): void {
  emit('row-click', row, index, event)
}
</script>

<template>
  <div class="ui-table__wrap">
    <table class="ui-table" :class="{ 'ui-table--static': !interactive }">
      <caption v-if="caption" class="sr-only">
        {{ caption }}
      </caption>
      <thead>
        <tr>
          <th
            v-for="column in columns"
            :key="column.key"
            :style="{ width: column.width, textAlign: column.align ?? 'left' }"
            scope="col"
          >
            {{ column.label }}
          </th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="rows.length === 0">
          <td :colspan="columns.length" class="ui-table__empty">{{ emptyText }}</td>
        </tr>
        <template v-else>
          <tr
            v-for="(row, index) in rows"
            :key="keyOf(row, index)"
            class="ui-table__row"
            v-bind="rowAttrs ? rowAttrs(row, index) : undefined"
            @click="handleRowClick(row, index, $event)"
          >
            <td
              v-for="column in columns"
              :key="column.key"
              :style="{ textAlign: column.align ?? 'left' }"
            >
              <slot name="cell" :row="row" :column="column" :value="row[column.key]" :index="index">
                {{ row[column.key] }}
              </slot>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.ui-table__wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-md);
}

.ui-table {
  font-size: var(--cf-text-sm);
}

.ui-table th,
.ui-table td {
  padding: var(--cf-space-3) var(--cf-space-4);
  border-bottom: 1px solid var(--cf-border);
  white-space: nowrap;
}

.ui-table thead th {
  font-size: var(--cf-text-xs);
  font-weight: 600;
  letter-spacing: 0.02em;
  text-transform: uppercase;
  color: var(--cf-text-muted);
  background: var(--cf-surface-alt);
}

.ui-table tbody tr:last-child td {
  border-bottom: 0;
}

.ui-table__row {
  transition: background-color var(--cf-transition-fast);
}

.ui-table__row:hover {
  background: var(--cf-surface-alt);
  cursor: pointer;
}

/* 无行点击行为的表：不提供 hover 背景与手型，避免误导可点击。 */
.ui-table--static .ui-table__row:hover {
  background: transparent;
  cursor: default;
}

.ui-table__empty {
  padding: var(--cf-space-6);
  text-align: center;
  color: var(--cf-text-muted);
}
</style>
