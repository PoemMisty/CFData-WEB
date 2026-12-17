/*
 * 结果“筛选排序”弹窗：选择丢包率/延迟/网速的三级排序优先级。
 *
 * 过滤能力沿用表格既有筛选，本弹窗只负责排序；应用后由 results store 保存优先级，
 * 表格展示与导出/复制/上传顺序同步更新。选择与 v1 一致：去掉重复项后按选择顺序
 * 参与比较，丢包率/延迟升序、网速降序。留空（“不参与排序”）表示不额外排序、沿用
 * 表格内置默认顺序；不存在 v1 所谓“默认三级优先级”。
 */
<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  normalizeSortPriorities,
  SORT_METRIC_LABELS,
  SORT_METRICS,
  type SortMetric,
} from '../../lib/resultSort'
import { useResultsStore } from '../../stores/results'
import UiButton from '../ui/UiButton.vue'
import UiModal from '../ui/UiModal.vue'

/** 下拉值：空串表示该级不参与排序。 */
type SortChoice = SortMetric | ''

const props = defineProps<{
  /** 是否打开弹窗。 */
  open: boolean
  /** 排序目标：官方详细测试或非标结果。 */
  mode: 'official' | 'nsb'
}>()

const emit = defineEmits<{ (event: 'close'): void }>()

const results = useResultsStore()
const priority1 = ref<SortChoice>('')
const priority2 = ref<SortChoice>('')
const priority3 = ref<SortChoice>('')

/** 打开时把当前已应用的优先级载入下拉；未应用过则全部留空（默认顺序）。 */
watch(
  () => props.open,
  (open) => {
    if (!open) {
      return
    }
    const current =
      props.mode === 'official' ? results.officialSortPriorities : results.nsbSortPriorities
    priority1.value = current[0] ?? ''
    priority2.value = current[1] ?? ''
    priority3.value = current[2] ?? ''
  },
  { immediate: true },
)

/** 应用当前选择：去重后保存并关闭；全空表示清空优先级、恢复默认顺序。 */
function apply(): void {
  const priorities = normalizeSortPriorities([priority1.value, priority2.value, priority3.value])
  results.setSortPriorities(props.mode, priorities)
  emit('close')
}

/** 恢复默认排序：清空优先级并同步把下拉置为“不参与排序”。 */
function resetSort(): void {
  priority1.value = ''
  priority2.value = ''
  priority3.value = ''
  results.setSortPriorities(props.mode, [])
  emit('close')
}

/** 弹窗标题。 */
const title = computed(() =>
  props.mode === 'official' ? '筛选排序：官方详细测试' : '筛选排序：非标结果',
)
</script>

<template>
  <UiModal :open="open" :title="title" @close="emit('close')">
    <div class="sort-modal">
      <p class="sort-modal__hint">
        按优先级组合排序；丢包率与延迟从低到高，网速从高到低（未测速排在测速失败之前）。
        重复选择会自动去重，先选者优先。留空表示不参与排序、沿用表格默认顺序；
        过滤沿用表格现有筛选。
      </p>
      <label class="sort-modal__field">
        <span>第 1 优先级</span>
        <select v-model="priority1" data-sort-priority-1>
          <option value="">不参与排序（默认）</option>
          <option v-for="metric in SORT_METRICS" :key="metric" :value="metric">
            {{ SORT_METRIC_LABELS[metric] }}
          </option>
        </select>
      </label>
      <label class="sort-modal__field">
        <span>第 2 优先级</span>
        <select v-model="priority2" data-sort-priority-2>
          <option value="">不参与排序（默认）</option>
          <option v-for="metric in SORT_METRICS" :key="metric" :value="metric">
            {{ SORT_METRIC_LABELS[metric] }}
          </option>
        </select>
      </label>
      <label class="sort-modal__field">
        <span>第 3 优先级</span>
        <select v-model="priority3" data-sort-priority-3>
          <option value="">不参与排序（默认）</option>
          <option v-for="metric in SORT_METRICS" :key="metric" :value="metric">
            {{ SORT_METRIC_LABELS[metric] }}
          </option>
        </select>
      </label>
    </div>
    <template #footer>
      <UiButton variant="ghost" data-reset-sort @click="resetSort">恢复默认排序</UiButton>
      <UiButton variant="secondary" @click="emit('close')">取消</UiButton>
      <UiButton variant="primary" data-apply-sort @click="apply">应用排序</UiButton>
    </template>
  </UiModal>
</template>

<style scoped>
.sort-modal {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
}

.sort-modal__hint {
  margin: 0 0 var(--cf-space-1);
  color: var(--cf-text-muted);
  font-size: var(--cf-text-sm);
}

.sort-modal__field {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--cf-space-3);
  font-size: var(--cf-text-sm);
}

/* 原生下拉与 UiSelect 对齐：使用 control 边框（≥3:1），并补 hover/focus 反馈。 */
.sort-modal__field select {
  /* 固定宽度：三级优先级标签长度不完全相同，固定列宽保证三个下拉等宽对齐。 */
  width: 10rem;
  min-width: 0;
  height: 40px;
  padding: 0 var(--cf-space-3);
  border: 1px solid var(--cf-border-control);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface);
  color: var(--cf-text);
  cursor: pointer;
  transition:
    border-color var(--cf-transition-fast),
    box-shadow var(--cf-transition-fast);
}

.sort-modal__field select:hover:not(:disabled) {
  border-color: var(--cf-border-control-hover);
}

.sort-modal__field select:focus-visible,
.sort-modal__field select:focus {
  outline: none;
  border-color: var(--cf-primary);
  box-shadow: 0 0 0 3px var(--cf-primary-soft);
}
</style>
