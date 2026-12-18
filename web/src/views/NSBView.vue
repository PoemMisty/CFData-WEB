<script setup lang="ts">
import { computed, ref } from 'vue'
import UiBadge from '../components/ui/UiBadge.vue'
import UiButton from '../components/ui/UiButton.vue'
import UiCard from '../components/ui/UiCard.vue'
import UiEmptyState from '../components/ui/UiEmptyState.vue'
import UiNoticeBanner from '../components/ui/UiNoticeBanner.vue'
import NsbControls from '../components/nsb/NsbControls.vue'
import NsbProgress from '../components/nsb/NsbProgress.vue'
import NsbResultsTable from '../components/nsb/NsbResultsTable.vue'
import ResultExportModal from '../components/results/ResultExportModal.vue'
import ResultSortModal from '../components/results/ResultSortModal.vue'
import ResultDock from '../components/results/ResultDock.vue'
import LastResultModal from '../components/results/LastResultModal.vue'
import { isUntestedSpeed } from '../lib/nsb'
import { SPEED_CLEARED_BANNER_TEXT } from '../lib/progress'
import { useNsbPage } from '../composables/useNsbPage'
import { useLastResult } from '../composables/useLastResult'
import { useToast } from '../composables/useToast'
import type { LastResultPayload } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'

/** 连接状态徽标语气；与 Header 保持一致。 */
type ConnectionTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info'

const page = useNsbPage()
/** 进度/测速结束清空提示 store（结果区持久提示条）。 */
const progress = useProgressStore()
/** 结果操作弹窗开关。 */
const exportOpen = ref(false)
/** 筛选排序弹窗开关。 */
const sortOpen = ref(false)
/** 结果坞组件引用：打开弹窗前先收起菜单并把焦点还给 FAB。 */
const dockRef = ref<InstanceType<typeof ResultDock> | null>(null)
/** 上次结果弹窗开关。 */
const lastOpen = ref(false)
const toast = useToast()
const {
  loading: lastLoading,
  payload: lastPayload,
  load: loadLastResult,
  restore: restoreLastResult,
  download: downloadLastCsv,
  reset: resetLastResult,
} = useLastResult()

/** 点击「上次结果」：查询非标上次结果，成功才打开弹窗。 */
async function openLastResult(): Promise<void> {
  // 打开前清空上一轮负载；关闭/恢复时保留，避免离场动画期间闪空内容。
  resetLastResult()
  const result = await loadLastResult('nsb')
  if (result) {
    lastOpen.value = true
  }
}

/** 关闭上次结果弹窗；负载保留到下次打开前再清空。 */
function closeLastResult(): void {
  lastOpen.value = false
}

/** 从结果坞打开筛选排序弹窗：先收起菜单并把焦点还给 FAB，保证关闭后焦点可归还。 */
function openSortFromDock(): void {
  dockRef.value?.closeAndFocus()
  sortOpen.value = true
}

/** 从结果坞打开结果操作弹窗：先收起菜单并把焦点还给 FAB，保证关闭后焦点可归还。 */
function openExportFromDock(): void {
  dockRef.value?.closeAndFocus()
  exportOpen.value = true
}

/** 恢复上次结果：替换结果表、关闭弹窗并提示；失败不关闭。 */
function restoreLast(payload: LastResultPayload): void {
  if (!restoreLastResult(payload)) {
    return
  }
  toast.success('已恢复上次结果')
  lastOpen.value = false
}
const {
  connection,
  config,
  task,
  form,
  formErrors,
  pending,
  ipTypeFilter,
  qualifiedFilter,
  mergedRows,
  visibleRows,
  nsbProgress,
  nsbReallinkProgress,
  nsbRunning,
  otherRunning,
  canStart,
  canSpeed,
  canReallink,
  canStop,
  hasResults,
  updateForm,
  loadCurrentSettings,
  resetDefaults,
  startScan,
  reallinkStart,
  stopTask,
  speedOne,
  speedAll,
  speedContinue,
  clearAll,
  copyText,
} = page

/** 页面连接徽标：文案与语气随 store 状态变化，与 Header 一致。 */
const connectionBadge = computed<{ label: string; tone: ConnectionTone }>(() => {
  switch (connection.status) {
    case 'open':
      return { label: '已连接', tone: 'success' }
    case 'connecting':
      return { label: '连接中', tone: 'info' }
    case 'reconnecting':
      return { label: '重连中', tone: 'warning' }
    case 'closed':
      return { label: '未连接', tone: 'danger' }
    default:
      return { label: '未连接', tone: 'neutral' }
  }
})

/** 过滤为空但底层有数据时提示“无匹配结果”。 */
const emptyText = computed(() =>
  visibleRows.value.length === 0 && mergedRows.value.length > 0 ? '无匹配结果' : undefined,
)

/** 是否仍有未测速行；“继续测速”仅在存在未测速行时展示。 */
const hasUntested = computed(() => mergedRows.value.some((row) => isUntestedSpeed(row.speed)))

/** 进度条文案：按当前任务模式区分非标测速、链路复验与普通非标任务。 */
const progressLabel = computed(() => {
  switch (nsbProgress.value?.mode) {
    case 'speed':
      return '非标测速进度'
    case 'reallink':
      return '链路复验进度'
    default:
      return '非标任务进度'
  }
})

/**
 * “开始扫描”按钮 loading：仅扫描发送中或非标扫描任务运行时展示。
 *
 * 归属非标的测速任务只展示进度条，不应让开始按钮持续 loading 造成误判。
 */
const startLoading = computed(
  () => pending.value === 'start' || (task.running && task.current?.mode === 'nsb'),
)
</script>

<template>
  <section class="view nsb" :class="{ 'nsb--floating': hasResults }">
    <header class="view__head">
      <div class="nsb__heading">
        <h1>非标优选</h1>
        <UiBadge :tone="connectionBadge.tone">
          {{ connectionBadge.label }}
        </UiBadge>
      </div>
      <p>
        上传文件、网络 URL 或混合输入提供非标目标，扫描后对结果做详细测试与测速；参数不写入已保存配置。
      </p>
    </header>

    <div v-if="!connection.connected" class="nsb__banner" role="status">
      未连接：连接建立后可开始扫描、测速、链路复验与停止。
    </div>
    <div v-else-if="otherRunning" class="nsb__banner" role="status">
      其他任务运行中：请等待结束或先停止当前任务。
    </div>
    <div v-if="config.lastError" class="nsb__banner nsb__banner--error" role="alert">
      配置操作失败：{{ config.lastError }}
      <UiButton
        v-if="connection.connected"
        size="sm"
        variant="secondary"
        class="nsb__retry-config"
        @click="config.load()"
      >
        重试
      </UiButton>
    </div>

    <UiCard title="非标参数" subtitle="内联覆盖仅随本次任务上报，不修改已保存配置。">
      <NsbControls
        :model-value="form"
        :disabled="nsbRunning"
        :can-load-current="connection.connected"
        :errors="formErrors"
        @update:model-value="updateForm"
        @load-current="loadCurrentSettings"
        @reset-default="resetDefaults"
      />
      <div class="nsb__actions">
        <div class="nsb__action-group">
          <UiButton
            class="nsb__start"
            :disabled="!canStart"
            :loading="startLoading"
            @click="startScan"
          >
            开始扫描
          </UiButton>
        </div>
        <div class="nsb__action-group">
          <UiButton
            variant="secondary"
            class="nsb__last-result"
            :disabled="!connection.connected || task.running"
            :loading="lastLoading"
            @click="openLastResult"
          >
            上次结果
          </UiButton>
        </div>
        <div v-if="task.running" class="nsb__action-group">
          <UiButton
            variant="danger"
            class="nsb__stop"
            :disabled="!canStop || pending !== null"
            @click="stopTask"
          >
            停止
          </UiButton>
        </div>
      </div>
    </UiCard>

    <NsbProgress v-if="nsbProgress" :snapshot="nsbProgress" :label="progressLabel" />

    <NsbProgress
      v-if="nsbReallinkProgress"
      :snapshot="nsbReallinkProgress"
      label="链路复验进度"
      :reallink-applied="progress.nsbReallinkApplied"
    />

    <UiNoticeBanner
      v-if="progress.speedCleared.nsb"
      class="nsb__speed-notice"
      close-focus-target=".nsb__results"
      @close="progress.clearSpeedFailure('nsb')"
    >
      {{ SPEED_CLEARED_BANNER_TEXT }}
    </UiNoticeBanner>

    <div
      class="nsb__results"
      role="region"
      aria-label="非标结果区域"
      tabindex="-1"
    >
    <UiCard
      v-if="hasResults"
      title="非标结果"
      subtitle="默认按延迟升序展示，可用“筛选排序”调整三级优先级；测速结果按 IP:端口合并，过滤仅影响展示。"
    >
      <template #actions>
        <UiButton
          variant="secondary"
          size="sm"
          class="nsb__reallink"
          :disabled="!canReallink"
          :loading="pending === 'reallink'"
          @click="reallinkStart"
        >
          链路复验
        </UiButton>
      </template>
      <NsbResultsTable
        :rows="visibleRows"
        :compact="form.compactTable"
        :ip-type-filter="ipTypeFilter"
        :qualified-filter="qualifiedFilter"
        :speed-disabled="!canSpeed"
        :min-mb="form.speedMinMB ?? 0.1"
        :has-untested="hasUntested"
        :empty-text="emptyText"
        @update:ip-type-filter="ipTypeFilter = $event"
        @update:qualified-filter="qualifiedFilter = $event"
        @speed="speedOne"
        @speed-all="speedAll"
        @speed-continue="speedContinue"
        @copy="copyText"
      />
    </UiCard>

    <UiCard v-else-if="!task.running">
      <UiEmptyState
        title="尚无非标结果"
        description="设置输入与参数后点击“开始扫描”；结果可进一步做测速。"
      />
    </UiCard>
    </div>

    <ResultDock ref="dockRef" :visible="hasResults">
      <UiButton variant="ghost" class="nsb__clear" @click="clearAll">
        清空结果
      </UiButton>
      <UiButton
        v-if="mergedRows.length > 0"
        variant="secondary"
        class="nsb__sort"
        @click="openSortFromDock"
      >
        筛选排序
      </UiButton>
      <UiButton variant="secondary" class="nsb__result-actions" @click="openExportFromDock">
        结果操作
      </UiButton>
    </ResultDock>

    <ResultExportModal :open="exportOpen" default-source="nsb" @close="exportOpen = false" />
    <ResultSortModal :open="sortOpen" mode="nsb" @close="sortOpen = false" />

    <LastResultModal
      :open="lastOpen"
      :payload="lastPayload"
      @close="closeLastResult"
      @restore="restoreLast"
      @download="downloadLastCsv"
    />
  </section>
</template>

<style scoped>
.nsb {
  gap: var(--cf-space-5);
}

/* 结果区持久容器：兼作横幅关闭后的可编程焦点落点。 */
.nsb__results {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-5);
  min-width: 0;
}

.nsb__heading {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
}

.nsb__banner {
  padding: var(--cf-space-3) var(--cf-space-4);
  border: 1px solid var(--cf-info);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-info-soft);
  color: var(--cf-info);
  font-size: var(--cf-text-sm);
}

.nsb__banner--error {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
  border-color: var(--cf-danger);
  background: var(--cf-danger-soft);
  color: var(--cf-danger);
}

.nsb__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-3);
  margin-top: var(--cf-space-4);
}

/* 宽屏按语义分组横排；分组间以细分隔线视觉区分。 */
.nsb__action-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-2);
  min-width: 0;
}

.nsb__action-group + .nsb__action-group {
  padding-left: var(--cf-space-3);
  border-left: 1px solid var(--cf-border);
}

/* 右下角圆形悬浮按钮出现时预留滚动空间，避免遮挡最后一张卡片。 */
.nsb--floating {
  padding-bottom: calc(var(--cf-space-6) + 72px);
}

/* 窄屏：分组各占整行、组内按钮等宽两列；单个按钮跨满整行，避免半行悬空。 */
@media (max-width: 560px) {
  .nsb__actions {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    align-items: stretch;
    gap: var(--cf-space-3);
  }

  .nsb__action-group {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--cf-space-2);
    padding-left: 0;
    padding-top: 0;
    border-left: 0;
    border-top: 0;
  }

  /* 窄屏仅用 gap 分隔分组，彻底移除分组间边框/内边距，保证首按钮左缘与同列宽度一致。 */
  .nsb__action-group + .nsb__action-group {
    padding-left: 0;
    padding-top: 0;
    border-left: 0;
    border-top: 0;
  }

  .nsb__action-group > :only-child {
    grid-column: 1 / -1;
  }

  .nsb__action-group .ui-button {
    width: 100%;
  }
}

/* 更窄屏：所有按钮整行铺满，保证触控尺寸与可读性。 */
@media (max-width: 480px) {
  .nsb__action-group {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
