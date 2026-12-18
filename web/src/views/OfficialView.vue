<script setup lang="ts">
import { computed, ref } from 'vue'
import UiBadge from '../components/ui/UiBadge.vue'
import UiButton from '../components/ui/UiButton.vue'
import UiCard from '../components/ui/UiCard.vue'
import UiEmptyState from '../components/ui/UiEmptyState.vue'
import UiNoticeBanner from '../components/ui/UiNoticeBanner.vue'
import DataCenterSummary from '../components/official/DataCenterSummary.vue'
import OfficialControls from '../components/official/OfficialControls.vue'
import OfficialProgress from '../components/official/OfficialProgress.vue'
import ScanResultsTable from '../components/official/ScanResultsTable.vue'
import TestResultsTable from '../components/official/TestResultsTable.vue'
import CompactResultsTable from '../components/official/CompactResultsTable.vue'
import ResultExportModal from '../components/results/ResultExportModal.vue'
import ResultSortModal from '../components/results/ResultSortModal.vue'
import ResultDock from '../components/results/ResultDock.vue'
import LastResultModal from '../components/results/LastResultModal.vue'
import { useOfficialPage } from '../composables/useOfficialPage'
import { useLastResult } from '../composables/useLastResult'
import { useToast } from '../composables/useToast'
import { SPEED_CLEARED_BANNER_TEXT } from '../lib/progress'
import type { LastResultPayload } from '../lib/ws/protocol'
import { useProgressStore } from '../stores/progress'

/** 连接状态徽标语气；与 Header 保持一致。 */
type ConnectionTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info'

const page = useOfficialPage()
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

/** 点击「上次结果」：查询官方上次结果，成功才打开弹窗。 */
async function openLastResult(): Promise<void> {
  // 打开前清空上一轮负载，避免残留；关闭/恢复时不再立即清空，让弹窗离场动画
  // 期间仍有内容，不会闪一下空弹窗。
  resetLastResult()
  const result = await loadLastResult('official')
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
  selectedIps,
  testFilter,
  testDc,
  testDcOptions,
  scopedTestRows,
  visibleTestRows,
  scanResults,
  mergedTestRows,
  compactResults,
  scanCollapsed,
  toggleScan,
  dcSummary,
  speedableDcs,
  officialProgress,
  officialRunning,
  otherRunning,
  canStart,
  canTest,
  canSpeed,
  canCompact,
  canStop,
  hasResults,
  updateForm,
  loadCurrentSettings,
  resetDefaults,
  startScan,
  stopTask,
  testAll,
  testSelected,
  testDC,
  compactAddress,
  speedOne,
  speedDC,
  speedAll,
  speedContinue,
  clearAll,
  copyText,
} = page

/** 是否存在官方扫描/测试结果（不含地址库精简命中）。 */
const hasOfficialResults = computed(
  () => scanResults.value.length > 0 || mergedTestRows.value.length > 0,
)

/**
 * 当前 DC 筛选范围内是否仍有未测速行；“继续测速”仅在存在未测速行时展示。
 *
 * 基于 `scopedTestRows`：不受合格过滤影响，但跟随数据中心下拉筛选。
 */
const hasUntestedTestRows = computed(() =>
  scopedTestRows.value.some((row) => !String(row.speed ?? '').trim()),
)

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

/**
 * “开始扫描”按钮 loading：仅扫描发送中或官方扫描任务运行时展示。
 *
 * 归属官方的测速任务只展示进度条，不应让开始按钮持续 loading 造成误判。
 */
const startLoading = computed(
  () => pending.value === 'start' || (task.running && task.current?.mode === 'official'),
)
</script>

<template>
  <section class="view official" :class="{ 'official--floating': hasResults }">
    <header class="view__head">
      <div class="official__heading">
        <h1>官方优选</h1>
        <UiBadge :tone="connectionBadge.tone">
          {{ connectionBadge.label }}
        </UiBadge>
      </div>
      <p>
        按内联参数扫描官方 IP，随后对选中或全部结果做详细测试与测速，并可精简地址库；参数不写入已保存配置。
      </p>
    </header>

    <div v-if="!connection.connected" class="official__banner" role="status">
      未连接：连接建立后可开始扫描、测试、测速与精简地址库。
    </div>
    <div v-else-if="otherRunning" class="official__banner" role="status">
      其他任务运行中：请等待结束或先停止当前任务。
    </div>
    <div v-if="config.lastError" class="official__banner official__banner--error" role="alert">
      配置操作失败：{{ config.lastError }}
      <UiButton
        v-if="connection.connected"
        size="sm"
        variant="secondary"
        class="official__retry-config"
        @click="config.load()"
      >
        重试
      </UiButton>
    </div>

    <UiCard title="官方参数" subtitle="内联覆盖仅随本次任务上报，不修改已保存配置。">
      <OfficialControls
        :model-value="form"
        :disabled="officialRunning"
        :can-load-current="connection.connected"
        :errors="formErrors"
        :compact-visible="connection.connected && !task.running"
        :can-compact="canCompact"
        :compact-loading="pending === 'compact'"
        @update:model-value="updateForm"
        @load-current="loadCurrentSettings"
        @reset-default="resetDefaults"
        @compact="compactAddress"
      />
      <div class="official__actions">
        <div class="official__action-group">
          <UiButton
            class="official__start"
            :disabled="!canStart"
            :loading="startLoading"
            @click="startScan"
          >
            开始扫描
          </UiButton>
        </div>
        <div class="official__action-group">
          <UiButton
            variant="secondary"
            class="official__last-result"
            :disabled="!connection.connected || task.running"
            :loading="lastLoading"
            @click="openLastResult"
          >
            上次结果
          </UiButton>
        </div>
        <div v-if="task.running" class="official__action-group">
          <UiButton
            variant="danger"
            class="official__stop"
            :disabled="!canStop || pending !== null"
            @click="stopTask"
          >
            停止
          </UiButton>
        </div>
      </div>
    </UiCard>

    <OfficialProgress
      v-if="officialProgress"
      :snapshot="officialProgress"
      :label="
        officialProgress.mode === 'speed'
          ? '官方测速进度'
          : officialProgress.mode === 'compact'
            ? '地址库精简进度'
            : '官方任务进度'
      "
    />

    <UiNoticeBanner
      v-if="progress.speedCleared.official"
      class="official__speed-notice"
      close-focus-target=".official__results"
      @close="progress.clearSpeedFailure('official')"
    >
      {{ SPEED_CLEARED_BANNER_TEXT }}
    </UiNoticeBanner>

    <div
      class="official__results"
      role="region"
      aria-label="官方结果区域"
      tabindex="-1"
    >
    <template v-if="hasOfficialResults">
      <UiCard
        v-if="dcSummary.length > 0"
        title="数据中心"
        subtitle="按数据中心测试或测速；无需手输三字码。"
      >
        <DataCenterSummary
          :rows="dcSummary"
          :can-test="canTest"
          :can-speed="canSpeed"
          :speedable-dcs="speedableDcs"
          @test="testDC"
          @speed="speedDC"
        />
      </UiCard>

      <UiCard
        v-if="scanResults.length > 0"
        title="扫描结果"
        subtitle="按延迟升序展示；勾选后可只测试选中 IP。"
      >
        <template #actions>
          <UiButton
            variant="secondary"
            size="sm"
            class="official__test-all"
            :disabled="!canTest"
            @click="testAll"
          >
            测试全部
          </UiButton>
          <UiButton
            v-if="selectedIps.length > 0"
            variant="secondary"
            size="sm"
            class="official__test-selected"
            :disabled="!canTest"
            @click="testSelected"
          >
            测试选中
          </UiButton>
          <UiButton
            size="sm"
            variant="ghost"
            class="official__scan-toggle"
            :aria-expanded="!scanCollapsed"
            @click="toggleScan"
          >
            {{ scanCollapsed ? '展开' : '收起' }}
          </UiButton>
        </template>
        <ScanResultsTable
          v-if="!scanCollapsed"
          :results="scanResults"
          v-model:selected="selectedIps"
          @copy="copyText"
        />
        <p v-else class="official__scan-collapsed">
          已收起 {{ scanResults.length }} 条扫描结果
          <template v-if="selectedIps.length > 0">，已选 {{ selectedIps.length }} 个 IP</template>
        </p>
      </UiCard>

      <UiCard
        v-if="mergedTestRows.length > 0"
        title="详细测试"
        subtitle="测速结果按 IP 合并；合格过滤与数据中心筛选仅影响展示，可用“筛选排序”调整三级优先级。"
      >
        <TestResultsTable
          :rows="visibleTestRows"
          :min-mb="form.speedMinMB ?? 0.1"
          :filter="testFilter"
          :dc-filter="testDc"
          :dc-options="testDcOptions"
          :speed-disabled="!canSpeed"
          :has-untested="hasUntestedTestRows"
          :empty-text="visibleTestRows.length === 0 && mergedTestRows.length > 0 ? '无匹配结果' : undefined"
          @update:filter="testFilter = $event"
          @update:dc-filter="testDc = $event"
          @speed="speedOne"
          @speed-all="speedAll"
          @speed-continue="speedContinue"
          @copy="copyText"
        />
      </UiCard>
    </template>

    <UiCard
      v-if="compactResults.length > 0"
      title="地址库精简命中"
      subtitle="精简命中的 IPv4 地址段随任务逐条到达；结果不并入官方扫描/测试。"
    >
      <CompactResultsTable :results="compactResults" @copy="copyText" />
    </UiCard>

    <UiCard v-if="!hasResults && !task.running">
      <UiEmptyState
        title="尚无官方结果"
        description="设置参数后点击“开始扫描”；扫描结果可进一步做详细测试与测速。"
      />
    </UiCard>
    </div>

    <ResultDock ref="dockRef" :visible="hasResults">
      <UiButton variant="ghost" class="official__clear" @click="clearAll">
        清空结果
      </UiButton>
      <UiButton
        v-if="mergedTestRows.length > 0"
        variant="secondary"
        class="official__sort"
        @click="openSortFromDock"
      >
        筛选排序
      </UiButton>
      <UiButton
        v-if="hasOfficialResults"
        variant="secondary"
        class="official__result-actions"
        @click="openExportFromDock"
      >
        结果操作
      </UiButton>
    </ResultDock>

    <ResultExportModal
      :open="exportOpen"
      default-source="officialTest"
      @close="exportOpen = false"
    />

    <ResultSortModal :open="sortOpen" mode="official" @close="sortOpen = false" />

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
.official {
  gap: var(--cf-space-5);
}

/* 结果区持久容器：兼作横幅关闭后的可编程焦点落点。 */
.official__results {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-5);
  min-width: 0;
}

.official__heading {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
}

.official__banner {
  padding: var(--cf-space-3) var(--cf-space-4);
  border: 1px solid var(--cf-info);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-info-soft);
  color: var(--cf-info);
  font-size: var(--cf-text-sm);
}

/* 扫描结果收起后的占位提示；卡片仅在存在扫描结果时渲染。 */
.official__scan-collapsed {
  margin: 0;
  color: var(--cf-text-muted);
  font-size: var(--cf-text-sm);
}

.official__banner--error {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
  border-color: var(--cf-danger);
  background: var(--cf-danger-soft);
  color: var(--cf-danger);
}

.official__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-3);
  margin-top: var(--cf-space-4);
}

/* 右下角圆形悬浮按钮出现时预留滚动空间，避免遮挡最后一张卡片。 */
.official--floating {
  padding-bottom: calc(var(--cf-space-6) + 72px);
}

/* 宽屏按语义分组横排；分组间以细分隔线视觉区分。 */
.official__action-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-2);
  min-width: 0;
}

.official__action-group + .official__action-group {
  padding-left: var(--cf-space-3);
  border-left: 1px solid var(--cf-border);
}

/* 窄屏：分组各占整行、组内按钮等宽两列；单个按钮跨满整行，避免半行悬空。 */
@media (max-width: 560px) {
  .official__actions {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    align-items: stretch;
    gap: var(--cf-space-3);
  }

  .official__action-group {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--cf-space-2);
    padding-left: 0;
    padding-top: 0;
    border-left: 0;
    border-top: 0;
  }

  /* 窄屏仅用 gap 分隔分组，彻底移除分组间边框/内边距，保证首按钮左缘与同列宽度一致。 */
  .official__action-group + .official__action-group {
    padding-left: 0;
    padding-top: 0;
    border-left: 0;
    border-top: 0;
  }

  .official__action-group > :only-child {
    grid-column: 1 / -1;
  }

  .official__action-group .ui-button {
    width: 100%;
  }
}

/* 更窄屏：所有按钮整行铺满，保证触控尺寸与可读性。 */
@media (max-width: 480px) {
  .official__action-group {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
