<script setup lang="ts">
import UiBadge from '../components/ui/UiBadge.vue'
import UiButton from '../components/ui/UiButton.vue'
import UiCard from '../components/ui/UiCard.vue'
import UiEmptyState from '../components/ui/UiEmptyState.vue'
import UiSelect from '../components/ui/UiSelect.vue'
import { useLogsView } from '../composables/useLogsView'
import { useServerLogDownload } from '../composables/useServerLogDownload'

const { loading: serverLogLoading, downloadServerLog } = useServerLogDownload()

const {
  store,
  listRef,
  paused,
  levelOptions,
  shownText,
  isEmpty,
  isFilteredEmpty,
  setLevel,
  togglePause,
  copyFiltered,
  clear,
  levelLabel,
  levelTone,
  formatTime,
} = useLogsView()
</script>

<template>
  <section class="view logs">
    <header class="view__head">
      <h1>运行日志</h1>
      <p>
        实时汇总服务端 <code>system/log</code>、无 <code>id</code> 的
        <code>system/error</code> 与页面脚本错误诊断；最多保留最近
        {{ store.limit }} 条。可下载服务端调试日志（需在设置中开启调试日志）。
      </p>
    </header>

    <UiCard padding="none">
      <div class="logs__toolbar">
        <UiSelect
          class="logs__level"
          :model-value="store.level"
          :options="levelOptions"
          label="日志级别"
          hint="按级别过滤下方日志；不影响接收与存储。"
          @update:model-value="setLevel"
        />
        <p class="logs__count" aria-live="off">{{ shownText }}</p>
        <div class="logs__actions">
          <UiButton class="logs__pause" variant="secondary" size="sm" @click="togglePause">
            {{ paused ? '继续自动滚动' : '暂停自动滚动' }}
          </UiButton>
          <UiButton
            class="logs__copy"
            variant="secondary"
            size="sm"
            :disabled="store.filtered.length === 0"
            @click="copyFiltered"
          >
            复制
          </UiButton>
          <UiButton
            class="logs__download"
            variant="secondary"
            size="sm"
            :loading="serverLogLoading"
            @click="downloadServerLog"
          >
            下载服务端日志
          </UiButton>
          <UiButton
            class="logs__clear"
            variant="danger"
            size="sm"
            :disabled="store.entries.length === 0"
            @click="clear"
          >
            清空
          </UiButton>
        </div>
      </div>

      <UiEmptyState
        v-if="isEmpty"
        class="logs__empty"
        title="暂无日志"
        description="服务端事件与页面错误诊断将在此汇总。"
      />
      <UiEmptyState
        v-else-if="isFilteredEmpty"
        class="logs__empty"
        title="当前级别无日志"
        description="切换其他级别查看剩余日志。"
      />
      <div
        v-else
        ref="listRef"
        class="logs__list"
        role="log"
        :aria-live="paused ? 'off' : 'polite'"
        aria-relevant="additions text"
        tabindex="0"
      >
        <div v-for="entry in store.filtered" :key="entry.id" class="logs__row">
          <time class="logs__time">{{ formatTime(entry.time) }}</time>
          <UiBadge class="logs__badge" :tone="levelTone(entry.level)">
            {{ levelLabel(entry.level) }}
          </UiBadge>
          <span class="logs__scope">{{ entry.scope || '-' }}</span>
          <span class="logs__message">{{ entry.message }}</span>
        </div>
      </div>
    </UiCard>
  </section>
</template>

<style scoped>
.logs__toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: var(--cf-space-3) var(--cf-space-4);
  padding: var(--cf-space-4) var(--cf-space-5);
  border-bottom: 1px solid var(--cf-border);
}

.logs__level {
  flex: 1 1 160px;
  min-width: 0;
  max-width: 240px;
}

.logs__count {
  flex: 1 1 auto;
  min-width: 0;
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
}

.logs__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--cf-space-2);
  margin-left: auto;
}

.logs__actions :deep(.ui-button) {
  min-height: 32px;
}

.logs__list {
  max-height: min(60vh, 520px);
  overflow: auto;
  overscroll-behavior: contain;
  font-family: var(--cf-font-mono);
  font-size: var(--cf-text-sm);
  background: var(--cf-surface);
}

.logs__list:focus-visible {
  outline: 2px solid var(--cf-primary);
  outline-offset: -2px;
}

.logs__row {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--cf-space-2) var(--cf-space-3);
  padding: var(--cf-space-2) var(--cf-space-5);
  border-bottom: 1px solid var(--cf-border);
}

.logs__row:last-child {
  border-bottom: none;
}

.logs__time {
  flex: none;
  color: var(--cf-text-muted);
  white-space: nowrap;
}

.logs__badge {
  flex: none;
}

.logs__scope {
  flex: 0 1 auto;
  min-width: 0;
  max-width: 100%;
  color: var(--cf-text-muted);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.logs__scope::before {
  content: '[';
}

.logs__scope::after {
  content: ']';
}

.logs__message {
  flex: 1 1 240px;
  min-width: 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  word-break: break-word;
}

@media (max-width: 560px) {
  .logs__toolbar {
    padding: var(--cf-space-3) var(--cf-space-4);
  }

  /* 窄屏筛选下拉整行铺满，避免固定 max-width 在工具栏中留下半行空位。 */
  .logs__level {
    flex: 1 1 100%;
    width: 100%;
    max-width: none;
  }

  .logs__actions {
    margin-left: 0;
    width: 100%;
  }

  .logs__row {
    padding: var(--cf-space-2) var(--cf-space-4);
  }
}
</style>
