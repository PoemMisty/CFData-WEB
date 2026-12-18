<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { onBeforeRouteLeave, useRouter } from 'vue-router'
import UiBadge from '../components/ui/UiBadge.vue'
import UiButton from '../components/ui/UiButton.vue'
import UiCard from '../components/ui/UiCard.vue'
import UiEmptyState from '../components/ui/UiEmptyState.vue'
import UiModal from '../components/ui/UiModal.vue'
import UiSpinner from '../components/ui/UiSpinner.vue'
import UiTabs, { type TabItem } from '../components/ui/UiTabs.vue'
import BasicSettings from '../components/settings/BasicSettings.vue'
import VersionSettings from '../components/settings/VersionSettings.vue'
import OfficialSettings from '../components/settings/OfficialSettings.vue'
import NsbSettings from '../components/settings/NsbSettings.vue'
import OutputSettings from '../components/settings/OutputSettings.vue'
import NetworkSettings from '../components/settings/NetworkSettings.vue'
import { validateConfig, type ConfigErrors } from '../lib/configValidation'
import type { ConfigFile } from '../lib/ws/protocol'
import { useConfigStore } from '../stores/config'
import { useConnectionStore } from '../stores/connection'
import { useToast } from '../composables/useToast'

/** 配置页 tab；顺序即首错跳转优先级。 */
const tabs: TabItem[] = [
  { label: '基础', value: 'basic' },
  { label: '官方', value: 'official' },
  { label: '非标', value: 'nsb' },
  { label: '输出', value: 'output' },
  { label: '网络', value: 'network' },
]

/**
 * Tabs/tabpanel 的 id 前缀。
 *
 * tab id 与 panel id 均由该前缀派生，保证 `aria-controls`/`aria-labelledby`
 * 一一对应；面板可访问名取自对应 tab 的中文标签。
 */
const TAB_ID_PREFIX = 'settings-tabs'

const config = useConfigStore()
const connection = useConnectionStore()
const toast = useToast()
const router = useRouter()

const activeTab = ref('basic')
const errors = ref<ConfigErrors>({})
const resetOpen = ref(false)
const cacheOpen = ref(false)
const discardOpen = ref(false)
const discardAction = ref<'reload' | 'leave' | null>(null)
const pendingPath = ref<string | null>(null)
/** 页面标题；关闭横幅后作为稳定的焦点落点（`tabindex="-1"`）。 */
const heading = ref<HTMLElement | null>(null)
/** 用户已确认放弃修改：放行下一次路由离开，避免守卫重复弹窗。 */
let skipLeaveGuard = false

/** 表单配置；`loaded` 为真时 store 保证非空。 */
const formConfig = computed<ConfigFile | null>(() => config.config)
/** 错误条目（保持插入顺序）。 */
const errorEntries = computed(() => Object.entries(errors.value))
/** 保存成功后重置产生的空状态文案。 */
const resetDone = computed(() => config.lastReset?.success === true)
/** 离开/重载确认框标题与主按钮文案。 */
const discardTitle = computed(() =>
  discardAction.value === 'reload' ? '放弃未保存修改并重新加载？' : '放弃未保存修改并离开？',
)
const discardConfirmLabel = computed(() =>
  discardAction.value === 'reload' ? '放弃并重新加载' : '放弃并离开',
)

/** 首个错误键所在的 tab。 */
function tabForError(key: string): string {
  if (key.startsWith('official.')) return 'official'
  if (key.startsWith('nsb.')) return 'nsb'
  if (key.startsWith('output.')) return 'output'
  // 预留给未来 network 校验键；当前 web/src/lib/configValidation.ts 尚不产生 network.*。
  if (key.startsWith('network.')) return 'network'
  return 'basic'
}

/** 已连接且尚未加载时拉取一次；已加载/加载中不重复请求。 */
function maybeLoad(): void {
  if (connection.connected && !config.loaded && !config.loading) {
    void loadConfig()
  }
}

/** 加载配置；成功清空前端错误映射。 */
async function loadConfig(): Promise<void> {
  const ok = await config.load()
  if (ok) {
    errors.value = {}
  }
}

/** 字段更新：写入点路径；若已存在错误则即时重算以消除陈旧提示。 */
function handleUpdate(path: string, value: unknown): void {
  config.updatePath(path, value)
  const current = config.config
  if (Object.keys(errors.value).length > 0 && current) {
    errors.value = validateConfig(current).errors
  }
}

/** 关闭重连提示，并把焦点移到页面标题（横幅按钮随即卸载，避免焦点落到 body）。 */
function dismissNotice(): void {
  config.dismissNotice()
  heading.value?.focus({ preventScroll: true })
}

/** 关闭错误横幅，并把焦点移到页面标题。 */
function dismissError(): void {
  config.clearError()
  heading.value?.focus({ preventScroll: true })
}

/**
 * 聚焦当前激活 tab 中指定错误键对应的字段。
 *
 * 优先按 `data-path` 查找原生输入/下拉/文本域/按钮；基础设置等未挂 `data-path`
 * 的字段回退到当前面板首个 `aria-invalid="true"` 控件，确保校验失败后焦点不留在
 * 保存按钮或隐藏面板。
 *
 * @param key 首个校验错误键（点路径）。
 * @param tab 已切换到并包含该字段的 tab 值。
 */
function focusErrorField(key: string, tab: string): void {
  const panel = document.getElementById(`${TAB_ID_PREFIX}-panel-${tab}`)
  if (!panel) {
    return
  }
  const field = panel.querySelector<HTMLElement>(`[data-path="${key}"]`)
  const target =
    field?.querySelector<HTMLElement>('input, select, textarea, button') ??
    panel.querySelector<HTMLElement>('[aria-invalid="true"]')
  target?.focus()
}

/** 保存前校验；有错则切到首个错误 tab 并在渲染后聚焦首个无效字段，否则提交。 */
async function saveConfig(): Promise<void> {
  const current = config.config
  if (!current) {
    return
  }
  const result = validateConfig(current)
  errors.value = result.errors
  if (result.firstErrorKey) {
    const tab = tabForError(result.firstErrorKey)
    activeTab.value = tab
    // 等 tab 面板经 v-show 显示且字段错误状态渲染后再聚焦，避免焦点落在隐藏控件。
    await nextTick()
    focusErrorField(result.firstErrorKey, tab)
    return
  }
  const ok = await config.save()
  if (ok) {
    toast.success('配置已保存')
  } else {
    toast.error(config.lastError ?? '保存失败')
  }
}

/** 打开重置二次确认。 */
function requestReset(): void {
  resetOpen.value = true
}

/** 确认重置：成功后清空错误与表单，展示“配置已重置”空状态。 */
async function confirmReset(): Promise<void> {
  resetOpen.value = false
  const result = await config.reset()
  if (result?.success) {
    errors.value = {}
    toast.success('配置已重置')
    // Modal 关闭时原“重置”按钮会随表单一起卸载，焦点将落到 body；
    // 空状态渲染后主动把焦点移到“重新加载”，保持键盘可达性。
    await nextTick()
    document.querySelector<HTMLElement>('.settings__reload')?.focus()
  } else {
    toast.error(config.lastError ?? '重置失败')
  }
}

/** 打开清理本地缓存二次确认。 */
function requestCacheClear(): void {
  cacheOpen.value = true
}

/** 确认清理本地缓存：成功后提示，失败展示脱敏错误。 */
async function confirmCacheClear(): Promise<void> {
  cacheOpen.value = false
  const result = await config.clearCache()
  if (result?.success) {
    toast.success('本地缓存已清理')
    return
  }
  toast.error(config.lastError ?? result?.reminder ?? '清理本地缓存失败')
}

/** 重新加载；有未保存修改时先确认放弃。 */
function requestReload(): void {
  if (config.dirty) {
    discardAction.value = 'reload'
    discardOpen.value = true
    return
  }
  void loadConfig()
}

/** 确认放弃：按来源执行重新加载或路由跳转。 */
function confirmDiscard(): void {
  const action = discardAction.value
  discardOpen.value = false
  discardAction.value = null
  if (action === 'reload') {
    void loadConfig()
    return
  }
  if (action === 'leave' && pendingPath.value) {
    const target = pendingPath.value
    pendingPath.value = null
    skipLeaveGuard = true
    void router.push(target)
  }
}

/** 取消放弃：保持当前页面与修改。 */
function cancelDiscard(): void {
  discardOpen.value = false
  discardAction.value = null
  pendingPath.value = null
}

/** dirty 时拦截站内离开，弹出确认。 */
onBeforeRouteLeave((to) => {
  if (skipLeaveGuard) {
    skipLeaveGuard = false
    return true
  }
  if (!config.dirty) {
    return true
  }
  pendingPath.value = to.fullPath
  discardAction.value = 'leave'
  discardOpen.value = true
  return false
})

/** 关闭/刷新标签页时由浏览器提示未保存修改。 */
function handleBeforeUnload(event: BeforeUnloadEvent): void {
  if (!config.dirty) {
    return
  }
  event.preventDefault()
  event.returnValue = ''
}

onMounted(() => {
  window.addEventListener('beforeunload', handleBeforeUnload)
  maybeLoad()
})

onBeforeUnmount(() => {
  window.removeEventListener('beforeunload', handleBeforeUnload)
})

// 连接由断开→open 时补拉；已加载/加载中由 maybeLoad 去重。
watch(() => connection.connected, () => maybeLoad())
</script>

<template>
  <section class="view settings">
    <header class="view__head">
      <div class="settings__heading">
        <h1 ref="heading" tabindex="-1">设置</h1>
        <div class="settings__head-badges">
          <UiBadge tone="neutral">schema {{ config.config?.schema ?? 2 }}</UiBadge>
          <UiBadge v-if="config.dirty" tone="warning">未保存</UiBadge>
        </div>
      </div>
      <p>编辑、校验并保存运行配置（schema 2）；保存前会本地校验，后端最终复核。</p>
    </header>

    <div v-if="config.initNotice" class="settings__notice" role="status">
      <span class="settings__notice-text">{{ config.initNotice }}</span>
      <button
        type="button"
        class="settings__banner-dismiss"
        @click="dismissNotice"
      >
        知道了
      </button>
    </div>

    <div v-if="config.loaded && config.lastError" class="settings__error-banner" role="alert">
      <span class="settings__notice-text">操作失败：{{ config.lastError }}</span>
      <button
        type="button"
        class="settings__banner-dismiss"
        @click="dismissError"
      >
        关闭
      </button>
    </div>

    <UiCard v-if="config.loading && !config.loaded">
      <div class="settings__state">
        <UiSpinner size="lg" label="正在加载配置" />
        <p>正在加载配置…</p>
      </div>
    </UiCard>

    <UiCard v-else-if="!config.loaded && config.lastError">
      <div class="settings__state" role="alert">
        <p class="settings__state-error">加载失败：{{ config.lastError }}</p>
        <UiButton :disabled="!connection.connected" @click="requestReload">重试</UiButton>
      </div>
    </UiCard>

    <UiCard v-else-if="!config.loaded">
      <UiEmptyState
        :title="resetDone ? '配置已重置' : '尚未加载配置'"
        :description="
          resetDone
            ? '已恢复默认配置；重新加载会读取重置后的配置。'
            : '连接建立后会自动加载；也可手动重新加载。'
        "
      >
        <template #action>
          <UiButton :disabled="!connection.connected" class="settings__reload" @click="requestReload">
            重新加载
          </UiButton>
          <UiButton
            variant="danger"
            :disabled="!connection.connected || config.loading"
            class="settings__clear-cache"
            data-clear-cache
            @click="requestCacheClear"
          >
            清理本地缓存
          </UiButton>
        </template>
      </UiEmptyState>
    </UiCard>

    <template v-else-if="formConfig">
      <div class="settings__toolbar">
        <div class="settings__tabs">
          <UiTabs v-model="activeTab" :items="tabs" :id-prefix="TAB_ID_PREFIX" />
        </div>
        <div class="settings__actions">
          <UiButton variant="ghost" size="sm" :disabled="config.loading" @click="requestReload">
            重新加载
          </UiButton>
          <UiButton
            variant="secondary"
            size="sm"
            class="settings__clear-cache"
            data-clear-cache
            :disabled="config.loading"
            @click="requestCacheClear"
          >
            清理本地缓存
          </UiButton>
          <UiButton
            variant="danger"
            size="sm"
            class="settings__reset"
            :disabled="config.loading"
            @click="requestReset"
          >
            重置配置
          </UiButton>
          <UiButton
            variant="primary"
            size="sm"
            class="settings__save"
            :loading="config.loading"
            @click="saveConfig"
          >
            保存
          </UiButton>
        </div>
      </div>

      <div v-if="errorEntries.length" class="settings__alert" role="alert">
        <strong>有 {{ errorEntries.length }} 项需要修正</strong>
        <ul>
          <li v-for="[key, message] in errorEntries" :key="key">{{ message }}</li>
        </ul>
      </div>

      <fieldset class="settings__fields" :disabled="config.loading">
        <legend class="sr-only">配置表单</legend>
        <div
          v-show="activeTab === 'basic'"
          :id="`${TAB_ID_PREFIX}-panel-basic`"
          class="settings__panel"
          role="tabpanel"
          :aria-labelledby="`${TAB_ID_PREFIX}-tab-basic`"
        >
          <div class="settings__basic-stack">
            <BasicSettings
              :config="formConfig"
              :errors="errors"
              :debug-log-path="config.debugLogPath"
              @update="handleUpdate"
            />
            <VersionSettings />
          </div>
        </div>
        <div
          v-show="activeTab === 'official'"
          :id="`${TAB_ID_PREFIX}-panel-official`"
          class="settings__panel"
          role="tabpanel"
          :aria-labelledby="`${TAB_ID_PREFIX}-tab-official`"
        >
          <OfficialSettings :config="formConfig" :errors="errors" @update="handleUpdate" />
        </div>
        <div
          v-show="activeTab === 'nsb'"
          :id="`${TAB_ID_PREFIX}-panel-nsb`"
          class="settings__panel"
          role="tabpanel"
          :aria-labelledby="`${TAB_ID_PREFIX}-tab-nsb`"
        >
          <NsbSettings :config="formConfig" :errors="errors" @update="handleUpdate" />
        </div>
        <div
          v-show="activeTab === 'output'"
          :id="`${TAB_ID_PREFIX}-panel-output`"
          class="settings__panel"
          role="tabpanel"
          :aria-labelledby="`${TAB_ID_PREFIX}-tab-output`"
        >
          <OutputSettings :config="formConfig" :errors="errors" @update="handleUpdate" />
        </div>
        <div
          v-show="activeTab === 'network'"
          :id="`${TAB_ID_PREFIX}-panel-network`"
          class="settings__panel"
          role="tabpanel"
          :aria-labelledby="`${TAB_ID_PREFIX}-tab-network`"
        >
          <NetworkSettings :config="formConfig" :errors="errors" @update="handleUpdate" />
        </div>
      </fieldset>
    </template>

    <UiModal :open="resetOpen" title="重置配置" @close="resetOpen = false">
      <p>将恢复默认配置；GitHub token 与 .bak 备份会保留，配置文件不会被删除。</p>
      <template #footer>
        <UiButton variant="secondary" @click="resetOpen = false">取消</UiButton>
        <UiButton variant="danger" data-confirm-reset @click="confirmReset">确认重置</UiButton>
      </template>
    </UiModal>

    <UiModal :open="cacheOpen" title="清理本地缓存" @close="cacheOpen = false">
      <p>
        将删除运行基准目录下的 ips-v4.txt、ips-v6.txt、locations.json 与 GeoLite2-ASN.mmdb；
        不会修改配置或删除入库的 assets 种子数据。任务运行中会被拒绝，请先停止任务。
      </p>
      <template #footer>
        <UiButton variant="secondary" @click="cacheOpen = false">取消</UiButton>
        <UiButton variant="danger" data-confirm-cache-clear @click="confirmCacheClear">
          确认清理
        </UiButton>
      </template>
    </UiModal>

    <UiModal :open="discardOpen" :title="discardTitle" @close="cancelDiscard">
      <p>当前修改尚未保存，继续将丢失这些改动。</p>
      <template #footer>
        <UiButton variant="secondary" data-cancel-discard @click="cancelDiscard">留在本页</UiButton>
        <UiButton variant="danger" data-confirm-discard @click="confirmDiscard">
          {{ discardConfirmLabel }}
        </UiButton>
      </template>
    </UiModal>
  </section>
</template>

<style scoped>
.settings {
  gap: var(--cf-space-5);
}

.settings__heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
}

.settings__head-badges {
  display: flex;
  align-items: center;
  gap: var(--cf-space-2);
}

.settings__state {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--cf-space-4);
  padding: var(--cf-space-6) var(--cf-space-2);
  text-align: center;
}

.settings__state-error {
  color: var(--cf-danger);
  max-width: 60ch;
}

/* 重连保留编辑提示：信息语气，独立于保存/重置成功提示。 */
.settings__notice,
.settings__error-banner {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--cf-space-3);
  padding: var(--cf-space-3) var(--cf-space-4);
  border-radius: var(--cf-radius-sm);
  font-size: var(--cf-text-sm);
}

.settings__notice {
  border: 1px solid var(--cf-info);
  background: var(--cf-info-soft);
  color: var(--cf-info);
}

/* 已加载后的操作/重载失败：即使表单仍可见也要提示。 */
.settings__error-banner {
  border: 1px solid var(--cf-danger);
  background: var(--cf-danger-soft);
  color: var(--cf-danger);
}

.settings__notice-text {
  flex: 1 1 auto;
  min-width: 0;
}

/* 可聚焦的关闭按钮：纯文字样式，保留可见焦点环。 */
.settings__banner-dismiss {
  flex: none;
  padding: 0;
  border: none;
  background: none;
  color: inherit;
  font: inherit;
  font-weight: 600;
  text-decoration: underline;
  cursor: pointer;
}

.settings__banner-dismiss:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: 2px;
  border-radius: 2px;
}

.settings__toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
}

.settings__tabs {
  flex: 1 1 260px;
  min-width: 0;
  overflow-x: auto;
  padding-bottom: 2px;
}

/* 禁止 tab 换行破坏，交由外层横向滚动。 */
.settings__tabs :deep(.ui-tabs) {
  flex-wrap: nowrap;
  width: max-content;
}

.settings__actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}

.settings__alert {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  padding: var(--cf-space-3) var(--cf-space-4);
  border: 1px solid var(--cf-danger);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-danger-soft);
  color: var(--cf-danger);
}

.settings__alert ul {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding-left: 1.25em;
  list-style: disc;
  font-size: var(--cf-text-sm);
}

.settings__fields {
  min-width: 0;
}

/* 基础 tab 内多个卡片垂直排列，保持与其它面板一致的间距。 */
.settings__basic-stack {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}

.settings__panel {
  min-width: 0;
}
</style>
