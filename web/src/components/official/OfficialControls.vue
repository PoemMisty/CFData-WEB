<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { OfficialFieldPath, OfficialForm, OfficialFormErrors } from '../../lib/official'
import { officialPortFallbackLabel, officialPortOptions } from '../../lib/official'
import UiButton from '../ui/UiButton.vue'
import UiSelect from '../ui/UiSelect.vue'
import NumberField from '../settings/NumberField.vue'
import SpeedUrlField from '../settings/SpeedUrlField.vue'

const props = withDefaults(
  defineProps<{
    /** 当前内联参数表单。 */
    modelValue: OfficialForm
    /** 任务运行中禁用编辑；离线仍可编辑参数。 */
    disabled?: boolean
    /** 是否允许“载入当前设置”（配置尚未加载时仍可点击尝试）。 */
    canLoadCurrent?: boolean
    /** 点路径错误映射，用于字段级提示。 */
    errors?: OfficialFormErrors
    /** 是否展示“精简地址库”入口（已连接且无任务运行时）。 */
    compactVisible?: boolean
    /** 是否允许触发精简（与扫描前置条件一致）。 */
    canCompact?: boolean
    /** 精简请求发送中，按钮展示 loading。 */
    compactLoading?: boolean
  }>(),
  { disabled: false, canLoadCurrent: true, errors: () => ({}), compactVisible: false, canCompact: false, compactLoading: false },
)

const emit = defineEmits<{
  (event: 'update:modelValue', value: OfficialForm): void
  (event: 'load-current'): void
  (event: 'reset-default'): void
  (event: 'compact'): void
}>()

/** IP 类型选项；表单存储仍为数字 4/6。 */
const ipTypeOptions = [
  { label: 'IPv4', value: '4' },
  { label: 'IPv6', value: '6' },
]

/** 测试端口下拉选项（官方 13 端口，含 HTTPS/HTTP 与默认标注）。 */
const portOptions = officialPortOptions()

/** 扫描方式选项；与 config.scan.mode 一致。 */
const scanModeOptions = [
  { label: 'TCPing', value: 'tcping' },
  { label: 'HTTPing', value: 'httping' },
]

/**
 * 高级设置中包含可校验字段的点路径。
 *
 * IP 类型与端口属于常驻必要项，不在自动展开范围内；折叠区内字段报错时自动展开，
 * 让校验失败后的聚焦与错误提示可见。
 */
const ADVANCED_PATHS: OfficialFieldPath[] = [
  'official.threads',
  'official.delay',
  'scan.mode',
  'official.speed.threads',
  'official.speed.minMB',
  'official.speed.limit',
]

/** 高级设置是否展开；默认收起，用户可通过 summary 手动切换。 */
const advancedOpen = ref(false)

/** 高级字段是否命中任一校验错误。 */
const advancedHasError = computed(() => ADVANCED_PATHS.some((path) => Boolean(props.errors[path])))

/**
 * 监听 `errors` 引用变化，每次重新校验时按需展开高级设置。
 *
 * 首次出现高级错误、或再次提交产生新的 `errors` 对象且高级字段仍有错误时展开；
 * 同一 `errors` 引用期间用户手动收起后保持收起，避免覆盖用户操作。渲染期 `:open`
 * 与 `@toggle` 双向同步，程序化展开触发的 toggle 写入相同值，不会形成循环。
 */
watch(
  () => props.errors,
  () => {
    if (advancedHasError.value) {
      advancedOpen.value = true
    }
  },
  { immediate: true },
)

/** 同步用户对 details 的手动展开/收起状态。 */
function handleAdvancedToggle(event: Event): void {
  advancedOpen.value = (event.target as HTMLDetailsElement).open
}

/** 合并局部更新并整体抛出新表单。 */
function patch(part: Partial<OfficialForm>): void {
  emit('update:modelValue', { ...props.modelValue, ...part })
}

/** 数字字段保留 null，不静默转 0；校验在提交前统一执行。 */
function setNumber(key: keyof OfficialForm, value: number | null): void {
  patch({ [key]: value } as Partial<OfficialForm>)
}
</script>

<template>
  <div class="official-controls">
    <fieldset class="official-controls__fieldset" :disabled="disabled">
      <legend class="sr-only">官方优选参数</legend>

      <!-- 必要项常驻：IP 类型与测试端口无需展开即可操作。 -->
      <div class="settings-grid">
        <div data-path="official.ipType">
          <UiSelect
            :model-value="modelValue.ipType === null ? '' : String(modelValue.ipType)"
            :options="ipTypeOptions"
            label="IP 类型"
            hint="选择扫描 IPv4 或 IPv6 目标。"
            :error="errors['official.ipType']"
            @update:model-value="patch({ ipType: Number($event) })"
          />
        </div>
        <div data-path="official.port">
          <UiSelect
            :model-value="modelValue.port === null ? '' : String(modelValue.port)"
            :options="portOptions"
            :fallback-label="officialPortFallbackLabel"
            label="测试端口"
            hint="仅支持官方 13 个测试端口（443/2053/2083/2087/2096/8443 为 HTTPS，其余为 HTTP）。"
            :error="errors['official.port']"
            @update:model-value="patch({ port: $event === '' ? null : Number($event) })"
          />
        </div>
      </div>

      <details
        class="advanced-settings"
        data-testid="advanced-settings"
        :open="advancedOpen"
        @toggle="handleAdvancedToggle"
      >
        <summary class="advanced-settings__summary" data-testid="advanced-settings-summary">
          高级设置
        </summary>
        <div class="advanced-settings__body">
          <div class="settings-grid">
            <NumberField
              :model-value="modelValue.threads"
              label="扫描并发"
              hint="并发扫描协程数，越大越快但更耗资源。"
              :min="1"
              :step="1"
              path="official.threads"
              :error="errors['official.threads']"
              @update:model-value="setNumber('threads', $event)"
            />
            <NumberField
              :model-value="modelValue.delay"
              label="延迟阈值 (ms)"
              hint="超过该值视为不合格；0 表示不筛选。"
              :min="0"
              :step="1"
              path="official.delay"
              :error="errors['official.delay']"
              @update:model-value="setNumber('delay', $event)"
            />
            <div data-path="scan.mode">
              <UiSelect
                :model-value="modelValue.scanMode"
                :options="scanModeOptions"
                label="扫描方式"
                hint="TCPing 仅握手计时；HTTPing 额外请求 trace。"
                :error="errors['scan.mode']"
                @update:model-value="patch({ scanMode: $event })"
              />
            </div>
            <NumberField
              :model-value="modelValue.speedMinMB"
              label="测速阈值 (MB/s)"
              hint="低于该速度视为不合格；0 按 0.1 处理。"
              :min="0"
              :step="0.1"
              path="official.speed.minMB"
              :error="errors['official.speed.minMB']"
              @update:model-value="setNumber('speedMinMB', $event)"
            />
            <NumberField
              :model-value="modelValue.speedLimit"
              label="测速结果上限"
              hint="0 表示关闭测速。"
              :min="0"
              :step="1"
              path="official.speed.limit"
              :error="errors['official.speed.limit']"
              @update:model-value="setNumber('speedLimit', $event)"
            />
            <NumberField
              :model-value="modelValue.speedThreads"
              label="测速并发"
              hint="0 表示由业务层决定。"
              :min="0"
              :step="1"
              path="official.speed.threads"
              :error="errors['official.speed.threads']"
              @update:model-value="setNumber('speedThreads', $event)"
            />
            <div class="settings-grid__wide">
              <SpeedUrlField
                :model-value="modelValue.speedUrl"
                label="测速网址"
                hint="留空则使用已保存配置的测速网址。"
                @update:model-value="patch({ speedUrl: $event })"
              />
            </div>
          </div>
          <div v-if="compactVisible" class="advanced-settings__compact">
            <UiButton
              variant="secondary"
              size="sm"
              class="official__compact"
              :disabled="!canCompact"
              :loading="compactLoading"
              @click="emit('compact')"
            >
              精简地址库
            </UiButton>
            <p class="advanced-settings__compact-hint">
              探测本地 IPv4 地址库中的 /24 网段，仅保留可连通网段，减少后续扫描量。
            </p>
          </div>
        </div>
      </details>
    </fieldset>

    <div class="official-controls__actions">
      <UiButton
        variant="secondary"
        size="sm"
        class="official-controls__load"
        :disabled="disabled || !canLoadCurrent"
        @click="emit('load-current')"
      >
        载入当前设置
      </UiButton>
      <UiButton
        variant="ghost"
        size="sm"
        class="official-controls__defaults"
        :disabled="disabled"
        @click="emit('reset-default')"
      >
        恢复默认
      </UiButton>
    </div>
  </div>
</template>

<style scoped>
.official-controls {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}

.official-controls__fieldset {
  min-width: 0;
  border: 0;
  padding: 0;
  margin: 0;
}

/* 折叠区与常驻字段之间保留视觉分隔，避免必要项与高级项混在一起。 */
.advanced-settings {
  margin-top: var(--cf-space-4);
  padding-top: var(--cf-space-4);
  border-top: 1px solid var(--cf-border);
}

.advanced-settings__summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--cf-space-2);
  padding: var(--cf-space-1) 0;
  color: var(--cf-text);
  font-size: var(--cf-text-sm);
  font-weight: 600;
  cursor: pointer;
  user-select: none;
  list-style: none;
}

/* 移除 Safari/Chrome 默认三角，改用右侧统一指示符。 */
.advanced-settings__summary::-webkit-details-marker {
  display: none;
}

.advanced-settings__summary::after {
  content: '▸';
  color: var(--cf-text-muted);
  font-size: var(--cf-text-sm);
}

.advanced-settings[open] > .advanced-settings__summary::after {
  content: '▾';
}

.advanced-settings__summary:focus-visible {
  border-radius: var(--cf-radius-xs);
  outline: 2px solid var(--cf-focus-ring);
  outline-offset: 2px;
}

.advanced-settings__body {
  margin-top: var(--cf-space-4);
}

/* 精简入口位于高级设置内，与参数网格以虚线分隔，避免与扫描参数混淆。 */
.advanced-settings__compact {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--cf-space-2) var(--cf-space-3);
  margin-top: var(--cf-space-4);
  padding-top: var(--cf-space-4);
  border-top: 1px dashed var(--cf-border);
}

.advanced-settings__compact-hint {
  flex: 1 1 auto;
  min-width: 0;
  margin: 0;
  color: var(--cf-text-muted);
  font-size: var(--cf-text-sm);
}

.official-controls__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}
</style>
