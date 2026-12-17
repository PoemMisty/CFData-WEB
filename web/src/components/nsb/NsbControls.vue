<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { NSBFieldPath, NSBForm, NSBFormErrors, NSBInputMode } from '../../lib/nsb'
import UiButton from '../ui/UiButton.vue'
import UiInput from '../ui/UiInput.vue'
import UiSelect from '../ui/UiSelect.vue'
import UiSwitchField from '../ui/UiSwitchField.vue'
import UiTextarea from '../ui/UiTextarea.vue'
import NumberField from '../settings/NumberField.vue'
import SpeedUrlField from '../settings/SpeedUrlField.vue'
import NsbFilePicker from './NsbFilePicker.vue'

const props = withDefaults(
  defineProps<{
    /** 当前内联参数表单。 */
    modelValue: NSBForm
    /** 任务运行中禁用编辑；离线仍可编辑参数。 */
    disabled?: boolean
    /** 是否允许“载入当前设置”（配置尚未加载时仍可点击尝试）。 */
    canLoadCurrent?: boolean
    /** 点路径错误映射，用于字段级提示。 */
    errors?: NSBFormErrors
  }>(),
  { disabled: false, canLoadCurrent: true, errors: () => ({}) },
)

const emit = defineEmits<{
  (event: 'update:modelValue', value: NSBForm): void
  (event: 'load-current'): void
  (event: 'reset-default'): void
}>()

/** 输入方式选项；切换时清空其它模式遗留的输入。 */
const inputModeOptions = [
  { label: '上传文件', value: 'file' },
  { label: '网络 URL', value: 'url' },
  { label: '混合输入', value: 'mixed' },
]

/**
 * 高级设置中包含可校验字段的点路径。
 *
 * file/sourceURL/mixed（含混合模式常驻的 textarea 与附加文件）属于常驻必要项，
 * 不参与自动展开；这里只关注折叠区内的错误，以便校验失败时把用户带到被隐藏
 * 的字段。混合模式的输入区常驻渲染，不会随高级设置收起。
 */
const ADVANCED_PATHS: NSBFieldPath[] = [
  'nsb.fallbackPort',
  'nsb.threads',
  'nsb.delay',
  'nsb.resultLimit',
  'nsb.speed.threads',
  'nsb.speed.minMB',
  'nsb.speed.limit',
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
function patch(part: Partial<NSBForm>): void {
  emit('update:modelValue', { ...props.modelValue, ...part })
}

/** 数字字段保留 null，不静默转 0；校验在提交前统一执行。 */
function setNumber(key: keyof NSBForm, value: number | null): void {
  patch({ [key]: value } as Partial<NSBForm>)
}

/**
 * 切换输入方式：清空其它模式遗留的输入，保证三模式互斥。
 *
 * 切到 url 时同时清空浏览器文件内容，避免文件内容混入 URL 模式；切到 mixed 时
 * 保留已选文件，允许“手动文本 + 附加文件”组合。
 */
function setInputMode(value: string): void {
  const mode = value as NSBInputMode
  if (mode === 'file') {
    // 切到 file 时必须同时清空 fileText 与 fileName：否则 mixed 模式附加的旧文件
    // 内容仍会随 nsb.mixed 上送，造成“已切换来源但仍带旧文件”的隐性数据。
    patch({ inputMode: mode, sourceURL: '', mixed: '', fileText: '', fileName: '', fileError: '' })
  } else if (mode === 'url') {
    patch({ inputMode: mode, mixed: '', fileText: '', fileName: '', fileError: '' })
  } else {
    // 切到 mixed 保留已选文件，允许“手动文本 + 附加文件”组合；清空 URL。
    patch({ inputMode: mode, sourceURL: '', fileError: '' })
  }
}

/** 接收文件选择器读取结果：写入内容与展示名并清除旧错误。 */
function handleFileSelect(payload: { text: string; fileName: string }): void {
  patch({ fileText: payload.text, fileName: payload.fileName, fileError: '' })
}

/** 接收文件读取/超限错误：记录到表单以阻止开始，并清空无效文件内容。 */
function handleFileError(message: string): void {
  patch({ fileError: message, fileText: '', fileName: '' })
}
</script>

<template>
  <div class="nsb-controls">
    <fieldset class="nsb-controls__fieldset" :disabled="disabled">
      <legend class="sr-only">非标优选参数</legend>

      <!-- 必要项常驻：输入来源与 TLS 开关无需展开即可操作。 -->
      <div class="settings-grid">
        <div class="settings-grid__wide">
          <UiSelect
            :model-value="modelValue.inputMode"
            :options="inputModeOptions"
            label="输入方式"
            hint="上传文件、网络 URL、混合输入三选一；混合输入还可附加文件。"
            @update:model-value="setInputMode"
          />
        </div>
        <div
          v-if="modelValue.inputMode === 'file'"
          class="settings-grid__wide"
          data-path="nsb.file"
        >
          <NsbFilePicker
            :file-name="modelValue.fileName"
            label="IP 列表文件"
            hint="可多选；内容随本次请求上送，不写入已保存配置。"
            :error="modelValue.fileError || errors['nsb.file']"
            :disabled="disabled"
            @select="handleFileSelect"
            @error="handleFileError"
          />
        </div>
        <div
          v-else-if="modelValue.inputMode === 'url'"
          class="settings-grid__wide"
          data-path="nsb.sourceURL"
        >
          <UiInput
            :model-value="modelValue.sourceURL"
            type="url"
            label="网络 URL"
            hint="远程 IP 列表地址，由后端下载。"
            placeholder="https://example.com/ip-list.txt"
            :error="errors['nsb.sourceURL']"
            @update:model-value="patch({ sourceURL: $event })"
          />
        </div>
        <template v-else>
          <div class="settings-grid__wide" data-path="nsb.mixed">
            <UiTextarea
              :model-value="modelValue.mixed"
              label="混合输入"
              hint="每行一个目标、网络 URL 或服务端文件路径；支持空格/逗号/全角分隔。"
              placeholder="1.2.3.4:443&#10;example.com 8443&#10;https://example.com/list.txt&#10;/path/to/ips.txt"
              :rows="8"
              :error="errors['nsb.mixed']"
              :disabled="disabled"
              @update:model-value="patch({ mixed: $event })"
            />
          </div>
          <div class="settings-grid__wide" data-path="nsb.file">
            <NsbFilePicker
              :file-name="modelValue.fileName"
              label="附加文件（可选）"
              hint="文件内容会在手动文本之后合并，并随本次请求上送。"
              :error="modelValue.fileError || errors['nsb.file']"
              :disabled="disabled"
              @select="handleFileSelect"
              @error="handleFileError"
            />
          </div>
        </template>
        <div class="settings-grid__wide">
          <UiSwitchField
            :model-value="modelValue.tls"
            label="启用 TLS"
            hint="开启后用 TLS 连接；缺省端口随之在 443/80 间切换。"
            :disabled="disabled"
            @update:model-value="patch({ tls: $event })"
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
              :model-value="modelValue.fallbackPort"
              label="缺省端口"
              hint="0 = 按 TLS 自动使用 443/80。"
              :min="0"
              :max="65535"
              :step="1"
              path="nsb.fallbackPort"
              :error="errors['nsb.fallbackPort']"
              @update:model-value="setNumber('fallbackPort', $event)"
            />
            <NumberField
              :model-value="modelValue.threads"
              label="扫描并发"
              hint="并发扫描协程数，越大越快但更耗资源。"
              :min="1"
              :step="1"
              path="nsb.threads"
              :error="errors['nsb.threads']"
              @update:model-value="setNumber('threads', $event)"
            />
            <NumberField
              :model-value="modelValue.delay"
              label="延迟阈值 (ms)"
              hint="超过该值视为不合格；0 表示不筛选。"
              :min="0"
              :step="1"
              path="nsb.delay"
              :error="errors['nsb.delay']"
              @update:model-value="setNumber('delay', $event)"
            />
            <div data-path="nsb.dc">
              <UiInput
                :model-value="modelValue.dc"
                label="数据中心"
                hint="三字码，留空不限制。"
                placeholder="如 HKG"
                @update:model-value="patch({ dc: $event })"
              />
            </div>
            <NumberField
              :model-value="modelValue.resultLimit"
              label="结果上限"
              hint="延迟测试命中的最大保留数量。"
              :min="1"
              :step="1"
              path="nsb.resultLimit"
              :error="errors['nsb.resultLimit']"
              @update:model-value="setNumber('resultLimit', $event)"
            />
            <div class="settings-grid__wide">
              <UiSwitchField
                :model-value="modelValue.compactTable"
                label="精简表格"
                hint="仅影响结果表列显示，不写入已保存配置。"
                :disabled="disabled"
                @update:model-value="patch({ compactTable: $event })"
              />
            </div>
            <NumberField
              :model-value="modelValue.speedMinMB"
              label="测速阈值 (MB/s)"
              hint="低于该速度视为不合格；0 按 0.1 处理。"
              :min="0"
              :step="0.1"
              path="nsb.speed.minMB"
              :error="errors['nsb.speed.minMB']"
              @update:model-value="setNumber('speedMinMB', $event)"
            />
            <NumberField
              :model-value="modelValue.speedLimit"
              label="测速结果上限"
              hint="0 表示关闭测速。"
              :min="0"
              :step="1"
              path="nsb.speed.limit"
              :error="errors['nsb.speed.limit']"
              @update:model-value="setNumber('speedLimit', $event)"
            />
            <NumberField
              :model-value="modelValue.speedThreads"
              label="测速并发"
              hint="0 表示关闭自动测速。"
              :min="0"
              :step="1"
              path="nsb.speed.threads"
              :error="errors['nsb.speed.threads']"
              @update:model-value="setNumber('speedThreads', $event)"
            />
            <div class="settings-grid__wide" data-path="nsb.speed.url">
              <SpeedUrlField
                :model-value="modelValue.speedUrl"
                label="测速网址"
                hint="留空则使用已保存配置的测速网址。"
                @update:model-value="patch({ speedUrl: $event })"
              />
            </div>
          </div>
        </div>
      </details>
    </fieldset>

    <div class="nsb-controls__actions">
      <UiButton
        variant="secondary"
        size="sm"
        class="nsb-controls__load"
        :disabled="disabled || !canLoadCurrent"
        @click="emit('load-current')"
      >
        载入当前设置
      </UiButton>
      <UiButton
        variant="ghost"
        size="sm"
        class="nsb-controls__defaults"
        :disabled="disabled"
        @click="emit('reset-default')"
      >
        恢复默认
      </UiButton>
    </div>
  </div>
</template>

<style scoped>
.nsb-controls {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}

.nsb-controls__fieldset {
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

.nsb-controls__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-2);
}
</style>
