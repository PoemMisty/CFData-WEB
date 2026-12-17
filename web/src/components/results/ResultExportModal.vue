<script setup lang="ts">
import { computed, watch } from 'vue'
import { useResultExport } from '../../composables/useResultExport'
import type { ExportSource } from '../../lib/resultsExport'
import UiButton from '../ui/UiButton.vue'
import UiModal from '../ui/UiModal.vue'
import ResultExportConfig from './ResultExportConfig.vue'
import ResultExportCsvPanel from './ResultExportCsvPanel.vue'
import ResultExportUpload from './ResultExportUpload.vue'

const props = defineProps<{
  /** 是否打开弹窗。 */
  open: boolean
  /** 打开时的默认来源（不可用时自动回退）。 */
  defaultSource: ExportSource
}>()

const emit = defineEmits<{ (event: 'close'): void }>()

const api = useResultExport()

/** 字段错误数量，用于顶部汇总。 */
const errorCount = computed(() => Object.keys(api.errors.value).length)

watch(
  () => props.open,
  (open) => {
    if (open) {
      api.reset(props.defaultSource)
    }
  },
  { immediate: true },
)
</script>

<template>
  <UiModal :open="open" title="结果操作" size="lg" @close="emit('close')">
    <div class="result-export">
      <p class="result-export__intro">
        本地导出镜像后端字段/筛选/分隔符规则；上传携带当前来源经筛选/格式生成的正文，后端优先原样上传；
        未提供正文时才回退快速上传文件 → 按配置从内存重渲染 → 最近落盘 CSV。导出只使用当前选中的单一来源，不会合并扫描、测试或非标行。
      </p>
      <p v-if="errorCount > 0" class="result-export__error-summary" role="alert">
        有 {{ errorCount }} 项导出设置需要修正。
      </p>

      <ResultExportConfig
        :source="api.source.value"
        :sources="api.sourceOptions.value"
        :form="api.form"
        :errors="api.errors.value"
        :selected-fields="api.selectedFields.value"
        @update:source="api.setSource"
        @update="api.patchForm"
        @toggle-field="api.toggleField"
        @field-preset="api.setFieldPreset"
      />

      <section class="result-export__preview-card" aria-label="导出预览">
        <header class="result-export__preview-head">
          <h3>预览</h3>
          <span>共 {{ api.rowCount.value }} 行 · {{ api.form.format.toUpperCase() }}</span>
        </header>
        <pre class="result-export__preview" aria-live="polite">{{ api.preview.value || '（无可用行）' }}</pre>
      </section>

      <ResultExportCsvPanel
        :header="api.csvHeader.value"
        :csv="api.csv.value"
        @download="api.downloadBackendCsv"
      />

      <ResultExportUpload
        :github="api.github"
        :edge-tunnel="api.edgeTunnel"
        :pending="api.pending.value"
        :connected="api.connected.value"
        :error="api.uploadError.value ?? ''"
        :github-result="api.githubResult.value"
        :edge-result="api.edgeResult.value"
        :quick-upload="api.quickUpload.value"
        :has-rows="api.rowCount.value > 0"
        @update-github="api.patchGithub"
        @update-edge="api.patchEdge"
        @upload-github="api.uploadGithub"
        @upload-edge="api.uploadEdge"
        @copy-url="api.copyUrl"
      />
    </div>

    <template #footer>
      <UiButton variant="ghost" class="result-export__close" @click="emit('close')">
        关闭
      </UiButton>
      <UiButton variant="secondary" class="result-export__copy" @click="api.copyContent">
        复制内容
      </UiButton>
      <UiButton class="result-export__download" @click="api.download">下载结果</UiButton>
    </template>
  </UiModal>
</template>

<style scoped>
.result-export {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}

.result-export__intro {
  font-size: var(--cf-text-sm);
  color: var(--cf-text-muted);
}

.result-export__error-summary {
  padding: var(--cf-space-2) var(--cf-space-3);
  border: 1px solid var(--cf-danger);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-danger-soft);
  color: var(--cf-danger);
  font-size: var(--cf-text-sm);
}

.result-export__preview-card {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  padding: var(--cf-space-3);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-md);
  background: var(--cf-surface-alt);
}

.result-export__preview-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--cf-space-2);
}

.result-export__preview-head h3 {
  font-size: var(--cf-text-md);
}

.result-export__preview-head span {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
}

.result-export__preview {
  margin: 0;
  max-height: 160px;
  overflow: auto;
  padding: var(--cf-space-2) var(--cf-space-3);
  border-radius: var(--cf-radius-sm);
  background: var(--cf-surface);
  color: var(--cf-text);
  font-family: var(--cf-font-mono);
  font-size: var(--cf-text-xs);
  white-space: pre;
}
</style>
