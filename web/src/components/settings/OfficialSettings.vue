<script setup lang="ts">
import type { ConfigFile } from '../../lib/ws/protocol'
import type { ConfigErrors } from '../../lib/configValidation'
import { officialPortFallbackLabel, officialPortOptions } from '../../lib/official'
import UiCard from '../ui/UiCard.vue'
import UiInput from '../ui/UiInput.vue'
import UiSelect from '../ui/UiSelect.vue'
import NumberField from './NumberField.vue'
import SpeedFields from './SpeedFields.vue'

defineProps<{
  /** 完整配置；本组件只读取官方分节。 */
  config: ConfigFile
  /** 全局错误映射。 */
  errors: ConfigErrors
}>()

const emit = defineEmits<{ (event: 'update', path: string, value: unknown): void }>()

/** IP 类型选项；存储值仍为数字 4/6。 */
const ipTypeOptions = [
  { label: 'IPv4', value: '4' },
  { label: 'IPv6', value: '6' },
]

/** 测试端口下拉选项（官方 13 端口，含 HTTPS/HTTP 与默认标注）。 */
const portOptions = officialPortOptions()

/** 转发路径更新。 */
function set(path: string, value: unknown): void {
  emit('update', path, value)
}
</script>

<template>
  <div class="settings-panel">
    <UiCard title="官方扫描" subtitle="面向官方 IP 列表的扫描参数。">
      <div class="settings-grid">
        <UiSelect
          :model-value="String(config.official.ipType)"
          :options="ipTypeOptions"
          label="IP 类型"
          hint="选择扫描 IPv4 或 IPv6 目标。"
          :error="errors['official.ipType']"
          @update:model-value="set('official.ipType', Number($event))"
        />
        <NumberField
          :model-value="config.official.threads"
          label="扫描并发"
          hint="并发扫描协程数，越大越快但更耗资源。"
          :min="1"
          :step="1"
          path="official.threads"
          :error="errors['official.threads']"
          @update:model-value="set('official.threads', $event)"
        />
        <div data-path="official.port">
          <UiSelect
            :model-value="String(config.official.port)"
            :options="portOptions"
            :fallback-label="officialPortFallbackLabel"
            label="测试端口"
            hint="仅支持官方 13 个测试端口（443/2053/2083/2087/2096/8443 为 HTTPS，其余为 HTTP）。"
            :error="errors['official.port']"
            @update:model-value="set('official.port', Number($event))"
          />
        </div>
        <NumberField
          :model-value="config.official.delay"
          label="延迟阈值(ms)"
          hint="延迟超过该值视为不合格；0 表示不筛选。"
          :min="0"
          :step="1"
          path="official.delay"
          :error="errors['official.delay']"
          @update:model-value="set('official.delay', $event)"
        />
        <UiInput
          class="settings-grid__wide"
          :model-value="config.official.dc"
          label="指定数据中心"
          hint="仅 CLI/服务端任务生效；网页官方页固定为空，按扫描结果的 DC 汇总列表选择。"
          placeholder="如 HKG"
          @update:model-value="set('official.dc', $event)"
        />
      </div>
    </UiCard>

    <UiCard title="官方测速" subtitle="扫描命中后的下载测速参数。">
      <SpeedFields
        :model-value="config.official.speed"
        prefix="official.speed"
        :errors="errors"
        @update="set"
      />
    </UiCard>
  </div>
</template>

<style scoped>
.settings-panel {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-4);
}
</style>
