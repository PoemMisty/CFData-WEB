<script setup lang="ts">
import type { ConfigFile } from '../../lib/ws/protocol'
import type { ConfigErrors } from '../../lib/configValidation'
import UiCard from '../ui/UiCard.vue'
import UiInput from '../ui/UiInput.vue'
import UiSwitch from '../ui/UiSwitch.vue'
import UiTextarea from '../ui/UiTextarea.vue'
import NumberField from './NumberField.vue'
import RelinkField from './RelinkField.vue'
import SpeedFields from './SpeedFields.vue'

defineProps<{
  /** 完整配置；本组件只读取非标分节。 */
  config: ConfigFile
  /** 全局错误映射。 */
  errors: ConfigErrors
}>()

const emit = defineEmits<{ (event: 'update', path: string, value: unknown): void }>()

/** 转发路径更新。 */
function set(path: string, value: unknown): void {
  emit('update', path, value)
}

/** 应用链路复验控件变更：同时写 relink 与 relinkHost。 */
function applyRelink(value: { relink: boolean; relinkHost: string }): void {
  set('nsb.relink', value.relink)
  set('nsb.relinkHost', value.relinkHost)
}
</script>

<template>
  <div class="settings-panel">
    <UiCard title="非标输入与扫描" subtitle="自定义网段/文件来源与扫描参数。">
      <div class="settings-grid">
        <UiInput
          class="settings-grid__wide"
          :model-value="config.nsb.file"
          label="输入文件"
          hint="本地输入文件路径；会持久化。后端/CLI 按混合→文件→URL 合并；网页载入配置时会并入混合输入。"
          placeholder="/path/to/ips.txt"
          @update:model-value="set('nsb.file', $event)"
        />
        <UiInput
          class="settings-grid__wide"
          :model-value="config.nsb.sourceURL"
          label="输入 URL"
          type="url"
          hint="远程输入地址；会持久化。合并顺序为混合→文件→URL；网页非标页需切到“网络 URL”模式才生效。"
          placeholder="https://"
          @update:model-value="set('nsb.sourceURL', $event)"
        />
        <div class="settings-grid__wide" data-path="nsb.mixed">
          <UiTextarea
            :model-value="config.nsb.mixed"
            label="混合输入"
            hint="每行一个目标、网络 URL 或服务端路径；会持久化且内容最先合并。网页非标页切到“混合输入”模式才生效，可再附加文件。"
            placeholder="1.2.3.4:443&#10;example.com 8443&#10;https://example.com/list.txt"
            :rows="6"
            :error="errors['nsb.mixed']"
            @update:model-value="set('nsb.mixed', $event)"
          />
        </div>
        <!--
          三项在配置中并存且都会持久化：后端/CLI 启动按固定顺序合并，而网页非标页
          每次启动只使用当前所选模式（混合可再附加文件）。此处文案必须同时说明这两
          种语义，避免读者误以为设置页保存的三项会自动全部参与网页启动。
        -->
        <p class="settings-grid__wide settings-note">
          三项均会持久化。后端/CLI 启动按“混合输入 → 文件 → URL”合并并按 host+端口去重；
          网页非标页每次启动只使用当前所选模式（混合模式还可附加文件）。载入配置时按
          “混合 &gt; URL &gt; 文件”回填：URL 与文件同时存在时只回填 URL，文件仍保留在配置中但
          本次不生效。
        </p>
        <NumberField
          :model-value="config.nsb.fallbackPort"
          label="缺省端口"
          hint="输入缺少端口时使用；0 表示随 TLS 自动选择 443/80。"
          :min="0"
          :max="65535"
          :step="1"
          path="nsb.fallbackPort"
          :error="errors['nsb.fallbackPort']"
          @update:model-value="set('nsb.fallbackPort', $event)"
        />
        <NumberField
          :model-value="config.nsb.threads"
          label="扫描并发"
          hint="并发扫描协程数，越大越快但更耗资源。"
          :min="1"
          :step="1"
          path="nsb.threads"
          :error="errors['nsb.threads']"
          @update:model-value="set('nsb.threads', $event)"
        />
        <NumberField
          :model-value="config.nsb.delay"
          label="延迟阈值(ms)"
          hint="0 表示不筛选延迟。"
          :min="0"
          :step="1"
          path="nsb.delay"
          :error="errors['nsb.delay']"
          @update:model-value="set('nsb.delay', $event)"
        />
        <NumberField
          :model-value="config.nsb.resultLimit"
          label="结果上限"
          hint="延迟测试命中的最大保留数量。"
          :min="1"
          :step="1"
          path="nsb.resultLimit"
          :error="errors['nsb.resultLimit']"
          @update:model-value="set('nsb.resultLimit', $event)"
        />
        <UiInput
          :model-value="config.nsb.dc"
          label="指定数据中心"
          hint="留空表示不限制。"
          placeholder="如 HKG"
          @update:model-value="set('nsb.dc', $event)"
        />
        <div class="settings-grid__wide">
          <RelinkField
            :relink="config.nsb.relink"
            :relink-host="config.nsb.relinkHost"
            @change="applyRelink"
          />
        </div>
        <div class="settings-grid__wide settings-switches">
          <UiSwitch
            :model-value="config.nsb.tls"
            label="启用 TLS"
            hint="开启后用 TLS 连接；缺省端口随之在 443/80 间切换。"
            @update:model-value="set('nsb.tls', $event)"
          />
          <UiSwitch
            :model-value="config.nsb.compact"
            label="本地 CSV 精简字段"
            hint="开启后本地 CSV 只输出精简字段。"
            @update:model-value="set('nsb.compact', $event)"
          />
        </div>
      </div>
    </UiCard>

    <UiCard title="非标测速" subtitle="延迟筛选后的下载测速参数。">
      <SpeedFields
        :model-value="config.nsb.speed"
        prefix="nsb.speed"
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

.settings-switches {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-4) var(--cf-space-5);
}

/* 输入优先级说明：与 hint 一致使用弱化小字，窄屏自动换行。 */
.settings-note {
  font-size: var(--cf-text-xs);
  color: var(--cf-text-muted);
  overflow-wrap: anywhere;
}
</style>
