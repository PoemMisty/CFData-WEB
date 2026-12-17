<script setup lang="ts">
import type { ConfigFile } from '../../lib/ws/protocol'
import type { ConfigErrors } from '../../lib/configValidation'
import UiCard from '../ui/UiCard.vue'
import UiSelect from '../ui/UiSelect.vue'
import UiSwitch from '../ui/UiSwitch.vue'

defineProps<{
  /** 完整配置；本组件只读取基础分节。 */
  config: ConfigFile
  /** 全局错误映射。 */
  errors: ConfigErrors
  /** 后端下发的调试日志文件实际路径；为空时不展示。 */
  debugLogPath?: string
}>()

const emit = defineEmits<{ (event: 'update', path: string, value: unknown): void }>()

/** 下拉选项集中在模块级常量，避免每次渲染重建。 */
const modeOptions = [
  { label: '官方优选 (official)', value: 'official' },
  { label: '非标优选 (nsb)', value: 'nsb' },
]
const scanModeOptions = [
  { label: 'TCPing', value: 'tcping' },
  { label: 'HTTPing', value: 'httping' },
]
const debugOptions = [
  { label: '默认（关闭）', value: '' },
  { label: '关闭 (false)', value: 'false' },
  { label: '仅错误/警告 (error)', value: 'error' },
  { label: '全部 (all)', value: 'all' },
  { label: '兼容 true (true)', value: 'true' },
]

/** 转发路径更新。 */
function set(path: string, value: unknown): void {
  emit('update', path, value)
}
</script>

<template>
  <UiCard title="基础设置" subtitle="运行模式、扫描方式与运行时行为。">
    <div class="settings-grid">
      <UiSelect
        :model-value="config.mode"
        :options="modeOptions"
        label="运行模式"
        hint="官方模式走官方 IP 列表；非标模式走自定义网段/文件。"
        :error="errors.mode"
        @update:model-value="set('mode', $event)"
      />
      <UiSelect
        :model-value="config.scan.mode"
        :options="scanModeOptions"
        label="扫描方式"
        hint="TCPing 仅握手计时；HTTPing 额外请求 trace。"
        :error="errors['scan.mode']"
        @update:model-value="set('scan.mode', $event)"
      />
      <div class="settings-grid__wide settings-effects">
        <UiSelect
          :model-value="config.runtime.debug"
          :options="debugOptions"
          label="调试等级"
          hint="保存后立即生效；error 仅记录错误/警告，all 记录全部日志，空值按关闭处理并归一为 false。"
          :error="errors['runtime.debug']"
          @update:model-value="set('runtime.debug', $event)"
        />
        <p v-if="debugLogPath" class="settings-debug-path" data-testid="debug-log-path">
          调试日志路径（启用后写入）：<code>{{ debugLogPath }}</code>
        </p>
      </div>
      <div class="settings-grid__wide settings-switches">
        <UiSwitch
          :model-value="config.cli"
          label="命令行模式"
          hint="开启后按 CLI 行为运行；网页端通常保持关闭。"
          @update:model-value="set('cli', $event)"
        />
        <UiSwitch
          :model-value="config.runtime.progress"
          label="输出进度日志"
          hint="开启后周期性输出任务进度日志。"
          @update:model-value="set('runtime.progress', $event)"
        />
        <UiSwitch
          :model-value="config.runtime.noColor"
          label="禁用 ANSI 颜色"
          hint="开启后日志不输出 ANSI 颜色，适合重定向到文件。"
          @update:model-value="set('runtime.noColor', $event)"
        />
        <UiSwitch
          :model-value="config.runtime.skipGeo"
          label="跳过地区/代理环境校验"
          hint="开启后跳过运行环境的地区与代理检测。"
          @update:model-value="set('runtime.skipGeo', $event)"
        />
      </div>
    </div>
  </UiCard>
</template>

<style scoped>
.settings-effects {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
}

.settings-debug-path {
  margin: 0;
  color: var(--cf-text-muted);
  font-size: var(--cf-text-sm);
  overflow-wrap: anywhere;
}

.settings-switches {
  display: flex;
  flex-wrap: wrap;
  gap: var(--cf-space-4) var(--cf-space-5);
}
</style>
