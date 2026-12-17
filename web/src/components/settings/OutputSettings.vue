<script setup lang="ts">
import type { ConfigFile } from '../../lib/ws/protocol'
import type { ConfigErrors } from '../../lib/configValidation'
import UiCard from '../ui/UiCard.vue'
import UiInput from '../ui/UiInput.vue'
import UiSelect from '../ui/UiSelect.vue'
import UiSwitch from '../ui/UiSwitch.vue'
import NumberField from './NumberField.vue'

defineProps<{
  /** 完整配置；本组件只读取 output 分节。 */
  config: ConfigFile
  /** 全局错误映射。 */
  errors: ConfigErrors
}>()

const emit = defineEmits<{ (event: 'update', path: string, value: unknown): void }>()

const formatOptions = [
  // 后端 validate.go 接受空串（沿用默认）；提供可见选项避免空白选中项。
  { label: '未指定', value: '' },
  { label: 'TXT', value: 'txt' },
  { label: 'CSV', value: 'csv' },
]
const exportIpTypeOptions = [
  { label: '未指定', value: '' },
  { label: '全部', value: 'all' },
  { label: '仅 IPv4', value: 'ipv4' },
  { label: '仅 IPv6', value: 'ipv6' },
]
const qualifiedOptions = [
  // 后端 validate.go 接受空串（沿用默认）；提供可见选项避免下拉显示空白。
  { label: '未指定', value: '' },
  { label: '全部', value: 'all' },
  { label: '仅合格', value: 'qualified' },
  { label: '仅不合格', value: 'unqualified' },
]
const edgeModeOptions = [
  { label: '未指定', value: '' },
  { label: '覆盖 (overwrite)', value: 'overwrite' },
  { label: '追加 (append)', value: 'append' },
]

/** 转发路径更新。 */
function set(path: string, value: unknown): void {
  emit('update', path, value)
}
</script>

<template>
  <div class="settings-panel">
    <UiCard title="本地导出" subtitle="导出文件名、格式、字段与筛选范围。">
      <div class="settings-grid">
        <UiInput
          :model-value="config.output.export.file"
          label="导出文件名"
          hint="可为文件名或路径；扩展名按格式补齐。"
          @update:model-value="set('output.export.file', $event)"
        />
        <UiSelect
          :model-value="config.output.export.format"
          :options="formatOptions"
          label="导出格式"
          hint="TXT 或 CSV；未指定时沿用后端默认。"
          :error="errors['output.export.format']"
          @update:model-value="set('output.export.format', $event)"
        />
        <UiInput
          :model-value="config.output.export.fields"
          label="导出字段"
          hint="compact / all / ipport，或逗号分隔的字段 key。"
          @update:model-value="set('output.export.fields', $event)"
        />
        <UiInput
          class="settings-grid__wide"
          :model-value="config.output.export.custom"
          label="自定义字段"
          hint="格式：标题:内容，多项用逗号分隔。"
          @update:model-value="set('output.export.custom', $event)"
        />
        <UiSelect
          :model-value="config.output.export.ipType"
          :options="exportIpTypeOptions"
          label="导出 IP 类型"
          hint="导出时按地址族筛选结果。"
          :error="errors['output.export.ipType']"
          @update:model-value="set('output.export.ipType', $event)"
        />
        <UiSelect
          :model-value="config.output.export.qualified"
          :options="qualifiedOptions"
          label="合格筛选"
          hint="按测速是否达标筛选导出结果。"
          :error="errors['output.export.qualified']"
          @update:model-value="set('output.export.qualified', $event)"
        />
        <UiInput
          :model-value="config.output.export.separator"
          label="TXT 分隔符"
          hint="留空默认 -；「空格」表示空格。"
          @update:model-value="set('output.export.separator', $event)"
        />
        <NumberField
          :model-value="config.output.export.startRow"
          label="开始行"
          hint="从 1 起计，含端点。"
          :min="1"
          :step="1"
          path="output.export.startRow"
          :error="errors['output.export.startRow']"
          @update:model-value="set('output.export.startRow', $event)"
        />
        <NumberField
          :model-value="config.output.export.endRow"
          label="结束行"
          hint="0 表示直至末尾。"
          :min="0"
          :step="1"
          path="output.export.endRow"
          :error="errors['output.export.endRow']"
          @update:model-value="set('output.export.endRow', $event)"
        />
        <NumberField
          :model-value="config.output.export.latencyMax"
          label="延迟上限 (ms)"
          hint="留空或 0 关闭；>0 仅保留延迟 < 该值的行（仅影响导出/上传，不改变落盘）。"
          :min="0"
          :step="1"
          path="output.export.latencyMax"
          :error="errors['output.export.latencyMax']"
          @update:model-value="set('output.export.latencyMax', $event)"
        />
        <NumberField
          :model-value="config.output.export.lossMax"
          label="丢包上限 (%)"
          hint="留空关闭；0 仅保留 0% 丢包；>0 保留丢包 <= 该值的行（仅影响导出/上传）。"
          :min="0"
          :max="100"
          step="any"
          path="output.export.lossMax"
          :error="errors['output.export.lossMax']"
          @update:model-value="set('output.export.lossMax', $event)"
        />
        <NumberField
          :model-value="config.output.export.speedMin"
          label="网速下限 (MB/s)"
          hint="留空或 0 关闭；>0 仅保留网速 > 该值的行（仅影响导出/上传）。"
          :min="0"
          step="any"
          path="output.export.speedMin"
          :error="errors['output.export.speedMin']"
          @update:model-value="set('output.export.speedMin', $event)"
        />
        <div class="settings-grid__wide">
          <UiSwitch
            :model-value="config.output.export.v6Bracket"
            label="TXT 导出 IPv6 加方括号"
            hint="开启后 IPv6 输出为 [addr]:port 形式。"
            @update:model-value="set('output.export.v6Bracket', $event)"
          />
        </div>
      </div>
    </UiCard>

    <UiCard title="GitHub 上传" subtitle="导出后推送到仓库；敏感信息优先使用 token 文件。">
      <div class="settings-grid">
        <div class="settings-grid__wide">
          <UiSwitch
            :model-value="config.output.github.enabled"
            label="启用 GitHub 上传"
            hint="开启后任务结束自动上传。"
            @update:model-value="set('output.github.enabled', $event)"
          />
        </div>
        <UiInput
          :model-value="config.output.github.repo"
          label="仓库 (owner/repo)"
          hint="GitHub 仓库，格式 owner/repo。"
          placeholder="owner/repo"
          @update:model-value="set('output.github.repo', $event)"
        />
        <UiInput
          :model-value="config.output.github.branch"
          label="目标分支"
          hint="推送目标分支，留空用仓库默认。"
          @update:model-value="set('output.github.branch', $event)"
        />
        <UiInput
          :model-value="config.output.github.path"
          label="目标路径"
          hint="仓库内文件路径，首尾斜杠会被忽略。"
          @update:model-value="set('output.github.path', $event)"
        />
        <UiInput
          :model-value="config.output.github.message"
          label="提交信息"
          hint="提交说明，留空用默认信息。"
          @update:model-value="set('output.github.message', $event)"
        />
        <UiInput
          :model-value="config.output.github.token"
          label="Token"
          type="password"
          hint="建议改用 token 文件，避免明文写入配置/日志。"
          autocomplete="new-password"
          @update:model-value="set('output.github.token', $event)"
        />
        <UiInput
          :model-value="config.output.github.tokenFile"
          label="Token 文件"
          hint="存放 token 的本地文件路径（推荐）。"
          @update:model-value="set('output.github.tokenFile', $event)"
        />
        <UiInput
          class="settings-grid__wide"
          :model-value="config.output.github.upload"
          label="快速上传文件"
          hint="设置后仅上传该文件，不执行测试。"
          @update:model-value="set('output.github.upload', $event)"
        />
      </div>
    </UiCard>

    <UiCard title="EdgeTunnel 上传" subtitle="导出后上传到 EdgeTunnel 容器。">
      <div class="settings-grid">
        <div class="settings-grid__wide">
          <UiSwitch
            :model-value="config.output.edgeTunnel.enabled"
            label="启用 EdgeTunnel 上传"
            hint="开启后任务结束自动上传。"
            @update:model-value="set('output.edgeTunnel.enabled', $event)"
          />
        </div>
        <UiInput
          :model-value="config.output.edgeTunnel.host"
          label="主机地址"
          hint="EdgeTunnel 服务地址，含 http(s)://。"
          placeholder="https://"
          @update:model-value="set('output.edgeTunnel.host', $event)"
        />
        <UiInput
          :model-value="config.output.edgeTunnel.password"
          label="密码"
          type="password"
          hint="不写入日志或 URL；请妥善保管。"
          autocomplete="new-password"
          @update:model-value="set('output.edgeTunnel.password', $event)"
        />
        <UiSelect
          :model-value="config.output.edgeTunnel.mode"
          :options="edgeModeOptions"
          label="上传模式"
          hint="覆盖会替换远端文件，追加在末尾追加内容。"
          :error="errors['output.edgeTunnel.mode']"
          @update:model-value="set('output.edgeTunnel.mode', $event)"
        />
      </div>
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
