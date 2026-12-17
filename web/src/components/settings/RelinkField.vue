<script setup lang="ts">
/*
 * 链路复验配置：关闭 / 内置 / 手动输入 + 重置。
 *
 * 仅设置页使用。选择会同时写 `nsb.relink`（关闭=false，内置/手动=true）与
 * `nsb.relinkHost`（内置=代号 auto，手动=输入值）；后端将 auto 解析为实际内置探针
 * 域名，界面 hint 展示该实际域名。空域名不在输入事件即时改写，而是在前端保存/
 * 持久化边界归一化为 auto（见 lib/nsb.ts normalizeRelinkConfig），旧字面内置域名
 * 兼容按内置展示。内置文案不出现“公共探针”。
 */
import { computed, ref, watch } from 'vue'
import { AUTO_RELINK_HOST, DEFAULT_RELINK_HOST, isBuiltinRelinkHost } from '../../lib/nsb'
import UiButton from '../ui/UiButton.vue'
import UiInput from '../ui/UiInput.vue'
import UiSelect from '../ui/UiSelect.vue'

/** 链路复验预设。 */
type RelinkPreset = 'off' | 'builtin' | 'manual'

const props = withDefaults(
  defineProps<{
    /** 是否启用链路复验（对应 nsb.relink）。 */
    relink: boolean
    /** 探针域名（对应 nsb.relinkHost）。 */
    relinkHost: string
    /** 禁用编辑。 */
    disabled?: boolean
  }>(),
  { disabled: false },
)

const emit = defineEmits<{
  (event: 'change', value: { relink: boolean; relinkHost: string }): void
}>()

/** 下拉选项；顺序固定为 关闭 / 内置 / 手动输入。 */
const options = [
  { label: '关闭', value: 'off' },
  { label: '内置', value: 'builtin' },
  { label: '手动输入', value: 'manual' },
]

/**
 * 是否处于“手动输入”模式。
 *
 * 空域名按内置展示（见 preset），但用户主动选择/编辑手动项时需保留输入框可见；
 * 因此用本地标记区分“外部空值=内置”与“手动编辑中的空值”。外部配置变化经 watch
 * 重新同步。
 */
const manualSelected = ref(
  props.relink && !isBuiltinRelinkHost(props.relinkHost),
)

/** 最近一次由本组件上报的域名；用于区分外部变更与自身更新。 */
let lastHost: string | null = null

/** 当前预设：关闭优先；手动标记优先；其余 auto/空/旧字面内置域名视为内置。 */
const preset = computed<RelinkPreset>(() => {
  if (!props.relink) {
    return 'off'
  }
  if (manualSelected.value) {
    return 'manual'
  }
  return 'builtin'
})

/** 手动输入值；非手动模式为空串，避免残留上一次输入。 */
const manualValue = computed(() => (preset.value === 'manual' ? props.relinkHost : ''))

/** 上报并记录来源，供 watch 判断是否为本组件自身触发。 */
function emitChange(relink: boolean, relinkHost: string): void {
  lastHost = relinkHost
  emit('change', { relink, relinkHost })
}

watch(
  () => [props.relink, props.relinkHost] as const,
  ([relink, host]) => {
    if (!relink) {
      manualSelected.value = false
      lastHost = null
      return
    }
    // 自身写入的空/auto/自定义值不应重置手动标记。
    if (lastHost !== null && host === lastHost) {
      lastHost = null
      return
    }
    manualSelected.value = !isBuiltinRelinkHost(host)
  },
)

/** 切换预设并同步 relink/relinkHost。 */
function handleSelect(value: string): void {
  const next = value as RelinkPreset
  if (next === 'off') {
    emitChange(false, props.relinkHost)
    return
  }
  if (next === 'builtin') {
    manualSelected.value = false
    emitChange(true, AUTO_RELINK_HOST)
    return
  }
  // 手动输入：进入手动模式；域名先保留为空，由保存边界归一化。
  manualSelected.value = true
  emitChange(true, '')
}

/** 手动输入变化：维持启用状态并写入输入值（空值仅存内存，不即时改写）。 */
function handleManualInput(value: string): void {
  manualSelected.value = true
  emitChange(true, value)
}

/** 恢复内置默认配置（写入代号 auto）。 */
function reset(): void {
  manualSelected.value = false
  emitChange(true, AUTO_RELINK_HOST)
}
</script>

<template>
  <div class="relink-field">
    <div class="relink-field__row">
      <UiSelect
        class="relink-field__select"
        :model-value="preset"
        :options="options"
        label="链路复验"
        :hint="preset === 'manual' ? '' : '内置使用 ' + DEFAULT_RELINK_HOST + ' 作为探针域名。'"
        :disabled="disabled"
        @update:model-value="handleSelect"
      />
      <div class="relink-field__action">
        <!-- 与 UiSelect 标签同字号的不可见占位，使 ↺ 与选择框控件（而非 hint）同顶同高。 -->
        <span class="relink-field__action-label" aria-hidden="true">&nbsp;</span>
        <UiButton
          variant="ghost"
          size="sm"
          class="relink-field__reset"
          :disabled="disabled"
          title="恢复内置默认"
          aria-label="恢复内置默认"
          @click="reset"
        >
          ↺
        </UiButton>
      </div>
    </div>
    <UiInput
      v-if="preset === 'manual'"
      :model-value="manualValue"
      label="探针域名"
      hint="留空时保存会归一化为内置（auto）。"
      :placeholder="DEFAULT_RELINK_HOST"
      :disabled="disabled"
      @update:model-value="handleManualInput"
    />
  </div>
</template>

<style scoped>
.relink-field {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
  min-width: 0;
}

.relink-field__row {
  display: flex;
  /* 关键：不再让 ↺ 与整个 UiSelect（含下方 hint）底部对齐，而是用占位标签把按钮
     顶到与选择框控件同顶同高。 */
  align-items: flex-start;
  gap: var(--cf-space-2);
}

.relink-field__select {
  flex: 1 1 auto;
  min-width: 0;
}

.relink-field__action {
  display: flex;
  flex-direction: column;
  flex: 0 0 auto;
  gap: var(--cf-space-2);
}

/* 与 .ui-select__label 同字号/字重/行高，仅占位不显示，使按钮对齐控件。 */
.relink-field__action-label {
  font-size: var(--cf-text-sm);
  font-weight: 600;
  visibility: hidden;
}

.relink-field__reset {
  flex: 0 0 auto;
  width: 40px;
  height: 40px;
  font-size: var(--cf-text-lg);
  line-height: 1;
}
</style>
