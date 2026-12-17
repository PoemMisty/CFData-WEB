<script setup lang="ts">
import { computed } from 'vue'
import type { TaskSnapshot } from '../../lib/ws/protocol'

const props = withDefaults(
  defineProps<{
    /** 当前任务快照；由页面在官方/官方测速/地址库精简任务时传入。 */
    snapshot: TaskSnapshot
    /** 进度区域可访问名（官方任务/官方测速/地址库精简）。 */
    label?: string
  }>(),
  { label: '官方任务进度' },
)

/** 进度百分比：限制在 0–100 并取整，避免异常快照破坏条形布局。 */
const percent = computed(() => {
  const value = Number.isFinite(props.snapshot.percent) ? props.snapshot.percent : 0
  return Math.max(0, Math.min(100, Math.round(value)))
})

/** 进度条可读文本：阶段 + 百分比 + 计数，供读屏播报。 */
const valueText = computed(() => {
  const snapshot = props.snapshot
  if (snapshot.mode === 'speed') {
    return `${snapshot.phase || '测速中'} ${percent.value}%：测速成功 ${snapshot.speedSuccess}/${snapshot.speedTotal}`
  }
  if (snapshot.mode === 'compact') {
    return `${snapshot.phase || '精简中'} ${percent.value}%：本轮 ${snapshot.current}/${snapshot.total}，已命中 ${snapshot.resultCount} 个子网`
  }
  return `${snapshot.phase || '进行中'} ${percent.value}%：扫描 ${snapshot.scanSuccess}/${snapshot.scanTotal}，测试 ${snapshot.testCount}，测速 ${snapshot.speedCount}`
})

/** 数据中心摘要；无 dcInfo 时回退计数。 */
const dcText = computed(() => {
  const snapshot = props.snapshot
  if (snapshot.dcInfo) {
    return `${snapshot.dcInfo}（${snapshot.dcCount}）`
  }
  return snapshot.dcCount > 0 ? String(snapshot.dcCount) : ''
})
</script>

<template>
  <section class="official-progress" :aria-label="label">
    <div class="official-progress__head">
      <span class="official-progress__phase">{{ snapshot.phase || '进行中' }}</span>
      <span class="official-progress__percent">{{ percent }}%</span>
    </div>
    <div
      class="official-progress__track"
      role="progressbar"
      :aria-label="label"
      aria-valuemin="0"
      aria-valuemax="100"
      :aria-valuenow="percent"
      :aria-valuetext="valueText"
    >
      <div class="official-progress__fill" :style="{ width: `${percent}%` }" />
    </div>
    <p v-if="snapshot.message" class="official-progress__message">{{ snapshot.message }}</p>
    <dl v-if="snapshot.mode === 'compact'" class="official-progress__stats">
      <div>
        <dt>本轮进度</dt>
        <dd>{{ snapshot.current }}/{{ snapshot.total }}</dd>
      </div>
      <div>
        <dt>已命中子网</dt>
        <dd>{{ snapshot.resultCount }}</dd>
      </div>
    </dl>
    <dl v-else class="official-progress__stats">
      <div>
        <dt>扫描成功/总数</dt>
        <dd>{{ snapshot.scanSuccess }}/{{ snapshot.scanTotal }}</dd>
      </div>
      <div>
        <dt>扫描失败</dt>
        <dd>{{ snapshot.scanFailed }}</dd>
      </div>
      <div>
        <dt>详细测试</dt>
        <dd>{{ snapshot.testCount }}</dd>
      </div>
      <div>
        <dt>测速成功/失败</dt>
        <dd>{{ snapshot.speedSuccess }}/{{ snapshot.speedFailed }}</dd>
      </div>
      <div>
        <dt>合格测速</dt>
        <dd>{{ snapshot.speedQualified }}</dd>
      </div>
      <div v-if="dcText">
        <dt>数据中心</dt>
        <dd>{{ dcText }}</dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
.official-progress {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
  padding: var(--cf-space-4) var(--cf-space-5);
  background: var(--cf-surface);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-lg);
}

.official-progress__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--cf-space-3);
}

.official-progress__phase {
  font-weight: 600;
}

.official-progress__percent {
  font-variant-numeric: tabular-nums;
  color: var(--cf-text-muted);
}

.official-progress__track {
  height: 10px;
  overflow: hidden;
  background: var(--cf-surface-alt);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-full);
}

.official-progress__fill {
  height: 100%;
  background: var(--cf-primary);
  border-radius: inherit;
  transition: width var(--cf-transition-base);
}

.official-progress__message {
  font-size: var(--cf-text-sm);
}

.official-progress__stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(150px, 100%), 1fr));
  gap: var(--cf-space-3);
  font-size: var(--cf-text-sm);
}

.official-progress__stats div {
  min-width: 0;
}

.official-progress__stats dt {
  color: var(--cf-text-muted);
}

.official-progress__stats dd {
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
</style>
