<script setup lang="ts">
import { computed } from 'vue'
import type { TaskSnapshot } from '../../lib/ws/protocol'

const props = withDefaults(
  defineProps<{
    /** 当前任务快照；由页面仅在非标/非标测速任务时传入。 */
    snapshot: TaskSnapshot
    /** 进度区域可访问名（非标任务/非标测速）。 */
    label?: string
    /**
     * 最近一次链路复验保留项是否实际替换生效（完整性守卫通过）。
     *
     * 页面仅在复验运行期展示该卡片（运行中保留/剔除恒为 `—`）；若终态快照被直接
     * 传入，仅 `phase='链路复验完成'` 且本值为 true 才显示真实保留/剔除数字，
     * 守卫失败保留原表时展示未应用语义与“—”。
     */
    reallinkApplied?: boolean
  }>(),
  { label: '非标任务进度', reallinkApplied: false },
)

/** 进度百分比：限制在 0–100 并取整，避免异常快照破坏条形布局。 */
const percent = computed(() => {
  const value = Number.isFinite(props.snapshot.percent) ? props.snapshot.percent : 0
  return Math.max(0, Math.min(100, Math.round(value)))
})

/**
 * 链路复验是否已成功完成且实际替换生效。
 *
 * 后端业务失败也以 outcome=complete 结束，只有 `phase='链路复验完成'` 且
 * `replaceNsbWithReallink` 成功应用才代表保留项成为新表；运行中/失败/停止以及
 * 完整性守卫失败（保留原表）时保留与剔除计数尚未结算，统一显示“—”，避免把
 * 中间态、失败态或未应用结果的 0/旧快照值误读为真实结果。
 */
const reallinkFinal = computed(
  () =>
    props.snapshot.mode === 'reallink' &&
    props.snapshot.phase === '链路复验完成' &&
    props.reallinkApplied,
)

/** 链路复验阶段名为“完成”但守卫失败未应用：卡片需展示保留原表语义。 */
const reallinkNotApplied = computed(
  () =>
    props.snapshot.mode === 'reallink' &&
    props.snapshot.phase === '链路复验完成' &&
    !props.reallinkApplied,
)

/** 卡片头部阶段文案：未应用的完成态改显“复验结果未应用”，避免误报成功。 */
const phaseText = computed(() => {
  if (reallinkNotApplied.value) {
    return '复验结果未应用'
  }
  return props.snapshot.phase || '进行中'
})

/** 进度条可读文本：阶段 + 百分比 + 关键计数，供读屏播报。 */
const valueText = computed(() => {
  const snapshot = props.snapshot
  if (snapshot.mode === 'reallink') {
    // 链路复验：current/total 为已复验项，resultCount 为保留项（与 scanSuccess 一致）；
    // 未最终应用时保留计数显示“—”，并明确未替换原结果表。
    if (reallinkNotApplied.value) {
      return `${phaseText.value} ${percent.value}%：已复验 ${snapshot.current}/${snapshot.total}，保留 —，已保留原结果表`
    }
    return `${snapshot.phase || '复验中'} ${percent.value}%：已复验 ${snapshot.current}/${snapshot.total}，保留 ${reallinkFinal.value ? snapshot.resultCount : '—'}`
  }
  if (snapshot.mode === 'speed') {
    return `${snapshot.phase || '测速中'} ${percent.value}%：测速成功 ${snapshot.speedSuccess}/${snapshot.speedTotal}`
  }
  return `${snapshot.phase || '进行中'} ${percent.value}%：扫描 ${snapshot.scanSuccess}/${snapshot.scanTotal}，结果 ${snapshot.resultCount}，测速 ${snapshot.speedCount}`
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
  <section
    class="nsb-progress"
    :class="{
      'nsb-progress--reallink': snapshot.mode === 'reallink',
      'nsb-progress--main': snapshot.mode !== 'reallink',
    }"
    :data-progress-kind="snapshot.mode === 'reallink' ? 'reallink' : 'main'"
    :aria-label="label"
  >
    <div class="nsb-progress__head">
      <span class="nsb-progress__phase">{{ phaseText }}</span>
      <span class="nsb-progress__percent">{{ percent }}%</span>
    </div>
    <div
      class="nsb-progress__track"
      role="progressbar"
      :aria-label="label"
      aria-valuemin="0"
      aria-valuemax="100"
      :aria-valuenow="percent"
      :aria-valuetext="valueText"
    >
      <div class="nsb-progress__fill" :style="{ width: `${percent}%` }" />
    </div>
    <p v-if="snapshot.message" class="nsb-progress__message">{{ snapshot.message }}</p>
    <p v-if="reallinkNotApplied" class="nsb-progress__guard" role="status">
      复验结果未应用，已保留原结果表
    </p>
    <!-- 链路复验：统计为“已复验/保留/剔除”，避免复用扫描/测速字段造成 0/N 矛盾；
         仅成功完成且实际应用（phase=链路复验完成 且 reallinkApplied）才显示真实
         保留/剔除数字，其余（运行中/失败/停止/守卫失败）显示“—”。 -->
    <dl v-if="snapshot.mode === 'reallink'" class="nsb-progress__stats">
      <div>
        <dt>已复验/总数</dt>
        <dd>{{ snapshot.current }}/{{ snapshot.total }}</dd>
      </div>
      <div>
        <dt>保留</dt>
        <dd>{{ reallinkFinal ? snapshot.scanSuccess : '—' }}</dd>
      </div>
      <div>
        <dt>剔除</dt>
        <dd>{{ reallinkFinal ? snapshot.scanFailed : '—' }}</dd>
      </div>
    </dl>
    <dl v-else class="nsb-progress__stats">
      <div>
        <dt>扫描成功/总数</dt>
        <dd>{{ snapshot.scanSuccess }}/{{ snapshot.scanTotal }}</dd>
      </div>
      <div>
        <dt>扫描失败</dt>
        <dd>{{ snapshot.scanFailed }}</dd>
      </div>
      <div>
        <dt>结果数</dt>
        <dd>{{ snapshot.resultCount }}</dd>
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
.nsb-progress {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
  padding: var(--cf-space-4) var(--cf-space-5);
  background: var(--cf-surface);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-lg);
}

.nsb-progress__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--cf-space-3);
}

.nsb-progress__phase {
  font-weight: 600;
}

.nsb-progress__percent {
  font-variant-numeric: tabular-nums;
  color: var(--cf-text-muted);
}

.nsb-progress__track {
  height: 10px;
  overflow: hidden;
  background: var(--cf-surface-alt);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-full);
}

.nsb-progress__fill {
  height: 100%;
  background: var(--cf-primary);
  border-radius: inherit;
  transition: width var(--cf-transition-base);
}

.nsb-progress__message {
  font-size: var(--cf-text-sm);
}

.nsb-progress__guard {
  margin: 0;
  color: var(--cf-warning);
  font-size: var(--cf-text-sm);
  font-weight: 600;
}

.nsb-progress__stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(150px, 100%), 1fr));
  gap: var(--cf-space-3);
  font-size: var(--cf-text-sm);
}

.nsb-progress__stats div {
  min-width: 0;
}

.nsb-progress__stats dt {
  color: var(--cf-text-muted);
}

.nsb-progress__stats dd {
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
</style>
