<script setup lang="ts">
import UiButton from '../ui/UiButton.vue'
import UiModal from '../ui/UiModal.vue'
import { useProxyCountryStore } from '../../stores/proxyCountry'

/**
 * 地区/代理告警弹窗。
 *
 * 由 proxyCountry store 驱动：显示网络标签、5 秒倒计时后启用「强制继续」，
 * 「停止」取消本次动作。弹窗不可点击遮罩关闭，避免误触被视为继续；Esc 与关闭
 * 按钮等价于停止（UiModal 的 close 事件）。
 */
const proxy = useProxyCountryStore()
</script>

<template>
  <UiModal
    :open="proxy.modalOpen"
    title="代理检测警告"
    :close-on-mask="false"
    @close="proxy.cancel()"
  >
    <div class="proxy-warning" data-testid="proxy-warning-modal">
      <p class="proxy-warning__country">
        读取到的网络标签：<code>{{ proxy.country || '未知' }}</code>
      </p>
      <p v-if="proxy.failed" class="proxy-warning__lead">
        地区验证失败，无法确认当前是否处于代理/VPN环境中！
      </p>
      <p v-else class="proxy-warning__lead">检测到您当前很可能处于代理/VPN环境中！</p>
      <p>在代理状态下进行的 IP 优选测试结果将不准确，可能导致：</p>
      <ul class="proxy-warning__list">
        <li>延迟数据失真，无法反映真实网络状况</li>
        <li>优选出的 IP 在直连环境下表现不佳</li>
        <li>测试结果对实际使用场景参考价值有限</li>
      </ul>
      <p>建议操作：请关闭所有代理软件（VPN、科学上网工具等），确保处于直连网络环境后重新开始。</p>
      <p class="proxy-warning__question">是否强制继续？</p>
    </div>
    <template #footer>
      <UiButton variant="secondary" @click="proxy.cancel()">停止</UiButton>
      <UiButton variant="danger" :disabled="!proxy.forceEnabled" @click="proxy.confirmForce()">
        <span aria-live="polite">{{
          proxy.forceEnabled ? '强制继续' : `强制继续（${proxy.secondsLeft}s）`
        }}</span>
      </UiButton>
    </template>
  </UiModal>
</template>

<style scoped>
.proxy-warning {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  font-size: var(--cf-text-sm);
  line-height: var(--cf-leading-normal);
}

.proxy-warning__country {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--cf-space-2);
  color: var(--cf-text);
}

.proxy-warning__country code {
  min-width: 0;
  padding: 1px var(--cf-space-2);
  border-radius: var(--cf-radius-xs);
  background: var(--cf-surface-alt);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.proxy-warning__lead {
  font-weight: 600;
  color: var(--cf-danger);
}

.proxy-warning__list {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding-left: 1.25em;
  list-style: disc;
  color: var(--cf-text-muted);
}

.proxy-warning__question {
  margin-top: var(--cf-space-1);
  font-weight: 600;
  color: var(--cf-text);
}
</style>
