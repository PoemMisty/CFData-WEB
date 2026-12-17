<script setup lang="ts">
import { storeToRefs } from 'pinia'
import UiToast from './UiToast.vue'
import { useToastStore } from '../../stores/toast'

const store = useToastStore()
const { items } = storeToRefs(store)
</script>

<template>
  <Teleport to="body">
    <div class="ui-toast-host" aria-live="polite" aria-atomic="false">
      <TransitionGroup name="ui-toast-list" tag="div" class="ui-toast-host__list">
        <UiToast
          v-for="toast in items"
          :key="toast.id"
          :toast="toast"
          @dismiss="store.dismiss"
        />
      </TransitionGroup>
    </div>
  </Teleport>
</template>

<style scoped>
/* 右上角显示，避免遮挡右下角结果操作 FAB；起始位置在 Header 之下。 */
.ui-toast-host {
  position: fixed;
  right: var(--cf-space-4);
  top: calc(var(--cf-header-height) + var(--cf-space-3));
  z-index: var(--cf-z-toast);
  pointer-events: none;
}

.ui-toast-host__list {
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-2);
  align-items: flex-end;
}

.ui-toast-host :deep(.ui-toast) {
  pointer-events: auto;
}

.ui-toast-list-enter-active,
.ui-toast-list-leave-active {
  transition:
    opacity var(--cf-transition-base),
    transform var(--cf-transition-base);
}

.ui-toast-list-enter-from,
.ui-toast-list-leave-to {
  opacity: 0;
  transform: translateY(-8px);
}
</style>
