<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, useId, watch } from 'vue'

const props = defineProps<{
  /** 是否展示悬浮按钮，通常跟随“是否存在结果”。 */
  visible: boolean
  /** 按钮与弹层的无障碍标签，默认「结果操作」。 */
  label?: string
}>()

const open = ref(false)
const root = ref<HTMLElement | null>(null)
const trigger = ref<HTMLButtonElement | null>(null)
const menuId = useId()

/** 切换弹层显隐。 */
function toggle(): void {
  open.value = !open.value
}

/**
 * 关闭弹层；`refocus` 为 true 时把焦点还给悬浮按钮。
 *
 * Esc 场景需要归还焦点；菜单内点击打开排序/导出弹窗时同样归还 FAB：
 * 被点击的菜单项会随菜单收起而卸载，若等 UiModal 打开后再读取 activeElement，
 * 记录到的触发元素将已断开连接，关闭弹窗时焦点只能落回 BODY。父视图在打开弹窗前
 * 调用暴露的 `closeAndFocus`，先同步收起菜单并把焦点移到仍可见的 FAB，UiModal
 * 随后即可记录到有效的归还目标。菜单容器点击兜底 `close(true)` 保持清空等动作
 * 收起时同样归还焦点；Esc 收起亦走 `close(true)`。
 */
function close(refocus = false): void {
  if (!open.value) {
    return
  }
  open.value = false
  if (refocus) {
    trigger.value?.focus({ preventScroll: true })
  }
}

/**
 * 收起菜单并把焦点还给悬浮按钮，供父视图在打开排序/导出弹窗前调用。
 *
 * 菜单项本身会随菜单收起卸载；必须先同步把焦点移到仍可见的 FAB，UiModal 打开时
 * 才能记录到有效的归还目标，关闭弹窗后焦点落回 FAB 而非 BODY。
 */
function closeAndFocus(): void {
  close(true)
}

defineExpose({ closeAndFocus })

/** 点击弹层或按钮之外的区域时收起。 */
function onPointerDown(event: PointerEvent): void {
  if (!open.value) {
    return
  }
  const target = event.target
  if (target instanceof Node && root.value?.contains(target)) {
    return
  }
  close()
}

/** Esc 收起弹层并归还焦点，避免键盘用户丢失位置。 */
function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && open.value) {
    event.preventDefault()
    close(true)
  }
}

/** 焦点移出整个悬浮区域（Tab 离开）时收起，避免弹层悬空。 */
function onFocusOut(event: FocusEvent): void {
  if (!open.value) {
    return
  }
  const next = event.relatedTarget
  if (next instanceof Node && root.value?.contains(next)) {
    return
  }
  close()
}

function bindOutside(): void {
  document.addEventListener('pointerdown', onPointerDown)
  document.addEventListener('keydown', onKeydown)
}

function unbindOutside(): void {
  document.removeEventListener('pointerdown', onPointerDown)
  document.removeEventListener('keydown', onKeydown)
}

// 打开时监听外部点击/Esc；关闭时移除，避免常驻文档级监听。
watch(open, async (value) => {
  if (value) {
    bindOutside()
    // 不自动聚焦菜单项：移动端点击后聚焦可能触发视口滚动，保持焦点在触发按钮即可。
    await nextTick()
    return
  }
  unbindOutside()
})

// 结果被清空后按钮消失，弹层必须同步收起，避免残留浮层。
watch(
  () => props.visible,
  (value) => {
    if (!value) {
      close()
    }
  },
)

onBeforeUnmount(unbindOutside)
</script>

<template>
  <div v-if="visible" ref="root" class="result-dock" @focusout="onFocusOut">
    <button
      ref="trigger"
      type="button"
      class="result-dock__fab"
      :aria-label="label ?? '结果操作'"
      :title="label ?? '结果操作'"
      :aria-expanded="open"
      :aria-controls="menuId"
      @click="toggle"
    >
      <svg
        class="result-dock__icon"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.8"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
        focusable="false"
      >
        <path d="M12 3v10" />
        <path d="m8 9 4 4 4-4" />
        <path d="M4 14v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4" />
      </svg>
    </button>

    <Transition name="result-dock-pop">
      <div
        v-if="open"
        :id="menuId"
        class="result-dock__menu"
        role="group"
        :aria-label="label ?? '结果操作'"
        @click="close(true)"
      >
        <slot />
      </div>
    </Transition>
  </div>
</template>

<style scoped>
/*
 * 右下角圆形悬浮按钮（FAB）+ 操作弹层。
 * 固定在视口右下角，位于 Header 与抽屉之上、模态之下（--cf-z-dock）；
 * 不依赖祖先定位，因此不会被页面容器裁剪。
 */
.result-dock {
  position: fixed;
  right: var(--cf-space-4);
  bottom: calc(var(--cf-space-4) + env(safe-area-inset-bottom, 0px));
  z-index: var(--cf-z-dock);
  display: flex;
  flex-direction: column;
  align-items: flex-end;
}

.result-dock__fab {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 56px;
  height: 56px;
  border: 1px solid var(--cf-primary);
  border-radius: 50%;
  background: var(--cf-primary);
  color: var(--cf-primary-contrast);
  box-shadow: var(--cf-shadow-md);
  cursor: pointer;
  -webkit-tap-highlight-color: transparent;
  transition:
    background-color var(--cf-transition-fast),
    transform var(--cf-transition-fast);
}

.result-dock__fab:hover {
  background: var(--cf-primary-hover);
}

.result-dock__fab:active {
  background: var(--cf-primary-active);
  transform: scale(0.96);
}

.result-dock__fab:focus-visible {
  outline: 2px solid var(--cf-primary);
  outline-offset: 3px;
}

.result-dock__icon {
  width: 26px;
  height: 26px;
}

/* 弹层自按钮上方展开；宽度按内容收缩，并限制在视口内。 */
.result-dock__menu {
  position: absolute;
  right: 0;
  bottom: calc(100% + var(--cf-space-2));
  display: flex;
  flex-direction: column;
  gap: var(--cf-space-3);
  width: max-content;
  min-width: 176px;
  max-width: calc(100vw - 2 * var(--cf-space-4));
  padding: var(--cf-space-3);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-lg);
  background: var(--cf-elevated);
  box-shadow: var(--cf-shadow-lg);
  transform-origin: bottom right;
}

/* 弹层内按钮整行铺满，竖排更易点按。 */
.result-dock__menu :deep(.ui-button) {
  width: 100%;
}

.result-dock-pop-enter-active,
.result-dock-pop-leave-active {
  transition:
    opacity var(--cf-transition-fast),
    transform var(--cf-transition-fast);
}

.result-dock-pop-enter-from,
.result-dock-pop-leave-to {
  opacity: 0;
  transform: translateY(6px) scale(0.98);
}
</style>
