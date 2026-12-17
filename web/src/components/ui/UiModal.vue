<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { getFocusableElements } from '../../lib/focus'
import { lockScroll } from '../../lib/scrollLock'
import { registerOverlay } from '../../lib/overlay'

const props = withDefaults(
  defineProps<{
    open: boolean
    title?: string
    closeOnMask?: boolean
    /** 面板宽度：md 为标准对话框，lg 用于内容较多的表单/结果操作。 */
    size?: 'md' | 'lg'
  }>(),
  {
    title: '',
    closeOnMask: true,
    size: 'md',
  },
)

const emit = defineEmits<{ (event: 'close'): void }>()

const panel = ref<HTMLElement | null>(null)
let previouslyFocused: HTMLElement | null = null
/** 共享滚动锁的释放函数；与抽屉共用计数，互不覆盖。 */
let releaseScrollLock: (() => void) | null = null
/** 覆盖层注销函数；null 表示未注册到键盘协调栈。 */
let unregisterOverlay: (() => void) | null = null

/** 请求关闭（父组件通过 open 控制实际渲染）。 */
function requestClose(): void {
  emit('close')
}

/**
 * 焦点圈闭：把 Tab/Shift+Tab 限制在面板内。
 *
 * 无可用可聚焦元素时把焦点还给面板本身；从面板或外部进入时按方向落到首/尾元素。
 */
function trapFocus(event: KeyboardEvent): void {
  const root = panel.value
  if (!root) {
    return
  }
  const focusable = getFocusableElements(root)
  if (focusable.length === 0) {
    event.preventDefault()
    root.focus({ preventScroll: true })
    return
  }

  const first = focusable[0]
  const last = focusable[focusable.length - 1]
  const active = document.activeElement

  if (event.shiftKey) {
    if (active === first || active === root || !root.contains(active)) {
      event.preventDefault()
      last.focus()
    }
    return
  }
  if (active === last || active === root || !root.contains(active)) {
    event.preventDefault()
    first.focus()
  }
}

/** 遮罩点击关闭（可配置）。 */
function handleMask(): void {
  if (props.closeOnMask) {
    requestClose()
  }
}

/** 若原触发元素仍在文档中则归还焦点，并清空引用。 */
function restorePreviousFocus(): void {
  if (previouslyFocused?.isConnected) {
    previouslyFocused.focus({ preventScroll: true })
  }
  previouslyFocused = null
}

/**
 * 打开时锁定滚动、注册覆盖层键盘、转移焦点；关闭时恢复。
 *
 * 焦点转移使用 `preventScroll`：移动端聚焦弹窗面板时若触发浏览器滚动/地址栏收放，
 * 会引起视口尺寸变化与多次重排，表现为打开弹窗时“闪屏”。阻止滚动即可规避。
 */
async function syncOpen(open: boolean): Promise<void> {
  if (open) {
    previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null
    unregisterOverlay = registerOverlay({
      onEscape: () => requestClose(),
      onTab: (event) => trapFocus(event),
    })
    releaseScrollLock = lockScroll()
    await nextTick()
    panel.value?.focus({ preventScroll: true })
    return
  }

  unregisterOverlay?.()
  unregisterOverlay = null
  releaseScrollLock?.()
  releaseScrollLock = null
  restorePreviousFocus()
}

watch(() => props.open, syncOpen, { immediate: true })

onBeforeUnmount(() => {
  unregisterOverlay?.()
  unregisterOverlay = null
  releaseScrollLock?.()
  releaseScrollLock = null
  restorePreviousFocus()
})
</script>

<template>
  <Teleport to="body">
    <Transition name="ui-modal">
      <div v-if="open" class="ui-modal" @click.self="handleMask">
        <div
          ref="panel"
          class="ui-modal__panel"
          :class="`ui-modal__panel--${size}`"
          role="dialog"
          aria-modal="true"
          :aria-label="title || undefined"
          tabindex="-1"
        >
          <header class="ui-modal__header">
            <slot name="header">
              <h2 v-if="title" class="ui-modal__title">{{ title }}</h2>
            </slot>
            <button type="button" class="ui-modal__close" aria-label="关闭" @click="requestClose">
              <span aria-hidden="true">×</span>
            </button>
          </header>
          <div class="ui-modal__body">
            <slot />
          </div>
          <footer v-if="$slots.footer" class="ui-modal__footer">
            <slot name="footer" />
          </footer>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.ui-modal {
  position: fixed;
  inset: 0;
  z-index: var(--cf-z-modal);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: var(--cf-space-4);
  background: var(--cf-overlay);
  backdrop-filter: blur(2px);
}

.ui-modal__panel {
  display: flex;
  flex-direction: column;
  width: min(520px, 100%);
  max-height: min(85vh, 720px);
  /* 移动端动态视口：用 dvh 避免地址栏收放导致弹窗高度反复跳变。 */
  max-height: min(85dvh, 720px);
  background: var(--cf-elevated);
  border: 1px solid var(--cf-border);
  border-radius: var(--cf-radius-lg);
  box-shadow: var(--cf-shadow-lg);
  overflow: hidden;
}

.ui-modal__panel--lg {
  width: min(880px, 100%);
}

.ui-modal__panel:focus {
  outline: none;
}

.ui-modal__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--cf-space-4);
  padding: var(--cf-space-4) var(--cf-space-5);
  border-bottom: 1px solid var(--cf-border);
}

.ui-modal__title {
  font-size: var(--cf-text-lg);
}

.ui-modal__close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 32px;
  height: 32px;
  border-radius: var(--cf-radius-sm);
  font-size: 22px;
  line-height: 1;
  color: var(--cf-text-muted);
  transition: background-color var(--cf-transition-fast);
}

.ui-modal__close:hover {
  background: var(--cf-surface-alt);
  color: var(--cf-text);
}

.ui-modal__body {
  padding: var(--cf-space-5);
  overflow-y: auto;
  /* 阻止滚动链传递到背后的页面，避免移动端弹窗内滚动带动页面跳动。 */
  overscroll-behavior: contain;
}

.ui-modal__footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: var(--cf-space-3);
  padding: var(--cf-space-4) var(--cf-space-5);
  border-top: 1px solid var(--cf-border);
}

.ui-modal-enter-active,
.ui-modal-leave-active {
  transition: opacity var(--cf-transition-base);
}

.ui-modal-enter-active .ui-modal__panel,
.ui-modal-leave-active .ui-modal__panel {
  transition: transform var(--cf-transition-base);
}

.ui-modal-enter-from,
.ui-modal-leave-to {
  opacity: 0;
}

.ui-modal-enter-from .ui-modal__panel,
.ui-modal-leave-to .ui-modal__panel {
  transform: translateY(8px) scale(0.98);
}

/*
 * 移动端竖屏：改为底部抽屉式全宽呈现。
 *
 * 全屏面板的淡入与缩放容易被感知为“闪屏”，因此移动端直接以最终布局出现：
 * 关闭磨砂叠层、取消开合过渡，并把 enter-from 的透明度/位移复位；使用 dvh
 * 避免地址栏收放导致弹窗高度反复跳变。
 */
@media (max-width: 560px) {
  .ui-modal {
    align-items: flex-end;
    padding: 0;
    backdrop-filter: none;
  }

  .ui-modal__panel,
  .ui-modal__panel--lg {
    width: 100%;
    max-width: none;
    max-height: calc(100vh - env(safe-area-inset-top, 0px) - var(--cf-space-4));
    max-height: calc(100dvh - env(safe-area-inset-top, 0px) - var(--cf-space-4));
    border-bottom: 0;
    border-radius: var(--cf-radius-lg) var(--cf-radius-lg) 0 0;
  }

  .ui-modal__footer {
    padding-bottom: calc(var(--cf-space-4) + env(safe-area-inset-bottom, 0px));
  }

  .ui-modal-enter-active,
  .ui-modal-leave-active {
    transition: none;
  }

  .ui-modal-enter-active .ui-modal__panel,
  .ui-modal-leave-active .ui-modal__panel {
    transition: none;
  }

  .ui-modal-enter-from,
  .ui-modal-leave-to {
    opacity: 1;
  }

  .ui-modal-enter-from .ui-modal__panel,
  .ui-modal-leave-to .ui-modal__panel {
    transform: none;
  }
}
</style>
