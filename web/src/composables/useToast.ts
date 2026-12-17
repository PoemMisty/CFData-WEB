import { useToastStore, type ToastTone } from '../stores/toast'

/** useToast 暴露的提示方法集合。 */
export interface ToastApi {
  success: (message: string, duration?: number) => number
  error: (message: string, duration?: number) => number
  info: (message: string, duration?: number) => number
  dismiss: (id: number) => void
  clear: () => void
}

/**
 * 获取提示操作句柄。
 *
 * 组合式函数封装 store，组件无需直接依赖 store 细节。
 */
export function useToast(): ToastApi {
  const store = useToastStore()

  function push(tone: ToastTone, message: string, duration?: number): number {
    return store.push(tone, message, duration)
  }

  return {
    success: (message, duration) => push('success', message, duration),
    error: (message, duration) => push('error', message, duration),
    info: (message, duration) => push('info', message, duration),
    dismiss: (id) => store.dismiss(id),
    clear: () => store.clear(),
  }
}
