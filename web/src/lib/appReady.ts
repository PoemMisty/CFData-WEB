import { watch } from 'vue'

/** 前端就绪事件名；Android 壳监听它来收起启动遮罩。 */
export const APP_READY_EVENT = 'cfdata:ready'

/**
 * 在连接已建立且配置已加载时标记前端就绪。
 *
 * 同时设置 `document.documentElement.dataset.cfdataReady = 'true'` 并派发一次
 * {@link APP_READY_EVENT}。幂等：只设置/派发一次，即使连接后续断开重连也不重复。
 *
 * 参数使用 getter 而非 Ref：Pinia setup store 会把属性自动解包为普通值，
 * 在 getter 中访问 store 属性仍能保持响应式追踪。
 *
 * @param connected 返回连接状态的只读 getter
 * @param loaded 返回配置是否已加载的只读 getter
 * @returns 停止监听函数（测试/卸载时使用）
 */
export function installAppReadySignal(
  connected: () => boolean,
  loaded: () => boolean,
): () => void {
  // 页面已标记就绪（例如同一文档内重复安装）时不重复派发事件。
  let dispatched = document.documentElement.dataset.cfdataReady === 'true'
  return watch(
    () => connected() && loaded(),
    (ready) => {
      if (!ready || dispatched) {
        return
      }
      dispatched = true
      document.documentElement.dataset.cfdataReady = 'true'
      window.dispatchEvent(new Event(APP_READY_EVENT))
    },
    { immediate: true },
  )
}
