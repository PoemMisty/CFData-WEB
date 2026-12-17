/*
 * 浏览器下载通用工具。
 *
 * 提供两条共用路径：
 * - `triggerBlobDownload`：由前端内存内容生成 Blob 下载（结果 CSV 等）；
 * - `triggerUrlDownload`：让浏览器原生下载同源 URL（服务端调试日志），可携带会话
 *   Cookie、支持 Range/流式，避免把大文件读入前端内存。
 */

/** 触发下载失败时仅需 error 提示能力，避免 lib 反向依赖 composables。 */
export interface DownloadToast {
  error: (message: string) => unknown
}

/**
 * 触发 Blob 下载；失败时 toast 并返回 false。
 *
 * 延迟清理锚点与 ObjectURL，避免在浏览器开始下载前移除导致下载被取消。
 * 该行为与原先 `useLastResult` 内部的 `triggerDownload` 保持一致，仅为复用抽出。
 */
export function triggerBlobDownload(blob: Blob, filename: string, toast: DownloadToast): boolean {
  try {
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.rel = 'noopener'
    link.style.display = 'none'
    document.body.appendChild(link)
    link.click()
    setTimeout(() => {
      link.remove()
      URL.revokeObjectURL(url)
    }, 0)
    return true
  } catch {
    toast.error('下载失败')
    return false
  }
}

/**
 * 触发同源 URL 的原生下载。
 *
 * 创建带 `download` 的隐藏锚点并点击，随后异步移除；同源请求会自动携带会话
 * Cookie，因此受认证的端点无需额外拼接凭据。文件名由调用方给出（通常含本地
 * 时间戳），浏览器不支持 `download` 属性时可能回退为服务端响应头文件名。
 */
export function triggerUrlDownload(url: string, filename: string): void {
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.rel = 'noopener'
  link.style.display = 'none'
  document.body.appendChild(link)
  link.click()
  setTimeout(() => {
    link.remove()
  }, 0)
}
