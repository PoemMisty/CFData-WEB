import { useToast } from './useToast'

/** 官方页复制动作。 */
export interface OfficialClipboardApi {
  copyText: (text: string) => Promise<void>
}

/**
 * 复制文本到剪贴板。
 *
 * 剪贴板不可用或写入失败时仅 toast，不向控制台输出，避免敏感内容/错误噪声。
 */
export function useOfficialClipboard(): OfficialClipboardApi {
  const toast = useToast()

  async function copyText(text: string): Promise<void> {
    try {
      if (!navigator.clipboard) {
        throw new Error('剪贴板不可用')
      }
      await navigator.clipboard.writeText(text)
      toast.success('已复制')
    } catch {
      toast.error('复制失败')
    }
  }

  return { copyText }
}
