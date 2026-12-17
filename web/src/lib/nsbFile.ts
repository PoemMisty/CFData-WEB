/*
 * 非标浏览器文件读取纯逻辑。
 *
 * 浏览器选中的文件内容会随本次 `nsb.mixed` 上送，不写入已保存配置。这里负责
 * 大小限制、BOM/换行规范化与多文件拼接，便于在 jsdom 中直接单测；格式识别与
 * 去重仍由后端完成。
 */

/** 单个非标上传文件大小上限，与后端 `nsbInputMaxBytes`（8 MiB）保持一致。 */
export const NSB_UPLOAD_MAX_BYTES = 8 * 1024 * 1024

/** 浏览器文件读取结果。 */
export interface NSBUploadResult {
  /** 规范化并拼接后的文本；全部为空文件时为空串。 */
  text: string
  /** 用于展示的文件名（逗号分隔）；无有效内容时为空串。 */
  fileName: string
  /** 读取或大小校验失败时的错误文案；成功为 null。 */
  error: string | null
}

/**
 * 规范化上传文本：去除行首 UTF-8 BOM，并把 CRLF/CR 统一为 LF。
 *
 * 只处理换行与 BOM，不 trim、不去注释、不剥离行内 `#`（后端负责逐行清洗）。
 */
export function normalizeUploadedText(text: string): string {
  return text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
}

/**
 * 读取并合并浏览器选中的文件。
 *
 * 规则：任一文件超过 8 MiB、或合计超过 8 MiB 时返回错误并清空内容；空文件（仅
 * 空白）视为未选、不参与拼接；多个文件按选择顺序用换行连接。读取失败时返回错误。
 * 该函数不修改入参，异步并发安全（每个调用独立局部变量）。
 */
export async function readNSBUploadFiles(files: readonly File[]): Promise<NSBUploadResult> {
  const names: string[] = []
  const parts: string[] = []
  let total = 0
  for (const file of files) {
    if (file.size > NSB_UPLOAD_MAX_BYTES) {
      return { text: '', fileName: '', error: `文件 ${file.name} 超过 8 MiB 上限` }
    }
    total += file.size
    if (total > NSB_UPLOAD_MAX_BYTES) {
      return { text: '', fileName: '', error: '所选文件合计超过 8 MiB 上限' }
    }
    let raw: string
    try {
      raw = await readFileText(file)
    } catch {
      return { text: '', fileName: '', error: `读取文件 ${file.name} 失败` }
    }
    const text = normalizeUploadedText(raw)
    if (text.trim() === '') {
      continue
    }
    parts.push(text)
    names.push(file.name)
  }
  return { text: parts.join('\n'), fileName: names.join(', '), error: null }
}

/** 读取单个 File 文本；优先 Blob.text()，缺失时回退 FileReader。 */
function readFileText(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text()
  }
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result ?? ''))
    reader.onerror = () => reject(reader.error ?? new Error('读取文件失败'))
    reader.readAsText(file)
  })
}
