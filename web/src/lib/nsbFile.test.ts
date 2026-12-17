import { describe, expect, it } from 'vitest'
import { normalizeUploadedText, readNSBUploadFiles } from './nsbFile'

/** 构造文本 File。 */
function textFile(name: string, content: string): File {
  return new File([content], name, { type: 'text/plain' })
}

describe('nsbFile 上传读取', () => {
  it('去 BOM 并把 CRLF/CR 统一为 LF', () => {
    expect(normalizeUploadedText('\uFEFFa\r\nb\rc')).toBe('a\nb\nc')
  })

  it('多文件按顺序用换行拼接并保留原文分隔符', () => {
    return readNSBUploadFiles([
      textFile('a.txt', '\uFEFF1.1.1.1:443\r\n# 注释\r\n'),
      textFile('b.txt', '2.2.2.2，2053\n'),
    ]).then((result) => {
      expect(result.error).toBeNull()
      expect(result.fileName).toBe('a.txt, b.txt')
      expect(result.text).toBe('1.1.1.1:443\n# 注释\n\n2.2.2.2，2053\n')
    })
  })

  it('空文件视为未选，不产生内容与错误', () => {
    return readNSBUploadFiles([textFile('empty.txt', '  \r\n\t')]).then((result) => {
      expect(result).toEqual({ text: '', fileName: '', error: null })
    })
  })

  it('超过 8 MiB 的文件报错并清空内容', () => {
    const big = new File([new Uint8Array(8 * 1024 * 1024 + 1)], 'big.txt')
    return readNSBUploadFiles([big]).then((result) => {
      expect(result.text).toBe('')
      expect(result.fileName).toBe('')
      expect(result.error).toContain('8 MiB')
    })
  })

  it('多文件合计超限时报错', () => {
    const first = new File([new Uint8Array(5 * 1024 * 1024)], 'a.txt')
    const second = new File([new Uint8Array(4 * 1024 * 1024)], 'b.txt')
    return readNSBUploadFiles([first, second]).then((result) => {
      expect(result.error).toContain('合计')
    })
  })
})
