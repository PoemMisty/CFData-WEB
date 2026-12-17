/**
 * E2E 最小 Node 类型声明（全局 `Buffer`、`process.env` 与 `node:fs/promises`）。
 *
 * 项目未引入 `@types/node`：其全局 NodeJS 定时器声明会与 `src` 的 DOM
 * `setTimeout`（返回 number）冲突，令 vue-tsc 产生误报。E2E 仅在
 * `results.spec.ts` 使用 `readFile` 读取下载文件，并在 `setInputFiles` / 超限文件
 * 用例中构造 Buffer；Playwright 的公开类型也以全局 `Buffer` 表示文件内容；
 * `playwright.config.ts` 只读取 `process.env.E2E_PORT`。这里按实际调用精确声明
 * 所需成员，避免 `any`/`@ts-ignore`，也不向 `src` 泄漏 Node 全局类型。
 */
interface Buffer extends Uint8Array {
  /** 按指定编码解码为字符串（E2E 当前仅使用 utf8）。 */
  toString(encoding?: string): string
}

/** Node Buffer 构造器最小子集（运行时由 Playwright 的 Node 环境提供）。 */
declare const Buffer: {
  /** 从字符串按 UTF-8 创建 Buffer。 */
  from(input: string, encoding?: 'utf8'): Buffer
  /** 分配指定字节数并以 fill 填充（用于构造超限文件）。 */
  alloc(size: number, fill?: number): Buffer
}

declare module 'node:fs/promises' {
  /** 以 UTF-8 读取本地文件内容。 */
  export function readFile(path: string, encoding: 'utf8'): Promise<string>
}

/** Node 进程对象最小子集：仅声明 `playwright.config.ts` 实际读取的环境变量。 */
declare const process: {
  env: {
    /** 可选 E2E 端口覆盖值；非法/缺失时由配置回退默认 4173。 */
    E2E_PORT?: string
  }
}
