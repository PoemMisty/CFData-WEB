// 构建前清理 Web 嵌入目录中的旧构建产物（由 `npm run build` 在 vue-tsc 通过后调用；
// typecheck 失败不会先删除旧 dist，保留可回退的既有产物）。
//
// 背景：vite.config.ts 为了让被 git 跟踪的 `internal/webui/dist/.gitkeep`
// 不被清空，设置了 `emptyOutDir: false`，导致每次构建产生的新 hash 资源
// 不会被删除，旧文件持续累积并增大 go:embed 体积，还可能被客户端访问到
// 陈旧资源。
//
// 因此这里只删除 Vite 生成的 `assets/` 目录与 `index.html`，保留
// `dist/.gitkeep`（go:embed 依赖目录非空）以及 public 静态文件
// （favicon 等会在构建时由 Vite 重新拷贝覆盖）。仅使用 Node 标准库，跨平台。
import { rm } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const distDir = path.resolve(scriptDir, '../../internal/webui/dist')

const targets = [
  path.join(distDir, 'assets'),
  path.join(distDir, 'index.html'),
]

for (const target of targets) {
  // force + recursive 允许目标不存在时不报错，保证重复构建幂等。
  await rm(target, { recursive: true, force: true })
}
