/// <reference types="vitest" />
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// CFData v2 前端构建配置。
// 说明：开发代理仅用于本地联调；目标端口与 `cmd/cfdata` 默认 `-addr`
// （127.0.0.1:13335）保持一致。`/ws` 使用 `changeOrigin: false`，保持
// Host（localhost:5173）与浏览器 Origin 同源，避免后端 WebSocket 升级的
// 同源校验返回 403。
export default defineConfig({
  plugins: [vue()],
  base: '/',
  build: {
    // 产物直接输出到 Go 的 embed 目录。
    outDir: '../internal/webui/dist',
    // 保留被跟踪的 dist/.gitkeep，避免清空目录导致 go:embed 失败；
    // 旧 hash 产物改由 scripts/clean-dist.mjs 在 vue-tsc 类型检查通过后清理，
    // 避免类型检查失败时先删掉可回退的旧 dist。
    emptyOutDir: false,
    target: 'es2020',
  },
  server: {
    proxy: {
      // WebSocket 协议 v2 走 /ws；保持原始 Host 以通过同源校验。
      '/ws': {
        target: 'http://127.0.0.1:13335',
        changeOrigin: false,
        ws: true,
      },
      // Web 会话认证走 /auth。
      '/auth': {
        target: 'http://127.0.0.1:13335',
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: 'jsdom',
    // 关闭 globals，测试文件显式从 vitest 导入。
    globals: false,
    include: ['src/**/*.test.ts'],
  },
})
