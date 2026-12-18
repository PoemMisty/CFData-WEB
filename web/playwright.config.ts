import { defineConfig, devices } from '@playwright/test'

/**
 * E2E 端口；默认 4173，可用 `E2E_PORT` 覆盖以支持并行/多 agent 隔离。
 *
 * 仅接受合法十进制端口（1..65535，且不含前导零，如 `007` 会被拒）；空字符串或
 * 非法值（如 `notaport`、0、越界、带符号/小数、前导零）统一回退 4173，避免把非法值
 * 拼进 `baseURL` 与 preview 的 `--port`。
 * 前导零必须排除：`007` 会被预览服务归一为 7，而 7 属 Chromium unsafe port，
 * `page.goto` 将报 `ERR_UNSAFE_PORT`，导致 E2E 失败而非回退。
 */
const raw = process.env.E2E_PORT
const port = raw != null && /^[1-9]\d*$/.test(raw) && Number(raw) < 65536 ? raw : '4173'

/** E2E 服务的基地址；与 webServer 的监听端口保持同源。 */
const baseURL = `http://127.0.0.1:${port}`

/**
 * Playwright E2E 配置。
 *
 * webServer 每次先构建再以 vite preview 提供 dist（embed 输出目录），
 * 不复用已存在的服务（`reuseExistingServer: false` 且 `--strictPort`），
 * 避免旧产物/旧进程导致 E2E flake；端口被占用时直接失败而非静默复用。
 * 多评审/多 agent 并行时用 `E2E_PORT=<不同端口>` 隔离。
 * 浏览器复用本机已安装的 Chromium；若缺失执行
 * `npx playwright install chromium`。
 */
export default defineConfig({
  testDir: './e2e',
  timeout: 40_000,
  fullyParallel: true,
  reporter: 'list',
  use: {
    baseURL,
    trace: 'off',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: `npm run build && npx vite preview --host 127.0.0.1 --port ${port} --strictPort`,
    url: baseURL,
    reuseExistingServer: false,
    // 4 核高并发（如并行 vitest/typecheck，loadavg≈9–11）下 vite build + preview 启动
    // 可能超过 240s 上限；按极端并发负载留足 360s 余量，避免误报配置超时。
    timeout: 360_000,
  },
})
