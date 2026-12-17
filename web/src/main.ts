import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import { useThemeStore } from './stores/theme'
import { useConnectionStore } from './stores/connection'
import { useConfigStore } from './stores/config'
import { useLogsStore } from './stores/logs'
import { useProxyStore } from './stores/proxy'
import { useProxyCountryStore } from './stores/proxyCountry'
import { useTaskStore } from './stores/task'
import { useResultsStore } from './stores/results'
import { useProgressStore } from './stores/progress'
import { useToastStore } from './stores/toast'
import { installSpeedEndedDispatcher } from './composables/useSpeedEnded'
import { WsClient } from './lib/ws/client'
import { bindRealtime } from './lib/ws/bind'
import { installAppReadySignal } from './lib/appReady'
import { installDiagnostics } from './lib/diagnostics'
import './styles/tokens.css'
import './styles/reset.css'
import './styles/base.css'

const app = createApp(App)
const pinia = createPinia()

app.use(pinia)
app.use(router)

// 主题初始化依赖 pinia 已安装；在挂载前解析系统偏好并写入 data-theme。
useThemeStore(pinia).init()

// 创建单一 WsClient 实例并注入各 store：连接由 store 持有，不产生模块级共享状态。
const client = new WsClient()
const connection = useConnectionStore(pinia)
const config = useConfigStore(pinia)
const logs = useLogsStore(pinia)
connection.setClient(client)
config.setClient(client)
useProxyStore(pinia).setClient(client)

// 页面级诊断：捕获 window error / unhandledrejection 并写入日志面板。
installDiagnostics(logs)

// 集中绑定实时事件到各 store；解绑函数当前生命周期与页面一致，无需手动释放。
const task = useTaskStore(pinia)
bindRealtime(client, {
  logs,
  task,
  config,
  proxyCountry: useProxyCountryStore(pinia),
  results: useResultsStore(pinia),
  reallinkProgress: useProgressStore(pinia),
  // 链路复验等实时事件提示统一走 toast；语气由事件处理器给出。
  notify: (message, tone) => {
    useToastStore(pinia).push(tone, message)
  },
})

// 测速结束清空/提示调度必须独立于页面生命周期：安装为全局常驻监听，避免用户
// 在测速结束前切到设置/日志页后丢失清空结果、提示条与 toast。
installSpeedEndedDispatcher(task)

// 连接建立且配置加载后标记前端就绪，供 Android 壳收起启动遮罩（幂等）。
installAppReadySignal(() => connection.connected, () => config.loaded)

// 挂载后建立连接，避免挂载前产生网络副作用；断线由客户端自动重连。
app.mount('#app')
connection.connect()
