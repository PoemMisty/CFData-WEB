import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { LogEntry, LogLevel } from '../lib/ws/protocol'
import { useLogsStore, type LogLevelFilter } from '../stores/logs'
import { useOfficialClipboard } from './useOfficialClipboard'

/** 日志徽标语气（与 `UiBadge` 的 tone 取值一致）。 */
export type LogBadgeTone = 'neutral' | 'info' | 'warning' | 'danger'

/** 级别过滤下拉选项。 */
export interface LogLevelOption {
  label: string
  value: LogLevelFilter
}

/** 级别过滤下拉选项；“all” 置顶表示不过滤。 */
export const LOG_LEVEL_OPTIONS: LogLevelOption[] = [
  { label: '全部级别', value: 'all' },
  { label: '调试 debug', value: 'debug' },
  { label: '信息 info', value: 'info' },
  { label: '警告 warn', value: 'warn' },
  { label: '错误 error', value: 'error' },
]

/** 级别到徽标文案的映射。 */
const LEVEL_LABELS: Record<LogLevel, string> = {
  debug: 'debug',
  info: 'info',
  warn: 'warn',
  error: 'error',
}

/** 级别到徽标语气的映射：debug 中性、error 危险。 */
const LEVEL_TONES: Record<LogLevel, LogBadgeTone> = {
  debug: 'neutral',
  info: 'info',
  warn: 'warning',
  error: 'danger',
}

/** 合法过滤级别集合，用于校验 `UiSelect` 回传的字符串。 */
const VALID_LEVELS = new Set<string>(LOG_LEVEL_OPTIONS.map((option) => option.value))

/** 两位补零。 */
function pad2(value: number): string {
  return value < 10 ? `0${value}` : String(value)
}

/**
 * 把日志时间格式化为 `HH:mm:ss`。
 *
 * 解析失败（如后端下发非 ISO 原文）时回退原始字符串，避免展示空白。
 */
export function formatLogTime(raw: string): string {
  const date = new Date(raw)
  if (Number.isNaN(date.getTime())) {
    return raw
  }
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`
}

/** 把单条日志格式化为复制用纯文本：`[time] level scope message`。 */
export function formatLogLine(entry: LogEntry): string {
  const scope = entry.scope || '-'
  return `[${formatLogTime(entry.time)}] ${entry.level} ${scope} ${entry.message}`
}

/**
 * 日志自动滚动：新日志到达且未暂停时滚到底部。
 *
 * `source` 返回当前展示列表；监听“数量 + 末条内容”变化，因此达到缓冲上限后数量
 * 不变、仅末条替换时仍会滚动。暂停保持位置，恢复立即回底；卸载时停止 watch。
 */
export function useLogsAutoScroll(source: () => LogEntry[]) {
  const listRef = ref<HTMLElement | null>(null)
  const paused = ref(false)

  /** 立即把容器滚到底部（容器尚未渲染时安全忽略）。 */
  function scrollToBottom(): void {
    const element = listRef.value
    if (element) {
      element.scrollTop = element.scrollHeight
    }
  }

  /** 等待 DOM 更新后滚到底部。 */
  function scrollAfterRender(): Promise<void> {
    return nextTick().then(scrollToBottom)
  }

  /** 监听签名：数量或末条内容变化即视为“有新日志”。 */
  function signature(): string {
    const list = source()
    const last = list.length > 0 ? list[list.length - 1] : null
    if (!last) {
      return '0'
    }
    return `${list.length}:${last.time}|${last.level}|${last.scope ?? ''}|${last.message}`
  }

  const stopWatch = watch(signature, () => {
    if (!paused.value) {
      void scrollAfterRender()
    }
  })

  onMounted(() => {
    // 进入页面时已有日志则先定位到底部。
    void scrollAfterRender()
  })

  onBeforeUnmount(() => {
    stopWatch()
  })

  /** 暂停/继续自动滚动；恢复时立即回到底部。 */
  function togglePause(): void {
    paused.value = !paused.value
    if (!paused.value) {
      void scrollAfterRender()
    }
  }

  return { listRef, paused, togglePause }
}

/**
 * 日志页组合式逻辑：过滤/计数/复制/清空，复用 `useLogsAutoScroll` 处理滚底。
 *
 * 复制复用 `useOfficialClipboard` 的 toast 语义；日志内容不写入 console。
 */
export function useLogsView() {
  const store = useLogsStore()
  const { copyText } = useOfficialClipboard()
  const { listRef, paused, togglePause } = useLogsAutoScroll(() => store.filtered)

  /** 计数文案：已显示 / 总数 / 缓冲上限。 */
  const shownText = computed(
    () => `已显示 ${store.filtered.length} / 共 ${store.entries.length}（上限 ${store.limit}）`,
  )
  /** 完全没有任何日志。 */
  const isEmpty = computed(() => store.entries.length === 0)
  /** 有日志但当前级别过滤后为空。 */
  const isFilteredEmpty = computed(
    () => store.entries.length > 0 && store.filtered.length === 0,
  )

  /** 切换级别过滤；忽略非法值。 */
  function setLevel(next: string): void {
    if (VALID_LEVELS.has(next)) {
      store.setLevel(next as LogLevelFilter)
    }
  }

  /** 复制当前过滤结果为逐行纯文本；空结果由按钮禁用，不触发。 */
  async function copyFiltered(): Promise<void> {
    if (store.filtered.length === 0) {
      return
    }
    await copyText(store.filtered.map(formatLogLine).join('\n'))
  }

  /** 清空全部日志。 */
  function clear(): void {
    store.clear()
  }

  /** 级别徽标文案。 */
  function levelLabel(level: LogLevel): string {
    return LEVEL_LABELS[level]
  }

  /** 级别徽标语气。 */
  function levelTone(level: LogLevel): LogBadgeTone {
    return LEVEL_TONES[level]
  }

  return {
    store,
    listRef,
    paused,
    levelOptions: LOG_LEVEL_OPTIONS,
    shownText,
    isEmpty,
    isFilteredEmpty,
    setLevel,
    togglePause,
    copyFiltered,
    clear,
    levelLabel,
    levelTone,
    formatTime: formatLogTime,
  }
}
