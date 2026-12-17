package debuglog

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// 调试日志的固定文件名与轮转阈值（对齐 v1）。
const (
	// FileName 是调试日志文件名。
	FileName = "cfdata-debug.log"
	// MaxBytes 是触发轮转的文件大小阈值（50MB）。
	MaxBytes int64 = 50 * 1024 * 1024
	// KeepBytes 是轮转后保留的文件尾部大小（约 25MB）。
	KeepBytes int64 = 25 * 1024 * 1024
)

// 日志级别分类常量。
const (
	// LevelError 表示仅错误类日志。
	LevelError = "error"
	// LevelAll 表示全部日志。
	LevelAll = "all"
)

// Normalize 把 `runtime.debug` 的原始取值规范化为启用状态与级别。
//
// 兼容 v1 语义：原始值空串与 1/true/yes/y/on 启用并映射为 error；0/false/no/n/off
// 关闭；error/err/program 启用 error；all/full/全部 启用 all；其它非空值按启用 error
// 处理（与 v1 setDebugFlag 一致）。注意：空串按 v1 视为启用 error；但经 config 加载
// 的 schema2 空值已在 normalizeDebugValue 中归一化为 "false"（关闭），不会走到这里。
// 返回的 level 在关闭时仍为 error，便于调用方统一处理。
func Normalize(value string) (enabled bool, level string) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "1", "true", "yes", "y", "on":
		return true, LevelError
	case "0", "false", "no", "n", "off":
		return false, LevelError
	case "error", "err", "program":
		return true, LevelError
	case "all", "full", "全部":
		return true, LevelAll
	default:
		return true, LevelError
	}
}

// Logger 是按级别过滤的调试日志写入器。
//
// 零值不可用；请用 New 构造。path 在构造后只读，其余状态由 mu 保护。
type Logger struct {
	// mu 串行化轮转与追加，避免并发写入交错或重复截断。
	mu sync.Mutex
	// path 是日志文件路径，构造后只读。
	path string
	// enabled 表示是否启用调试日志。
	enabled bool
	// level 是配置级别（error/all）。
	level string
}

// New 构造调试日志写入器。
//
// 参数：
//   - value：`runtime.debug` 原始取值，经 Normalize 解析；
//   - path：日志文件路径；空字符串表示使用 DefaultPath（运行基准目录）。
//
// 关闭时返回的 Logger 仍可安全调用，但不会创建或写入文件。启用时会立即创建
// 日志文件（追加模式、0644），即使 error 级尚无匹配日志，也保证路径存在便于
// 用户定位；创建失败只向 stderr 打印固定提示，不阻断启动。
func New(value, path string) *Logger {
	enabled, level := Normalize(value)
	if path == "" {
		path = DefaultPath()
	}
	logger := &Logger{path: path, enabled: enabled, level: level}
	if enabled {
		logger.touch()
	}
	return logger
}

// touch 确保日志文件存在（不存在则以追加模式创建后立即关闭）。
//
// 仅用于启用时让用户能立刻找到日志文件；不写入内容、不触发轮转。失败只向
// stderr 打印固定提示（不 panic），便于后续写入时再报告具体错误。持有 l.mu
// 以与 append 的轮转/追加串行。
func (l *Logger) touch() {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[debug] 创建调试日志失败: %v\n", err)
		return
	}
	_ = f.Close()
}

// DefaultPath 返回默认调试日志路径。
//
// 默认日志位于运行基准目录（见 internal/runtimepath）：非 Android 为可执行文件
// 所在目录，Android 为进程 cwd（filesDir），取不到时回退当前目录/"."。该路径用于
// 本地写文件，并经 WS config/init、config/data 的 debugLogPath 下发供设置页展示
// （非敏感运行信息，不含凭据）。
func DefaultPath() string {
	return runtimepath.Path(runtimepath.DebugLogFilename)
}

// Active 报告调试日志是否启用。
func (l *Logger) Active() bool {
	return l != nil && l.enabled
}

// Path 返回日志文件路径；l 为 nil 时返回空串。
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Enabled 判断给定级别是否应写入。
//
// level 为 "error" 或 "all"；配置为 all 时两者都写，配置为 error 时只写 error。
// 关闭时恒为 false。未识别的 level 按 error 处理（保守）。
func (l *Logger) Enabled(level string) bool {
	if !l.Active() {
		return false
	}
	if normalizeLevel(l.level) == LevelAll {
		return true
	}
	return normalizeLevel(level) == LevelError
}

// Log 写入一条调试日志。
//
// level 为调用方声明的级别（error/all），source 为来源标签，detail 为文本；空文本
// 或 "<nil>" 会被忽略（与 v1 一致）。写入失败不返回错误，仅向 stderr 打印一条固定
// 提示，避免日志系统本身影响业务。
func (l *Logger) Log(level, source, detail string) {
	if !l.Enabled(level) {
		return
	}
	text := strings.TrimSpace(detail)
	if text == "" || text == "<nil>" {
		return
	}
	l.append(fmt.Sprintf("[debug] %s level=%s source=%s detail=%s",
		time.Now().Format(time.RFC3339Nano), normalizeLevel(level), source, text))
}

// Logf 以格式化方式写入一条调试日志，语义同 Log。
func (l *Logger) Logf(level, source, format string, args ...any) {
	l.Log(level, source, fmt.Sprintf(format, args...))
}

// LogText 按关键字自动分类后写入一条日志，语义同 Log。
//
// 供“只有纯文本、没有显式级别”的既有日志回调接入：包含错误/警告关键字记为 error，
// 其余记为 all，从而让 error 级别只保留问题日志。
func (l *Logger) LogText(source, text string) {
	l.Log(classify(text), source, text)
}

// Writer 返回可接入 log.SetOutput/io.MultiWriter 的写入器。
//
// 写入的文本会按关键字分类为 error 或 all 后再过滤：包含“失败/错误/error/panic/
// 告警/warn/failed/failure”的记为 error，其余记为 all。返回的写入器始终报告写入
// 成功（即使因级别过滤被丢弃），避免 log 包重复报错。
func (l *Logger) Writer() io.Writer {
	return &writer{logger: l}
}

// append 执行轮转并追加一行，是唯一的落盘点。
//
// 失败只打印固定提示（不含路径以外的敏感信息），不 panic、不回传错误。
func (l *Logger) append(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rotate(l.path)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[debug] 写入调试日志失败: %v\n", err)
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}

// writer 把 io.Writer 写入的字节按关键字分类后交给 Logger。
type writer struct {
	// logger 是目标写入器；构造时保证非 nil。
	logger *Logger
}

// Write 实现 io.Writer；空写入直接返回，文本按分类过滤后写入调试日志。
func (w *writer) Write(p []byte) (int, error) {
	text := strings.TrimSpace(string(p))
	if text != "" && w.logger != nil {
		w.logger.Log(classify(text), "log", text)
	}
	return len(p), nil
}

// rotate 在文件超过 MaxBytes 时截断保留最近 KeepBytes。
//
// 调用方必须持有 l.mu。读取/截断失败时静默保留原文件，避免影响后续写入。
func rotate(path string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= MaxBytes {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(-KeepBytes, io.SeekEnd); err != nil {
		return
	}
	buf, err := io.ReadAll(f)
	if err != nil {
		return
	}
	marker := fmt.Sprintf("[debug] %s level=error source=debug_log detail=日志超过 50MB，已截断保留最近 25MB\n",
		time.Now().Format(time.RFC3339Nano))
	_ = os.WriteFile(path, append([]byte(marker), buf...), 0o644)
}

// normalizeLevel 把级别取值归一化为 error/all；未知值按 error。
func normalizeLevel(level string) string {
	if strings.ToLower(strings.TrimSpace(level)) == LevelAll {
		return LevelAll
	}
	return LevelError
}

// classify 依据文本关键字把日志分类为 error 或 all。
//
// 关键字覆盖中英文常见错误/警告表述；命中任一即视为 error。该分类仅用于文件级别
// 过滤，不改变原日志内容或输出目标。
func classify(text string) string {
	lower := strings.ToLower(text)
	for _, keyword := range []string{"失败", "错误", "告警", "error", "panic", "warn", "failed", "failure"} {
		if strings.Contains(lower, keyword) {
			return LevelError
		}
	}
	return LevelAll
}
