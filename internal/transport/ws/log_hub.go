package ws

import (
	"context"
	"encoding/json"
	"time"
)

// TypeSystemLog 是服务端日志广播事件的消息类型。
//
// 取值与前端 `web/src/lib/ws/protocol.ts` 的 system/ 消息类型一致；日志经全局广播发送，
// 不带请求关联 id。
const TypeSystemLog = "system/log"

// broadcastTimeout 是单次同步广播的总时间预算。
//
// TaskController 与 LogHub 的广播均同步进行；该预算约束整次广播的最坏时长，
// 每个连接的 Send 仍取 min(该 ctx, 连接写超时)，慢客户端会被写超时断开。
const broadcastTimeout = 3 * time.Second

// 日志级别常量，取值与前端 `web/src/lib/ws/protocol.ts` 的 LogEntry.level 一致。
const (
	// LogLevelDebug 表示调试级别日志。
	LogLevelDebug = "debug"
	// LogLevelInfo 表示普通信息级别日志。
	LogLevelInfo = "info"
	// LogLevelWarn 表示警告级别日志。
	LogLevelWarn = "warn"
	// LogLevelError 表示错误级别日志。
	LogLevelError = "error"
)

// LogEntry 是 system/log 事件的 data 负载。
//
// 字段与前端 `web/src/lib/ws/protocol.ts` 的 LogEntry 对齐；时间使用 time.RFC3339Nano，
// 前端 new Date(...) 可直接解析。Scope 为空时省略。
type LogEntry struct {
	// Time 是日志产生时间，格式为 RFC3339Nano。
	Time string `json:"time"`
	// Level 是归一化后的日志级别（debug/info/warn/error）。
	Level string `json:"level"`
	// Scope 是日志归属域（如 task、web），空时省略。
	Scope string `json:"scope,omitempty"`
	// Message 是已脱敏的日志正文。
	Message string `json:"message"`
}

// Broadcaster 是日志总线使用的广播能力抽象。
//
// *Server 的 Broadcast 方法满足该接口；抽象为接口便于测试注入捕获实现，
// 避免日志总线直接依赖具体服务实例。实现必须并发安全。
type Broadcaster interface {
	// Broadcast 向所有活跃连接广播一条信封；ctx 控制广播过程。
	Broadcast(ctx context.Context, env Envelope)
}

// LogHub 是实例级、并发安全的日志广播总线。
//
// 所有状态保存在实例内，无包级可变状态；Broadcaster 为 nil 时 Log 安全
// no-op。clock 仅供测试注入，生产默认 time.Now。Log 可由多个 goroutine
// 并发调用（内部不持有可变状态，线程安全由 Broadcaster 保证）。
//
// 生产者约定：调用方必须传入**已脱敏**的文本（尤其是 message/scope），
// 不得包含令牌、代理 userinfo、绝对路径等敏感信息；本类型不做二次脱敏。
type LogHub struct {
	// broadcaster 是广播目标；nil 表示丢弃日志。
	broadcaster Broadcaster
	// clock 返回当前时间；构造时保证非 nil。
	clock func() time.Time
}

// NewLogHub 创建日志总线。
//
// 参数：
//   - b：广播目标，可为 nil（此时 Log 安全 no-op）；
//   - clock：时间源，仅供测试注入；nil 时使用 time.Now。
//
// 返回的 LogHub 可并发使用。
func NewLogHub(b Broadcaster, clock func() time.Time) *LogHub {
	if clock == nil {
		clock = time.Now
	}
	return &LogHub{broadcaster: b, clock: clock}
}

// Log 构造一条 system/log 广播事件并交给 Broadcaster。
//
// level 会经 normalizeLogLevel 归一（未知级别视为 info）；scope/message 原样
// 写入负载，调用方需保证已脱敏。广播使用带 broadcastTimeout 预算的后台上下文，
// 不受请求取消影响但受总时长约束；h/b 为 nil 时安全 no-op。LogEntry 仅含 string
// 字段，json.Marshal 不会失败，故不保留不可达的错误分支。
func (h *LogHub) Log(level, scope, message string) {
	if h == nil || h.broadcaster == nil {
		return
	}
	entry := LogEntry{
		Time:    h.clock().Format(time.RFC3339Nano),
		Level:   normalizeLogLevel(level),
		Scope:   scope,
		Message: message,
	}
	raw, _ := json.Marshal(entry)
	ctx, cancel := context.WithTimeout(context.Background(), broadcastTimeout)
	defer cancel()
	h.broadcaster.Broadcast(ctx, Envelope{
		V:    ProtocolVersion,
		Type: TypeSystemLog,
		Data: raw,
	})
}

// normalizeLogLevel 把未知或空级别归一为 info，已知级别原样返回。
func normalizeLogLevel(level string) string {
	switch level {
	case LogLevelDebug, LogLevelInfo, LogLevelWarn, LogLevelError:
		return level
	default:
		return LogLevelInfo
	}
}
