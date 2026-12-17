package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// task/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeTaskStop 是客户端请求停止当前任务的上行消息。
	TypeTaskStop = "task/stop"
	// TypeTaskQuery 是客户端查询当前任务快照的上行消息。
	TypeTaskQuery = "task/query"
	// TypeTaskSnapshot 是任务快照下行事件，负载为 {snapshot}。
	TypeTaskSnapshot = "task/snapshot"
	// TypeTaskEnded 是任务结束下行事件，负载为 taskEndedPayload。
	TypeTaskEnded = "task/ended"
	// TypeTaskBackground 是后台任务下行事件；v2 接入层有意不启用后台任务、不主动
	// 下发（协议类型保留，前端类型见 `web/src/lib/ws/protocol.ts`）。
	TypeTaskBackground = "task/background"
)

// taskStopPayload 是 task/stop 的可选 data 负载。
type taskStopPayload struct {
	// Silent 为 true 时静默取消（不修改快照、不输出停止日志）。
	Silent bool `json:"silent"`
}

// taskSnapshotPayload 是 task/snapshot 的 data 负载。
type taskSnapshotPayload struct {
	// Snapshot 是任务进度快照深拷贝。
	Snapshot task.Snapshot `json:"snapshot"`
}

// taskEndedPayload 是 task/ended 的 data 负载。
type taskEndedPayload struct {
	// Outcome 是结束原因：complete/stopped/panic。
	Outcome string `json:"outcome"`
	// Snapshot 是任务结束时的最终快照。
	Snapshot task.Snapshot `json:"snapshot"`
	// RateLimited 从最终快照回填，表示测速是否因连续 429 提前停止；为 false 时省略。
	RateLimited bool `json:"rateLimited,omitempty"`
	// Error 仅在 panic 且存在错误值时携带；其余情况省略。
	Error string `json:"error,omitempty"`
}

// RegisterTaskHandlers 注册 task/ 命名空间的请求处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：全局任务控制器，必须非 nil；
//   - logf：可选日志回调（格式同 fmt.Printf）；nil 时静默。
//
// 注册 task/stop、task/query 两个请求处理器；task/snapshot、task/ended 由控制器
// 作为空 id 广播下发。任一类型重复注册或参数非法时返回错误，此时已注册的处理器
// **不会回滚**（非原子注册）。调用方应在服务启动前一次性注册，任一失败即终止
// 装配；运行期不依赖部分注册状态。
func RegisterTaskHandlers(reg *Registry, ctrl *TaskController, logf func(string, ...any)) error {
	if reg == nil {
		return errors.New("任务处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return errors.New("任务控制器不能为 nil")
	}
	// 统一为可调用日志函数，避免处理器内部反复判空。
	if logf == nil {
		logf = func(string, ...any) {}
	}

	handlers := []struct {
		typ     string
		handler Handler
	}{
		{TypeTaskStop, func(ctx context.Context, c *Client, env Envelope) error {
			return handleTaskStop(ctx, c, env, ctrl, logf)
		}},
		{TypeTaskQuery, func(ctx context.Context, c *Client, env Envelope) error {
			return handleTaskQuery(ctx, c, env, ctrl, logf)
		}},
	}
	for _, h := range handlers {
		if err := reg.Register(h.typ, h.handler); err != nil {
			return fmt.Errorf("注册 %s 处理器失败: %w", h.typ, err)
		}
	}
	return nil
}

// handleTaskQuery 查询当前任务快照并回 task/snapshot。
//
// 有运行中任务时回显请求 id 并下发 {snapshot}；无运行任务时**不发送任何下行**。
// 构造负载失败（如参数不可序列化）或发送失败均只写脱敏日志，不返回错误，避免
// Server 把内部细节经 system/error 回写客户端。
func handleTaskQuery(ctx context.Context, c *Client, env Envelope, ctrl *TaskController, logf func(string, ...any)) error {
	snapshot, ok := ctrl.Snapshot()
	if !ok {
		return nil
	}
	out, err := NewEnvelope(TypeTaskSnapshot, env.ID, taskSnapshotPayload{Snapshot: snapshot})
	if err != nil {
		logTaskError(logf, TypeTaskQuery, env.ID, err)
		return nil
	}
	sendEnvelopeLogged(ctx, c, out, logf)
	return nil
}

// handleTaskStop 停止当前任务。
//
// data 为缺失/null/{} 时视为 silent=false。负载非法（坏 JSON 或 silent 非 bool）
// 时记录脱敏日志，但仍按 silent=false 执行停止——停止意图明确，不因负载问题
// 丢弃请求，也不向客户端回错误。该处理器 fire-and-forget，不发送逐请求回执。
func handleTaskStop(ctx context.Context, c *Client, env Envelope, ctrl *TaskController, logf func(string, ...any)) error {
	silent, err := decodeTaskStop(env.Data)
	if err != nil {
		logTaskError(logf, TypeTaskStop, env.ID, err)
		silent = false
	}
	ctrl.Stop(silent)
	return nil
}

// decodeTaskStop 解析 task/stop 的可选负载。
//
// 缺失或 JSON null 返回 (false, nil)；其余情况反序列化为 taskStopPayload，silent
// 非 bool 或负载非对象时返回错误，供调用方记录日志后按 silent=false 继续。
func decodeTaskStop(raw json.RawMessage) (bool, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false, nil
	}
	var payload taskStopPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return false, fmt.Errorf("解析 task/stop 负载失败: %w", err)
	}
	return payload.Silent, nil
}

// logTaskError 记录任务处理器的内部失败细节。
//
// 仅用于日志：对 id 与错误文本统一转义换行并截断，防止日志注入；错误文本不会
// 下发给客户端。typ 由调用方传入内部常量，不含用户输入。logf 为 nil 时直接返回，
// 与 sendEnvelopeLogged 的静默语义保持一致。
func logTaskError(logf func(string, ...any), typ, id string, err error) {
	if logf == nil {
		return
	}
	logf("WS %s 失败 id=%s: %s", typ, sanitizeLogField(id), sanitizeLogField(err.Error()))
}
