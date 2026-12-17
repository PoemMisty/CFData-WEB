package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/PoemMisty/CFData-WEB/internal/cache"
	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// cache/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeCacheClear 是客户端清理本地缓存的上行请求，无业务负载。
	TypeCacheClear = "cache/clear"
	// TypeCacheClearResult 是 cache/clear 的下行回执，负载为 CacheClearResult。
	TypeCacheClearResult = "cache/clear_result"
)

// cacheTaskReporter 是清理缓存前判断是否有任务运行的最小接口。
//
// TaskController 满足该接口；抽成接口便于测试注入固定运行态，避免构造完整控制器。
type cacheTaskReporter interface {
	// AnyRunning 报告当前是否有任务在运行（含其他连接）。
	AnyRunning() bool
}

// RegisterCacheHandlers 注册 cache/ 命名空间的处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - tasks：任务运行态来源，用于在任务运行时拒绝清理；为 nil 时视为无任务运行；
//   - logf：可选日志回调（格式同 fmt.Printf）；nil 时静默。
//
// 仅注册 cache/clear；结果通过同 id 的 cache/clear_result 下发。该能力与
// config/reset（重置配置）相互独立：清理只删除运行基准目录下的缓存文件，不修改配置。
// 类型重复注册或注册表为 nil 时返回错误。
func RegisterCacheHandlers(reg *Registry, tasks cacheTaskReporter, logf func(string, ...any)) error {
	if reg == nil {
		return errors.New("cache 处理器注册表不能为 nil")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	handler := func(ctx context.Context, c *Client, env Envelope) error {
		return handleCacheClear(ctx, c, env, tasks, logf)
	}
	if err := reg.Register(TypeCacheClear, handler); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeCacheClear, err)
	}
	return nil
}

// handleCacheClear 清理本地缓存并回 cache/clear_result。
//
// 有任务运行时直接回拒绝结果（不删除任何文件），与 v1 行为一致；否则调用
// cache.Clear 清理运行基准目录缓存。删除失败细节只进入 Failed 字段（文件名 + 错误），
// 不额外写日志，也不把内部路径回写到 system/error。
//
// 竞态说明：AnyRunning() 判断与 cache.Clear 删除之间没有互斥（与 v1 同窗口）。
// 若恰在此窗口内有任务启动，可能删到刚被任务打开的缓存文件；后果仅是该任务下次
// 需要重新下载/重建这些缓存，不会破坏配置或结果。此处故意不加锁，避免为极窄窗口
// 引入跨组件锁耦合。
func handleCacheClear(
	ctx context.Context,
	c *Client,
	env Envelope,
	tasks cacheTaskReporter,
	logf func(string, ...any),
) error {
	var result model.CacheClearResult
	if tasks != nil && tasks.AnyRunning() {
		result = cache.RejectedByRunningTask()
	} else {
		result = cache.Clear("")
	}
	sendCacheClearResult(ctx, c, env.ID, result, logf)
	return nil
}

// sendCacheClearResult 下发 cache/clear_result 回执并回显请求 id。
//
// CacheClearResult 仅含 bool/string/[]string，序列化不会失败，故忽略错误。
// 发送失败由 sendEnvelopeLogged 记录并吞掉，调用方无需处理。
func sendCacheClearResult(
	ctx context.Context,
	c *Client,
	id string,
	result model.CacheClearResult,
	logf func(string, ...any),
) {
	raw, _ := json.Marshal(result)
	sendEnvelopeLogged(ctx, c, Envelope{V: ProtocolVersion, Type: TypeCacheClearResult, ID: id, Data: raw}, logf)
}
