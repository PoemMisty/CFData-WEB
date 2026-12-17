package ws

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Handler 是单个消息类型的处理器。
//
// 参数：
//   - ctx：连接级上下文，连接关闭或服务关闭时取消，处理器应向下传递；
//   - c：当前连接，可用于发送下行事件；
//   - env：已通过 ParseEnvelope 校验的原始信封，Data 保留客户端负载原文。
//
// 返回 nil 表示处理成功；返回错误时由 Server 统一包装为 system/error 回写。
// Handler 可能被同一连接串行调用，也可能被不同连接并发调用，必须自行保证
// 内部状态并发安全。处理器 panic 会被 Server recover，不会导致进程崩溃。
type Handler func(ctx context.Context, c *Client, env Envelope) error

// ErrUnknownMessageType 是未注册消息类型的哨兵错误。
//
// 调用方可用 errors.Is(err, ErrUnknownMessageType) 判断；具体类型名可通过
// errors.As 取出 *UnknownTypeError。
var ErrUnknownMessageType = errors.New("未知消息类型")

// ErrHandlerRegistered 表示同一消息类型被重复注册。
var ErrHandlerRegistered = errors.New("消息类型已注册")

// UnknownTypeError 携带未注册的具体消息类型，便于日志与错误回执。
type UnknownTypeError struct {
	// Type 是未被注册的具体消息类型。
	Type string
}

// Error 实现 error 接口。
func (e *UnknownTypeError) Error() string {
	return fmt.Sprintf("%s: %s", ErrUnknownMessageType, e.Type)
}

// Is 使 errors.Is(err, ErrUnknownMessageType) 对 UnknownTypeError 成立。
func (e *UnknownTypeError) Is(target error) bool {
	return target == ErrUnknownMessageType
}

// Registry 是按消息类型分发处理器的注册表。
//
// 所有状态保存在实例内，通过 NewRegistry 构造注入，不存在包级可变状态。
// Registry 可安全并发注册与分发；分发时只在读锁内复制处理器指针，实际调用
// 在锁外进行，避免处理器内部再次注册导致死锁。
type Registry struct {
	mu       sync.RWMutex
	handlers map[string]Handler
}

// NewRegistry 创建空注册表。
func NewRegistry() *Registry {
	return &Registry{handlers: make(map[string]Handler)}
}

// Register 注册一个消息处理器。
//
// typ 不能为空，handler 不能为 nil，且同一 typ 不能重复注册；违反时返回
// ErrHandlerRegistered 或带说明的错误。Register 可并发调用，也可在零值
// Registry 上调用（内部惰性初始化 map）。
func (r *Registry) Register(typ string, handler Handler) error {
	if typ == "" {
		return errors.New("消息类型不能为空")
	}
	if handler == nil {
		return errors.New("处理器不能为 nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.handlers == nil {
		r.handlers = make(map[string]Handler)
	}
	if _, ok := r.handlers[typ]; ok {
		return fmt.Errorf("%w: %s", ErrHandlerRegistered, typ)
	}
	r.handlers[typ] = handler
	return nil
}

// Dispatch 按 env.Type 查找并调用处理器。
//
// 未注册的类型返回 *UnknownTypeError（可用 errors.Is 对照
// ErrUnknownMessageType）。查找在锁内完成，处理器在锁外执行，因此处理器
// 可以安全地再次访问 Registry。ctx 原样传给处理器，c/env 不做修改。
func (r *Registry) Dispatch(ctx context.Context, c *Client, env Envelope) error {
	handler, ok := r.lookup(env.Type)
	if !ok {
		return &UnknownTypeError{Type: env.Type}
	}
	return handler(ctx, c, env)
}

// lookup 在读锁内取出处理器指针，避免在调用处理器期间持有锁。
func (r *Registry) lookup(typ string) (Handler, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.handlers == nil {
		return nil, false
	}
	handler, ok := r.handlers[typ]
	return handler, ok
}
