package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
)

// proxy/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeProxyGet 是客户端读取当前运行期代理的上行请求。
	TypeProxyGet = "proxy/get"
	// TypeProxyData 是 proxy/get 的下行响应，负载为 {proxy}。
	TypeProxyData = "proxy/data"
	// TypeProxySet 是客户端设置运行期代理的上行请求，负载为 {proxy}。
	TypeProxySet = "proxy/set"
	// TypeProxySaved 是 proxy/set 的下行回执，负载为 {success,message?}。
	TypeProxySaved = "proxy/saved"
)

// proxySaveInvalidMessage 是 proxy/set 负载解析失败时下发的固定文案。
//
// 该文案不携带原始 URL、userinfo 或内部错误，避免敏感信息经回执泄露。
const proxySaveInvalidMessage = "代理设置失败：请求数据无效"

// proxyDataPayload 是 proxy/data 的 data 负载。
type proxyDataPayload struct {
	// Proxy 是后端归一化后的运行期代理完整 URL，空串表示无代理。
	Proxy string `json:"proxy"`
}

// proxySavedPayload 是 proxy/saved 的 data 负载。
//
// Message 仅在失败时给出面向用户的说明，成功时为空并被省略。
type proxySavedPayload struct {
	// Success 表示设置是否成功。
	Success bool `json:"success"`
	// Message 是失败时面向用户的提示，成功时为空并被省略。
	Message string `json:"message,omitempty"`
}

// proxySetPayload 仅用于从 proxy/set 的 data 中提取 proxy 原始 JSON，以便
// 区分“缺少字段”“null”“非字符串”等失败原因。
type proxySetPayload struct {
	// Proxy 是用户提交的代理原文，保留原始字节供二次解析。
	Proxy json.RawMessage `json:"proxy"`
}

// RegisterProxyHandlers 注册 proxy/ 命名空间的全部处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - mgr：实例级运行期代理管理器，必须非 nil，处理器通过它读写当前值；
//   - logf：可选日志回调（格式同 fmt.Printf）；nil 时静默。失败细节只写日志，
//     不进入下发文案。
//
// 注册 proxy/get、proxy/set 两个请求处理器；proxy/data、proxy/saved 由处理器
// 作为同 id 响应下发。任一类型重复注册或参数非法时返回错误，此时已注册的
// 处理器不会回滚（调用方通常在装配期一次性完成注册）。
func RegisterProxyHandlers(reg *Registry, mgr *proxycfg.Manager, logf func(string, ...any)) error {
	if reg == nil {
		return errors.New("代理处理器注册表不能为 nil")
	}
	if mgr == nil {
		return errors.New("代理管理器不能为 nil")
	}
	// 统一为可调用日志函数，避免处理器内部反复判空。
	if logf == nil {
		logf = func(string, ...any) {}
	}

	handlers := []struct {
		typ     string
		handler Handler
	}{
		{TypeProxyGet, func(ctx context.Context, c *Client, env Envelope) error {
			return handleProxyGet(ctx, c, env, mgr, logf)
		}},
		{TypeProxySet, func(ctx context.Context, c *Client, env Envelope) error {
			return handleProxySet(ctx, c, env, mgr, logf)
		}},
	}
	for _, h := range handlers {
		if err := reg.Register(h.typ, h.handler); err != nil {
			return fmt.Errorf("注册 %s 处理器失败: %w", h.typ, err)
		}
	}
	return nil
}

// handleProxyGet 读取当前运行期代理并回 proxy/data，回显请求 id。
//
// 发送失败由 sendEnvelopeLogged 记录日志并吞掉错误，因此处理器始终返回 nil，
// 避免 Server 把底层写错误经 system/error 回传给客户端。
func handleProxyGet(ctx context.Context, c *Client, env Envelope, mgr *proxycfg.Manager, logf func(string, ...any)) error {
	// proxyDataPayload 仅含 string，序列化不会失败，故忽略错误。
	raw, _ := json.Marshal(proxyDataPayload{Proxy: mgr.Get()})
	sendEnvelopeLogged(ctx, c, Envelope{V: ProtocolVersion, Type: TypeProxyData, ID: env.ID, Data: raw}, logf)
	return nil
}

// handleProxySet 解析并更新运行期代理，然后回 proxy/saved 回执。
//
// 失败（负载缺失/非法或代理 URL 非法）时**不返回原始错误**，而是下发
// success=false；负载解析失败使用固定文案，代理校验失败使用 netx 已脱敏的
// 错误文本。两者都不含原始 URL/userinfo。详细错误仅写日志。
func handleProxySet(ctx context.Context, c *Client, env Envelope, mgr *proxycfg.Manager, logf func(string, ...any)) error {
	proxy, err := decodeProxySet(env.Data)
	if err != nil {
		logProxyError(logf, TypeProxySet, env.ID, err)
		sendProxySaved(ctx, c, env.ID, false, proxySaveInvalidMessage, logf)
		return nil
	}
	if err := mgr.Set(proxy); err != nil {
		logProxyError(logf, TypeProxySet, env.ID, err)
		sendProxySaved(ctx, c, env.ID, false, err.Error(), logf)
		return nil
	}
	sendProxySaved(ctx, c, env.ID, true, "", logf)
	return nil
}

// decodeProxySet 从 proxy/set 的 data 中解出代理字符串。
//
// 依次处理：负载缺失、负载为 null、负载非对象、缺少/null proxy 字段、proxy
// 非字符串。返回的错误只用于日志，调用方对外统一回“请求数据无效”。
// 注意：proxy 为空字符串是合法值，表示清除代理，不会在此处报错。
func decodeProxySet(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("缺少请求负载")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("请求负载不能为 null")
	}
	var payload proxySetPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", fmt.Errorf("解析请求负载失败: %w", err)
	}
	if len(payload.Proxy) == 0 || bytes.Equal(bytes.TrimSpace(payload.Proxy), []byte("null")) {
		return "", errors.New("缺少 proxy 字段")
	}
	var proxy string
	if err := json.Unmarshal(payload.Proxy, &proxy); err != nil {
		return "", fmt.Errorf("proxy 字段必须为字符串: %w", err)
	}
	return proxy, nil
}

// sendProxySaved 下发 proxy/saved 回执并回显请求 id。
//
// 发送失败由 sendEnvelopeLogged 记录并吞掉，调用方无需处理。
func sendProxySaved(ctx context.Context, c *Client, id string, success bool, message string, logf func(string, ...any)) {
	// proxySavedPayload 仅含 bool/string，序列化不会失败，故忽略错误。
	raw, _ := json.Marshal(proxySavedPayload{Success: success, Message: message})
	sendEnvelopeLogged(ctx, c, Envelope{V: ProtocolVersion, Type: TypeProxySaved, ID: id, Data: raw}, logf)
}

// logProxyError 记录代理处理器的内部失败细节。
//
// 仅用于日志：对 id 与错误文本统一转义换行并截断，防止日志注入。错误文本可能
// 包含原始请求结构，但不会下发给客户端；代理 URL 的校验错误由 netx 负责脱敏。
// logf 为 nil 时直接返回，与 sendEnvelopeLogged 的静默语义保持一致。
func logProxyError(logf func(string, ...any), typ, id string, err error) {
	if logf == nil {
		return
	}
	logf("WS %s 失败 id=%s: %s", typ, sanitizeLogField(id), sanitizeLogField(err.Error()))
}
