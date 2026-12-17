package ws

import "context"

// sendEnvelopeLogged 统一发送下行信封并吞掉底层写错误。
//
// Handler 契约要求不得把内部错误经 system/error 回写客户端（server.go 的
// Handler 文档）。因此发送失败时仅通过注入的 logf 记录脱敏日志：
// type/id/错误文本都经过 sanitizeLogField，避免换行注入与超长行；logf 为 nil
// 时静默。c 为 nil 时直接返回。该函数无返回值，调用方总是按“已尝试发送”继续。
func sendEnvelopeLogged(ctx context.Context, c *Client, env Envelope, logf func(string, ...any)) {
	if c == nil {
		return
	}
	if err := c.Send(ctx, env); err != nil && logf != nil {
		logf("WS %s 发送失败 id=%s: %s",
			sanitizeLogField(env.Type), sanitizeLogField(env.ID), sanitizeLogField(err.Error()))
	}
}

// logHandlerError 统一记录各业务处理器“解析/合并/校验前置步骤失败”的服务端日志。
//
// 仅用于日志：类型、请求 id 与错误文本都经 sanitizeLogField 转义换行并截断，避免
// 日志注入；错误原文不会下发给客户端。格式串在包内唯一，避免各处理器重复维护。
// typ 由调用方传入内部常量，不含用户输入；logf 为 nil 时直接返回，与
// sendEnvelopeLogged 的静默语义保持一致。
func logHandlerError(logf func(string, ...any), typ, id string, err error) {
	if logf == nil {
		return
	}
	logf("WS %s 失败 id=%s: %s", typ, sanitizeLogField(id), sanitizeLogField(err.Error()))
}
