package ws

import "encoding/json"

// TypeSystemError 是服务端错误事件/错误响应的消息类型。
const TypeSystemError = "system/error"

// system/error 的 data.code 取值。协议只约定 code 可选，这里给出稳定的
// 分类值，便于前端与日志区分错误来源。
const (
	// CodeInvalidEnvelope 表示信封非法（坏 JSON、版本不符、字段类型错误等）。
	CodeInvalidEnvelope = "invalid_envelope"
	// CodeUnknownType 表示信封合法但消息类型未注册。
	CodeUnknownType = "unknown_type"
	// CodeHandlerPanic 表示处理器 panic，已被服务端 recover。
	CodeHandlerPanic = "handler_panic"
	// CodeHandlerFailed 表示处理器返回了普通错误。
	CodeHandlerFailed = "handler_failed"
)

// ErrorPayload 是 system/error 的 data 负载，字段与前端
// `web/src/lib/ws/protocol.ts` 一致：message 为必填文本，code 可选。
type ErrorPayload struct {
	// Message 是面向用户/前端的错误文本。
	Message string `json:"message"`
	// Code 是可选的稳定错误分类，便于程序化判断。
	Code string `json:"code,omitempty"`
}

// NewSystemError 构造一条 system/error 信封。
//
// id 为空表示无关联请求的事件型错误；非空时回显给发起请求的连接。
// message 为空时使用占位文本，避免下发空错误。
//
// ErrorPayload 仅含 string 字段，json.Marshal 由此不会失败，因此不保留
// 不可达的序列化兜底分支；若未来加入非字符串字段需重新评估。
func NewSystemError(id, message, code string) Envelope {
	if message == "" {
		message = "未知错误"
	}
	payload, _ := json.Marshal(ErrorPayload{Message: message, Code: code})
	return Envelope{
		V:    ProtocolVersion,
		Type: TypeSystemError,
		ID:   id,
		Data: payload,
	}
}

// NewSystemErrorFrom 用给定错误构造 system/error 信封。
//
// err 为 nil 时使用占位文本；否则取 err.Error() 作为 message。该函数不修改
// 或包装 err，仅用于下行回执。
func NewSystemErrorFrom(id, code string, err error) Envelope {
	message := ""
	if err != nil {
		message = err.Error()
	}
	return NewSystemError(id, message, code)
}
