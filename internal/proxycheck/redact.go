package proxycheck

import "github.com/PoemMisty/CFData-WEB/internal/netx"

// redactedError 包装错误并改写展示文本，同时保留原始错误链。
//
// Error() 只返回已脱敏文本，Unwrap() 返回原始错误，使调用方仍可用 errors.Is/As
// 判别 context.DeadlineExceeded 等底层错误。直接使用 fmt.Errorf("%w", err) 会把
// 原始错误文本再次拼进展示信息，故采用显式包装。
type redactedError struct {
	// msg 是脱敏后的展示文本。
	msg string
	// err 是原始错误，供 errors.Is/As 使用。
	err error
}

// Error 返回脱敏后的展示文本。
func (e *redactedError) Error() string { return e.msg }

// Unwrap 返回原始错误，保留错误链。
func (e *redactedError) Unwrap() error { return e.err }

// redact 返回展示文本已脱敏、且保留原始错误链的包装错误。
//
// err 为 nil 时返回 nil。
func redact(err error) error {
	if err == nil {
		return nil
	}
	return &redactedError{msg: netx.RedactURLUserinfo(err.Error()), err: err}
}
