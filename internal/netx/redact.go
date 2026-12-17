package netx

import "regexp"

// urlUserinfoRegex 匹配 scheme://userinfo@ 中的 userinfo 片段（含用户名密码）。
//
// 该正则为包级只读编译结果，运行期不再修改；与 ws 旧实现保持一致，避免日志
// 脱敏行为漂移。
var urlUserinfoRegex = regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)[^/@\s]+@`)

// RedactURLUserinfo 剥离文本中所有 URL 的 userinfo，只保留 scheme://host。
//
// 用途：日志与错误文案脱敏。例如
// "Get \"https://user:pass@host/x\": ..." 会变为 "Get \"https://host/x\": ..."。
// 对非 URL 文本无副作用；本函数纯函数、并发安全。
func RedactURLUserinfo(text string) string {
	return urlUserinfoRegex.ReplaceAllString(text, "$1")
}
