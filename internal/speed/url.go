package speed

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// 内置测速地址常量。
//
// 这些地址不含 scheme，实际协议由调用方根据目标端口或 TLS 开关以 fallbackScheme
// 决定（见 ParseURL）。OKLURL 是默认内置源，DefaultURL 是官方备用源。
// 顺序即 CandidateURLs 返回顺序：官方（CF）在前、内置在后（仅用于状态列表展示）。
const (
	// AutoURL 是“自动选择”的占位值。
	AutoURL = "auto"
	// DefaultURL 是 CF 官方测速地址（自动选源时内置源不可用则回退此地址）。
	DefaultURL = "speed.cloudflare.com/__down?bytes=99999999"
	// OKLURL 是内置测速源（speed.okl.abrdns.com），为自动选源的默认优先地址。
	OKLURL = "speed.okl.abrdns.com"
)

// autoURLText 是“自动选择”的中文别名，兼容 legacy UI 输入。
const autoURLText = "自动选择"

// CandidateURLs 返回内置候选地址的副本，顺序为 Default（CF 官方）与 OKLURL（内置）。
//
// 返回的是新切片，调用方可随意修改而不影响包内状态。本函数不读取任何全局可变
// 状态，可并发调用。
func CandidateURLs() []string {
	return []string{DefaultURL, OKLURL}
}

// IsAutoURL 判断 raw 是否表示“自动选择”。
//
// 去除首尾空白后，空串、大小写不敏感的 "auto" 以及中文“自动选择”均视为自动。
func IsAutoURL(raw string) bool {
	value := strings.TrimSpace(raw)
	return value == "" || strings.EqualFold(value, AutoURL) || value == autoURLText
}

// ResolveURL 把用户输入解析为具体测速地址（保守回退）。
//
// 空串或自动选择返回内置默认地址 OKLURL；其余返回去除首尾空白后的原值。本函数
// 不做探测；基于可用性的自动选源由 Selector.Resolve 负责（见 selector.go）。
func ResolveURL(raw string) string {
	value := strings.TrimSpace(raw)
	if IsAutoURL(value) {
		return OKLURL
	}
	return value
}

// ParseURL 解析测速地址（语义参考 legacy parseSpeedTestURL）。
//
// 注意：本函数不解析 auto/空值（那由 ResolveURL 负责），调用方应先 ResolveURL
// 或直接把原始串交给 Measure/RunBatch（其入口会先 ResolveURL）。
//
// 规则：
//   - 支持无 scheme 的裸地址，此时用 fallbackScheme 补全；fallbackScheme 仅接受
//     http/https（大小写不敏感，允许带 "://"），非法或缺省时按 https 处理；
//   - 支持 "//" 前缀（scheme-relative），用 fallbackScheme 补全；
//   - 显式 scheme 原样解析并统一小写，非 http/https 返回错误；
//   - host 必须非空；path 为空时补 "/"。
//
// 与 legacy 的差异：legacy 仅按前缀判断是否已带 scheme，会把 "ftp://host" 误当
// 裸地址拼成 "https://ftp://host"；本实现识别任意显式 scheme 并拒绝非 http(s)，
// 使非法协议可被明确报错（不引入全局状态，不做 ISP/可用性探测）。
//
// 返回的 *url.URL 可安全修改；解析失败返回 error。
func ParseURL(raw, fallbackScheme string) (*url.URL, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, errors.New("speed: 测速地址为空")
	}
	scheme := normalizeScheme(fallbackScheme)
	switch {
	case strings.HasPrefix(value, "//"):
		value = scheme + ":" + value
	case !hasExplicitScheme(value):
		value = scheme + "://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return nil, err
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("speed: 不支持的测速地址协议: %s", parsed.Scheme)
	}
	if strings.TrimSpace(parsed.Hostname()) == "" {
		return nil, errors.New("speed: 测速地址缺少域名")
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed, nil
}

// normalizeScheme 归一化 fallback scheme：去空白/小写/去 "://" 后缀。
//
// 仅接受 http/https，其余（含空）一律回退为 https，与 legacy 一致。
func normalizeScheme(fallbackScheme string) string {
	scheme := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fallbackScheme)), "://")
	if scheme != "http" && scheme != "https" {
		return "https"
	}
	return scheme
}

// hasExplicitScheme 判断 value 是否以 "scheme://" 形式显式带协议。
//
// 仅识别形如 scheme:// 的前缀，且 scheme 需符合 RFC 3986 基本字符集（首字符为
// 字母），避免把 "host:port/path" 误判为带协议。
func hasExplicitScheme(value string) bool {
	idx := strings.Index(value, "://")
	if idx <= 0 {
		return false
	}
	for i, r := range value[:idx] {
		isAlpha := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if i == 0 {
			if !isAlpha {
				return false
			}
			continue
		}
		if isAlpha || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}
