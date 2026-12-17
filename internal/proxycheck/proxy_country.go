package proxycheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	// TraceURL 是 Cloudflare trace 端点，用于读取 loc 网络地区标签。
	//
	// 必须使用 www.cloudflare.com 下的 cdn-cgi/trace；speed.cloudflare.com
	// 是测速 trace，字段与语义不同，不能替代本检测。
	TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"
	// MaxAttempts 是单次检测的最大请求次数，与 v1 的 3 次重试一致。
	MaxAttempts = 3
	// maxTraceBytes 是 trace 响应体的读取上限（16 KiB）。
	maxTraceBytes = 16 << 10
)

// Detection 是一次地区/代理检测的结果。
//
// Country 是规范化（去空白并转大写）后的 loc 标签；OK 表示是否成功读取到非空
// loc。Err 仅在失败时非 nil，且文本已脱敏，供调用方写日志，不应直接展示给用户。
type Detection struct {
	// Country 是 Cloudflare trace 返回的 loc 标签（大写）。
	Country string
	// OK 表示是否成功解析到非空 loc。
	OK bool
	// Err 是最后一次失败原因，已脱敏；成功时为 nil。
	Err error
}

// UserAgent 构造检测请求使用的 User-Agent，与 v1 的 CFData-WEB/<version> 一致。
//
// version 为空时回退 "dev"，避免生成 "CFData-WEB/" 这类不完整标识。
func UserAgent(version string) string {
	v := strings.TrimSpace(version)
	if v == "" {
		v = "dev"
	}
	return "CFData-WEB/" + v
}

// ShouldWarnProxyCountry 报告给定网络地区标签是否应触发代理告警。
//
// 规则与 v1 完全一致：先去除首尾空白并转大写；空标签或不在 {CN, XX, T1}
// 集合内时返回 true，其余返回 false。本函数纯函数、并发安全。
func ShouldWarnProxyCountry(country string) bool {
	country = strings.ToUpper(strings.TrimSpace(country))
	return country == "" || (country != "CN" && country != "XX" && country != "T1")
}

// DetectCountry 使用给定 HTTP 客户端请求 Cloudflare trace 并解析 loc 标签。
//
// 行为：
//   - 最多请求 MaxAttempts 次；任一次成功（读到非空 loc）立即返回；
//   - 超时/取消由调用方通过 ctx 控制（v1 为整体 7s），ctx 取消后不再继续重试；
//   - 每次请求统一设置 User-Agent 为 userAgent（可经 UserAgent 构造）；
//   - 响应体最多读取 maxTraceBytes，非 2xx、缺少 loc、读取失败均计为失败；
//   - 失败时返回的 Err 文本经 netx.RedactURLUserinfo 脱敏，避免代理 userinfo
//     或其他 URL 凭据进入日志。
//
// 该函数不打印任何日志，也不修改全局状态；client 必须非 nil，否则直接返回
// 失败。函数本身可并发调用，但并发共享同一 *http.Client 是否安全由调用方保证。
func DetectCountry(ctx context.Context, client *http.Client, userAgent string) Detection {
	if client == nil {
		return Detection{Err: errors.New("地区/代理检测失败：HTTP 客户端为空")}
	}
	var lastErr error
	for attempt := 0; attempt < MaxAttempts; attempt++ {
		country, ok, err := detectOnce(ctx, client, userAgent)
		if ok {
			return Detection{Country: country, OK: true}
		}
		lastErr = err
		// 上下文已取消/超时时继续重试没有意义，直接结束以尽快返回。
		if ctx != nil && ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("地区/代理检测失败")
	}
	return Detection{Err: redact(lastErr)}
}

// detectOnce 执行一次 trace 请求并返回 loc 标签。
//
// 返回的 err 未脱敏，仅供 DetectCountry 汇总后统一脱敏；成功时 err 为 nil。
func detectOnce(ctx context.Context, client *http.Client, userAgent string) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, TraceURL, nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", false, fmt.Errorf("Cloudflare trace 状态码 %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTraceBytes))
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && key == "loc" {
			country := strings.ToUpper(strings.TrimSpace(value))
			if country == "" {
				return "", false, errors.New("Cloudflare trace 的 loc 为空")
			}
			return country, true, nil
		}
	}
	return "", false, errors.New("Cloudflare trace 缺少 loc")
}
