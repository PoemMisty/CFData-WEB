package remote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// githubReleasesLatestURL 是本项目最新 release 的 GitHub API 地址。
//
// 固定指向公开仓库的 releases/latest，不含任何凭据；测试通过内部的
// checkLatestAt 注入临时 URL，导出函数始终使用该常量。
const githubReleasesLatestURL = "https://api.github.com/repos/PoemMisty/CFData-WEB/releases/latest"

// versionBodyLimit 是读取 GitHub releases 响应体的上限（1 MiB）。
//
// 超出部分直接截断，避免恶意/异常的大响应耗尽内存；GitHub 正常响应远小于该值。
const versionBodyLimit = 1 << 20

// VersionInfo 是版本检查结果，字段与 WS `system/version` 负载一致。
//
// JSON tag 使用小写驼峰（current/latest/hasUpdate/url），url 为空时省略。
type VersionInfo struct {
	// Current 是当前运行版本，来自装配层注入的构建版本。
	Current string `json:"current"`
	// Latest 是 GitHub 最新 release 的 tag_name（已去首尾空白）。
	Latest string `json:"latest"`
	// HasUpdate 表示当前版本与最新版本是否不同；dev/空版本恒为 false。
	HasUpdate bool `json:"hasUpdate"`
	// URL 是最新 release 的页面地址；缺失时为空并被省略。
	URL string `json:"url,omitempty"`
}

// FormatVersion 把构建版本号格式化为展示文本。
//
// 规则：
//   - 先去除首尾空白；空串或大小写不敏感的 "dev" 返回 "dev"（开发版不加前缀）；
//   - 已以 "v"/"V" 开头时返回去空白后的原值，避免出现 "vv1.2.3"；
//   - 其余返回 "v" + 去空白后的值，例如 "1.2.3" → "v1.2.3"。
//
// 该函数无副作用，可安全并发调用。
func FormatVersion(v string) string {
	t := strings.TrimSpace(v)
	if t == "" || strings.EqualFold(t, "dev") {
		return "dev"
	}
	if strings.HasPrefix(t, "v") || strings.HasPrefix(t, "V") {
		return t
	}
	return "v" + t
}

// CheckLatest 查询 GitHub 最新 release 并给出更新判断。
//
// 参数：
//   - ctx：控制请求生命周期的上下文，取消时底层请求立即返回；
//   - client：HTTP 客户端；nil 时使用 DefaultClient()（20s 超时）；
//   - current：当前版本，允许为空或 "dev"。
//
// 返回：解析后的 VersionInfo；失败时返回零值与脱敏错误。错误文案不包含
// 响应体、请求 URL 或任何凭据，可直接用于用户提示。
func CheckLatest(ctx context.Context, client *http.Client, current string) (VersionInfo, error) {
	return checkLatestAt(ctx, client, githubReleasesLatestURL, current)
}

// checkLatestAt 在指定 endpoint 上执行版本检查，便于测试注入临时服务器。
//
// 请求头固定为 GitHub 推荐组合（Accept/User-Agent/X-GitHub-Api-Version），
// 不携带 Authorization。响应体读取上限为 versionBodyLimit。
//
// 错误语义：非 200 仅返回 "GitHub releases 返回 HTTP <code>"；网络、解析、
// 缺少 tag 等失败均返回固定中文文案，避免把底层 URL/响应体/凭据带入错误链。
func checkLatestAt(ctx context.Context, client *http.Client, endpoint, current string) (VersionInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		// endpoint 由调用方提供，正常为常量；此处不包装底层错误以防 URL 泄露。
		return VersionInfo{}, errors.New("构造 GitHub releases 请求失败")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", githubDefaultUserAgent)
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)

	// client 为 nil 时兜底新建 DefaultClient；请求结束后关闭其空闲连接，
	// 避免短生命周期 transport 滞留到 IdleConnTimeout（注入 client 时清理为空操作）。
	httpClient, cleanup := clientOrClose(client)
	defer cleanup()
	resp, err := httpClient.Do(req)
	if err != nil {
		// 网络错误文本可能包含目标地址，统一替换为固定文案。
		return VersionInfo{}, errors.New("请求 GitHub releases 失败")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return VersionInfo{}, fmt.Errorf("GitHub releases 返回 HTTP %d", resp.StatusCode)
	}

	var payload struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	// 使用 LimitReader 限制读取量；解码失败（含超限截断）统一返回脱敏错误。
	if err := json.NewDecoder(io.LimitReader(resp.Body, versionBodyLimit)).Decode(&payload); err != nil {
		return VersionInfo{}, errors.New("解析 GitHub releases 响应失败")
	}
	latest := strings.TrimSpace(payload.TagName)
	if latest == "" {
		return VersionInfo{}, errors.New("GitHub releases 缺少版本标签")
	}

	return VersionInfo{
		Current:   current,
		Latest:    latest,
		HasUpdate: hasUpdate(current, latest),
		URL:       payload.HTMLURL,
	}, nil
}

// IsDevVersion 报告版本是否为开发版（空串或大小写不敏感的 "dev"）。
//
// 开发版没有可比较的发布版本号，自动更新时应视为“需要替换”而不是“已最新”。
// 该函数无副作用，可安全并发调用。
func IsDevVersion(v string) bool {
	t := strings.TrimSpace(v)
	return t == "" || strings.EqualFold(t, "dev")
}

// SameVersion 报告两个版本号在规范化后是否相同。
//
// 规范化规则：去首尾空白并去掉单个前导 "v"/"V"，因此 "1.2.3" 与 "v1.2.3"
// 视为同版本。空串与 "dev" 等开发版本不会被特殊处理，调用方需先用
// IsDevVersion 判断。该函数无副作用，可安全并发调用。
func SameVersion(a, b string) bool {
	return normalizeVersion(a) == normalizeVersion(b)
}

// hasUpdate 判断当前版本是否与最新版本不同。
//
// 当前版本为开发版（IsDevVersion）时恒返回 false（版本检查接口不提示更新）；
// 否则按 SameVersion 规范化比较，避免 "1.2.3" 与 "v1.2.3" 被误判为有更新。
func hasUpdate(current, latest string) bool {
	if IsDevVersion(current) {
		return false
	}
	return !SameVersion(current, latest)
}

// normalizeVersion 去空白并去掉单个前导 "v"/"V"，用于版本等价比较。
func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	return v
}
