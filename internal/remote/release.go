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

// releaseBodyLimit 是读取 GitHub releases/latest 响应体的上限（2 MiB）。
//
// 响应包含资产列表，通常仅数 KiB；设置上限避免异常/恶意响应耗尽内存，超出部分
// 直接截断并触发解析失败。
const releaseBodyLimit = 2 << 20

// ReleaseAsset 描述 GitHub Release 中的一个可下载资产。
//
// 字段均来自 releases/latest 的 assets 数组；Name 与 DownloadURL 为空的资产会被
// 过滤，避免调用方拿到不可用地址。
type ReleaseAsset struct {
	// Name 是资产文件名，例如 cfdata-linux-amd64 或 cfdata-linux-amd64.sha256。
	Name string
	// DownloadURL 是资产的直接下载地址（browser_download_url）。
	DownloadURL string
	// Size 是资产字节数（GitHub 提供）；0 表示未知。
	Size int64
}

// ReleaseInfo 是 GitHub 最新 Release 的摘要。
//
// 该结构只承载展示与下载所需的最小字段，不包含响应体原文，可安全用于日志。
type ReleaseInfo struct {
	// Tag 是 release 的 tag_name（已去首尾空白，保留原始 "v" 前缀）。
	Tag string
	// URL 是 release 页面地址；缺失时为空。
	URL string
	// Assets 是可用资产列表（已过滤空名/空地址）。
	Assets []ReleaseAsset
}

// Asset 按名称查找资产。
//
// 返回匹配资产与是否找到；名称比较区分大小写（GitHub 资产名区分大小写）。
// 未找到时返回零值与 false。
func (r ReleaseInfo) Asset(name string) (ReleaseAsset, bool) {
	for _, asset := range r.Assets {
		if asset.Name == name {
			return asset, true
		}
	}
	return ReleaseAsset{}, false
}

// FetchLatestRelease 获取 GitHub 最新 Release 及其资产列表。
//
// 参数：
//   - ctx：控制请求生命周期的上下文，取消时底层请求立即返回；
//   - client：HTTP 客户端；nil 时使用 DefaultClient()（20s 超时）。
//
// 返回：解析后的 ReleaseInfo；失败时返回零值与脱敏错误。错误文案不包含响应体、
// 请求 URL 或任何凭据，可直接用于用户提示。
func FetchLatestRelease(ctx context.Context, client *http.Client) (ReleaseInfo, error) {
	return fetchLatestReleaseAt(ctx, client, githubReleasesLatestURL)
}

// fetchLatestReleaseAt 在指定 endpoint 上获取最新 Release，便于测试注入临时服务器。
//
// 请求头固定为 GitHub 推荐组合（Accept/User-Agent/X-GitHub-Api-Version），不携带
// Authorization。响应体读取上限为 releaseBodyLimit。
//
// 错误语义：非 200 仅返回 "GitHub releases 返回 HTTP <code>"；ctx 取消/超时经
// `%w` 透传 context.Canceled/context.DeadlineExceeded（errors.Is 可判别，覆盖
// 请求与响应体解码阶段）；其它网络、解析、缺少 tag 等失败返回固定中文文案，避免
// 把底层 URL/响应体/凭据带入错误链。
func fetchLatestReleaseAt(ctx context.Context, client *http.Client, endpoint string) (ReleaseInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		// endpoint 由调用方提供，正常为常量；此处不包装底层错误以防 URL 泄露。
		return ReleaseInfo{}, errors.New("构造 GitHub releases 请求失败")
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
		// 取消/超时需保留 errors.Is 语义，供上层区分主动中止与网络失败；
		// 只包装 sentinel 而非底层 *url.Error，避免 URL/凭据进入错误文本。
		if ctxErr, ok := wrapContextError(ctx, err, "请求 GitHub releases 失败"); ok {
			return ReleaseInfo{}, ctxErr
		}
		// 其它网络错误文本可能包含目标地址，统一替换为固定文案。
		return ReleaseInfo{}, errors.New("请求 GitHub releases 失败")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ReleaseInfo{}, fmt.Errorf("GitHub releases 返回 HTTP %d", resp.StatusCode)
	}

	var payload struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
		Assets  []struct {
			Name        string `json:"name"`
			DownloadURL string `json:"browser_download_url"`
			Size        int64  `json:"size"`
		} `json:"assets"`
	}
	// 使用 LimitReader 限制读取量；读取/解码期间可能因 ctx 取消或超时中止，
	// 此时必须保留 errors.Is 语义，其余解码失败（含超限截断）返回固定脱敏文案。
	if err := json.NewDecoder(io.LimitReader(resp.Body, releaseBodyLimit)).Decode(&payload); err != nil {
		if ctxErr, ok := wrapContextError(ctx, err, "解析 GitHub releases 响应失败"); ok {
			return ReleaseInfo{}, ctxErr
		}
		return ReleaseInfo{}, errors.New("解析 GitHub releases 响应失败")
	}
	tag := strings.TrimSpace(payload.TagName)
	if tag == "" {
		return ReleaseInfo{}, errors.New("GitHub releases 缺少版本标签")
	}

	assets := make([]ReleaseAsset, 0, len(payload.Assets))
	for _, asset := range payload.Assets {
		name := strings.TrimSpace(asset.Name)
		downloadURL := strings.TrimSpace(asset.DownloadURL)
		// 过滤不完整资产：空名无法按名称选择，空地址无法下载。
		if name == "" || downloadURL == "" {
			continue
		}
		assets = append(assets, ReleaseAsset{
			Name:        name,
			DownloadURL: downloadURL,
			Size:        asset.Size,
		})
	}

	return ReleaseInfo{
		Tag:    tag,
		URL:    strings.TrimSpace(payload.HTMLURL),
		Assets: assets,
	}, nil
}

// wrapContextError 在 ctx 或 err 表示取消/超时时返回带固定前缀的包装错误。
//
// 仅包装 context sentinel（%w），保留 errors.Is 语义且不透传底层网络/解码错误
// 文本，避免 URL 或响应体内容进入错误链；非取消/超时返回 (nil, false)。
func wrapContextError(ctx context.Context, err error, prefix string) (error, bool) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%s: %w", prefix, ctxErr), true
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", prefix, context.Canceled), true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", prefix, context.DeadlineExceeded), true
	}
	return nil, false
}
