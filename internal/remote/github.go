package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// githubUploadMaxAttempts 是 GitHub 上传的默认最大尝试次数，对齐 legacy。
const githubUploadMaxAttempts = 3

// GitHub API 常量。
const (
	// githubAPIBase 是 GitHub Contents API 前缀。
	githubAPIBase = "https://api.github.com/repos"
	// githubRawBase 是 raw.githubusercontent.com 前缀。
	githubRawBase = "https://raw.githubusercontent.com"
	// githubDefaultBranch 是未指定分支时的默认分支。
	githubDefaultBranch = "main"
	// githubDefaultMessage 是未指定提交信息时的默认值。
	githubDefaultMessage = "update cfdata results"
	// githubDefaultUserAgent 是请求使用的 User-Agent。
	githubDefaultUserAgent = "cfdata"
	// githubAPIVersion 是请求使用的 GitHub API 版本。
	githubAPIVersion = "2022-11-28"
	// githubErrorBodyLimit 是错误响应体读取上限（字节）。
	githubErrorBodyLimit = 4096
)

// GitHubOptions 是一次 GitHub Contents API 上传的参数。
type GitHubOptions struct {
	// Token 是 GitHub 访问令牌；不会出现在错误串或日志中。
	Token string
	// Owner 是仓库所有者。
	Owner string
	// Repo 是仓库名。
	Repo string
	// Branch 是目标分支；空时默认 main。
	Branch string
	// Path 是仓库内目标路径；会去除首尾空白与首尾 "/"。
	Path string
	// Message 是提交信息；空时默认 "update cfdata results"。
	Message string
	// Content 是文件正文，原样上传（不做 trim，仅用 trim 结果做空校验）。
	Content string
	// Client 是 HTTP 客户端；nil 时使用 DefaultClient()。
	Client *http.Client
	// MaxAttempts 是最大尝试次数；<=0 时默认 3。
	MaxAttempts int
	// RetryDelay 返回第 attempt 次失败后的退避时长；nil 时使用 attempt 秒。
	RetryDelay func(attempt int) time.Duration
	// OnAttempt 是每次尝试的回调：尝试开始时 err=nil，失败后 err 为本次错误。
	OnAttempt func(attempt, total int, err error)
}

// DefaultClient 返回带 20s 超时的独立 *http.Client。
//
// 每次调用都新建实例，避免引入全局可变状态；transport 克隆自标准库默认值并注入
// 统一内嵌根证书池（仅内嵌 CA，不读取或回退系统证书池），保留环境代理等默认行为。接线层可
// 注入自己的 client（含代理）。
func DefaultClient() *http.Client {
	return &http.Client{
		Transport: netx.DefaultTransportWithRootCAs(),
		Timeout:   20 * time.Second,
	}
}

// clientOrClose 返回 client 与清理函数，用于安全复用或缺省新建客户端。
//
// client 非 nil 时原样返回且清理为空操作；nil 时新建 DefaultClient 并返回其
// CloseIdleConnections，调用方应在发起请求的函数内 defer cleanup()，避免兜底新建
// transport 的空闲连接滞留到 IdleConnTimeout。
func clientOrClose(client *http.Client) (*http.Client, func()) {
	if client != nil {
		return client, func() {}
	}
	fallback := DefaultClient()
	return fallback, fallback.CloseIdleConnections
}

// defaultRetryDelay 返回第 attempt 次失败后的默认退避时长（attempt 秒）。
func defaultRetryDelay(attempt int) time.Duration {
	return time.Duration(attempt) * time.Second
}

// UploadGitHub 上传内容并按 legacy 语义重试，返回 raw 下载地址。
//
// 字段先做 trim 归一化（Path 额外去首尾 "/"），空校验不通过返回
// "token、仓库、路径和内容不能为空"，且不触发重试。Branch/Message 为空时分别回退
// main/"update cfdata results"。每次尝试前调用 OnAttempt(attempt,total,nil)，失败后
// 调用 OnAttempt(attempt,total,err)；未达最大次数时按 RetryDelay 退避，退避期间
// ctx 取消立即返回 ctx.Err()。全部失败返回最后一次错误。
//
// 错误串不包含 token；网络错误的文本由底层返回。
func UploadGitHub(ctx context.Context, opts GitHubOptions) (string, error) {
	opts.Token = strings.TrimSpace(opts.Token)
	opts.Owner = strings.TrimSpace(opts.Owner)
	opts.Repo = strings.TrimSpace(opts.Repo)
	opts.Branch = strings.TrimSpace(opts.Branch)
	opts.Path = strings.Trim(strings.TrimSpace(opts.Path), "/")
	opts.Message = strings.TrimSpace(opts.Message)
	if opts.Token == "" || opts.Owner == "" || opts.Repo == "" || opts.Path == "" ||
		strings.TrimSpace(opts.Content) == "" {
		return "", fmt.Errorf("token、仓库、路径和内容不能为空")
	}
	if opts.Branch == "" {
		opts.Branch = githubDefaultBranch
	}
	if opts.Message == "" {
		opts.Message = githubDefaultMessage
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = githubUploadMaxAttempts
	}
	client, cleanup := clientOrClose(opts.Client)
	defer cleanup()
	opts.Client = client
	delay := opts.RetryDelay
	if delay == nil {
		delay = defaultRetryDelay
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if opts.OnAttempt != nil {
			opts.OnAttempt(attempt, maxAttempts, nil)
		}
		downloadURL, err := uploadGitHubOnce(ctx, opts)
		if err == nil {
			return downloadURL, nil
		}
		lastErr = err
		if opts.OnAttempt != nil {
			opts.OnAttempt(attempt, maxAttempts, err)
		}
		if attempt < maxAttempts {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(delay(attempt)):
			}
		}
	}
	return "", lastErr
}

// uploadGitHubOnce 执行一次 GET sha + PUT 上传。
func uploadGitHubOnce(ctx context.Context, opts GitHubOptions) (string, error) {
	apiURL := fmt.Sprintf("%s/%s/%s/contents/%s",
		githubAPIBase,
		url.PathEscape(opts.Owner),
		url.PathEscape(opts.Repo),
		escapeGitHubContentPath(opts.Path),
	)
	sha, err := getGitHubContentSHA(ctx, opts.Client, apiURL, opts.Token, opts.Branch)
	if err != nil {
		return "", err
	}
	payload := map[string]string{
		"message": opts.Message,
		"content": base64.StdEncoding.EncodeToString([]byte(opts.Content)),
		"branch":  opts.Branch,
	}
	if sha != "" {
		payload["sha"] = sha
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, apiURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	setGitHubHeaders(req, opts.Token)
	resp, err := opts.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, githubErrorBodyLimit))
		return "", fmt.Errorf("GitHub API 返回 %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return githubRawURL(opts), nil
}

// githubRawURL 返回 raw 下载地址；分支/路径/仓库所有者均按 legacy 规则转义。
func githubRawURL(opts GitHubOptions) string {
	branch := strings.TrimSpace(opts.Branch)
	if branch == "" {
		branch = githubDefaultBranch
	}
	path := strings.Trim(strings.TrimSpace(opts.Path), "/")
	return fmt.Sprintf("%s/%s/%s/refs/heads/%s/%s",
		githubRawBase,
		url.PathEscape(strings.TrimSpace(opts.Owner)),
		url.PathEscape(strings.TrimSpace(opts.Repo)),
		url.PathEscape(branch),
		escapeGitHubContentPath(path),
	)
}

// getGitHubContentSHA 查询目标文件当前 sha；404 视为文件不存在，返回空 sha。
func getGitHubContentSHA(ctx context.Context, client *http.Client, apiURL, token, branch string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"?ref="+url.QueryEscape(branch), nil)
	if err != nil {
		return "", err
	}
	setGitHubHeaders(req, token)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, githubErrorBodyLimit))
		return "", fmt.Errorf("查询 GitHub 文件失败 %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var payload struct {
		SHA string `json:"sha"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	return payload.SHA, nil
}

// setGitHubHeaders 设置 GitHub API 请求头；token 仅放入 Authorization，不记录。
func setGitHubHeaders(req *http.Request, token string) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", githubDefaultUserAgent)
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
}

// escapeGitHubContentPath 按 "/" 分段转义路径，保留目录分隔符。
func escapeGitHubContentPath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}
