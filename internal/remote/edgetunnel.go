package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// EdgeTunnel 上传相关限制与状态文案。
const (
	// edgeTunnelErrorBodyLimit 是错误响应体读取上限（字节）。
	edgeTunnelErrorBodyLimit = 4096
	// edgeTunnelReadLimit 是 append 读取远程内容的上限（1MiB）。
	edgeTunnelReadLimit = 1 << 20
)

// EdgeTunnelOptions 是一次 EdgeTunnel 上传的参数。
type EdgeTunnelOptions struct {
	// Host 是 EdgeTunnel 主机地址；无 http(s) 前缀时补 https://，并去除尾部 "/"。
	Host string
	// Password 是登录密码。
	Password string
	// Content 是上传正文；会先 TrimSpace。
	Content string
	// Mode 是上传模式：append 时读取远程并前置，其余（含空）为覆盖上传。
	Mode string
	// Client 是 HTTP 客户端；nil 时使用 DefaultClient()。
	Client *http.Client
	// OnStatus 是状态回调，接收 legacy 中文文案；nil 时忽略。
	OnStatus func(string)
}

// UploadEdgeTunnel 登录 EdgeTunnel 并按 Mode 上传。
//
// 流程与 legacy 对齐：规范化 host → 空校验 → 登录 → （append 时读取远程并前置）→
// 写入。状态回调依次可能收到："正在登录..."、"正在读取远程文件..."、
// "读取远程文件失败，将覆盖上传"、"正在上传..."。
//
// append 模式下远程读取失败只回调状态并继续覆盖上传；远程内容为空或等于 "null"
// 视为空。所有 HTTP 请求均携带 ctx，可取消。错误文本为各步骤的 legacy 中文文案。
//
// 内容按原字节上传，不做 TrimSpace 改写：仅用 TrimSpace 判断是否全空白以返回
// “上传内容不能为空”，避免吞掉正文首尾空白而改变用户内容。
func UploadEdgeTunnel(ctx context.Context, opts EdgeTunnelOptions) error {
	opts.Host = normalizeEdgeTunnelHost(opts.Host)
	opts.Password = strings.TrimSpace(opts.Password)
	if opts.Host == "" {
		return fmt.Errorf("host 不能为空")
	}
	if opts.Password == "" {
		return fmt.Errorf("密码不能为空")
	}
	if strings.TrimSpace(opts.Content) == "" {
		return fmt.Errorf("上传内容不能为空")
	}
	client, cleanup := clientOrClose(opts.Client)
	defer cleanup()
	opts.Client = client
	status := opts.OnStatus
	if status == nil {
		status = func(string) {}
	}

	status("正在登录...")
	cookie, err := loginEdgeTunnel(ctx, opts.Client, opts.Host, opts.Password)
	if err != nil {
		return err
	}
	if opts.Mode == "append" {
		status("正在读取远程文件...")
		remote, readErr := readEdgeTunnel(ctx, opts.Client, opts.Host, cookie)
		if readErr != nil {
			status("读取远程文件失败，将覆盖上传")
		} else if remote != "" && remote != "null" {
			opts.Content = remote + "\n" + opts.Content
		}
	}
	status("正在上传...")
	return writeEdgeTunnel(ctx, opts.Client, opts.Host, cookie, opts.Content)
}

// normalizeEdgeTunnelHost 规范化 host：trim、补 https:// 前缀、去尾部 "/"。
func normalizeEdgeTunnelHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return host
	}
	if !strings.HasPrefix(host, "http://") && !strings.HasPrefix(host, "https://") {
		host = "https://" + host
	}
	return strings.TrimRight(host, "/")
}

// loginEdgeTunnel 以表单方式登录并返回首个非空 Name 的 cookie。
func loginEdgeTunnel(ctx context.Context, client *http.Client, host, password string) (*http.Cookie, error) {
	body := strings.NewReader("password=" + url.QueryEscape(password))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, host+"/login", body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, edgeTunnelErrorBodyLimit))
		return nil, fmt.Errorf("登录失败 %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	// 登录页返回 HTML 通常表示密码错误（未跳转到管理页）。
	if strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		return nil, fmt.Errorf("密码错误")
	}
	for _, cookie := range resp.Cookies() {
		if cookie.Name != "" {
			return cookie, nil
		}
	}
	return nil, fmt.Errorf("登录成功但未获取到 cookie")
}

// readEdgeTunnel 读取远程 ADD.txt 内容（≤1MiB），返回 TrimSpace 后的文本。
func readEdgeTunnel(ctx context.Context, client *http.Client, host string, cookie *http.Cookie) (string, error) {
	readURL := fmt.Sprintf("%s/admin/ADD.txt?_t=%d", host, time.Now().Unix())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, readURL, nil)
	if err != nil {
		return "", err
	}
	req.AddCookie(cookie)
	req.Header.Set("Cache-Control", "no-cache, no-store, must-revalidate")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, edgeTunnelReadLimit))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// writeEdgeTunnel 以 text/plain 上传内容，并校验返回 JSON 的 success 为 true。
func writeEdgeTunnel(ctx context.Context, client *http.Client, host string, cookie *http.Cookie, content string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, host+"/admin/ADD.txt", strings.NewReader(content))
	if err != nil {
		return err
	}
	req.AddCookie(cookie)
	req.Header.Set("Content-Type", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, edgeTunnelErrorBodyLimit))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("上传失败 %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(data, &result); err != nil || !result.Success {
		return fmt.Errorf("上传返回异常: %s", strings.TrimSpace(string(data)))
	}
	return nil
}
