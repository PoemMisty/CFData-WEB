package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// remote/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeRemoteGitHub 是手动上传到 GitHub 的上行请求。
	TypeRemoteGitHub = "remote/github"
	// TypeRemoteEdgeTunnel 是手动上传到 EdgeTunnel 的上行请求。
	TypeRemoteEdgeTunnel = "remote/edgetunnel"
	// TypeRemoteResult 是上传结果下行事件，负载为 {target, success, message, url?}。
	TypeRemoteResult = "remote/result"
)

// 远端上传目标与固定面向用户文案。
const (
	// remoteTargetGitHub 是 GitHub 上传结果目标标识。
	remoteTargetGitHub = "github"
	// remoteTargetEdgeTunnel 是 EdgeTunnel 上传结果目标标识。
	remoteTargetEdgeTunnel = "edgetunnel"
	// remoteLogScope 是远端上传相关 system/log 的 scope。
	remoteLogScope = "remote"
	// remoteBusyMessage 是已有上传任务在途时的提示。
	remoteBusyMessage = "已有上传任务在进行"
	// remoteGitHubFailedMessage 是 GitHub 上传失败的默认提示。
	remoteGitHubFailedMessage = "GitHub 上传失败，请查看服务端日志"
	// remoteEdgeFailedMessage 是 EdgeTunnel 上传失败的默认提示。
	remoteEdgeFailedMessage = "EdgeTunnel 上传失败，请查看服务端日志"
	// remoteParseFailedMessage 是上传请求解析失败的提示。
	remoteParseFailedMessage = "上传参数解析失败，请查看服务端日志"
	// remoteGitHubSuccessMessage 是 GitHub 上传成功提示。
	remoteGitHubSuccessMessage = "GitHub 上传成功"
	// remoteEdgeSuccessMessage 是 EdgeTunnel 上传成功提示。
	remoteEdgeSuccessMessage = "EdgeTunnel 上传成功"
)

// 远端上传限制与超时。
const (
	// remoteUploadMaxBytes 是读取上传文件的大小上限（8 MiB）。
	remoteUploadMaxBytes = 8 << 20
	// remoteUploadTimeout 是单次上传的整体超时；不绑定连接上下文，断线不取消。
	remoteUploadTimeout = 2 * time.Minute
	// utf8BOMPrefix 是需要从最近 CSV 上传正文中剥离的可选 UTF-8 BOM。
	utf8BOMPrefix = "\xEF\xBB\xBF"
)

// 面向用户的固定错误（不含路径、令牌或原始网络错误）。
var (
	// errNoRecentCSV 表示尚无成功落盘的最近结果 CSV。
	errNoRecentCSV = errors.New("未找到最近结果 CSV，请先完成扫描或测试")
	// errUploadTooLarge 表示上传文件超过 8 MiB 上限。
	errUploadTooLarge = errors.New("上传文件过大")
	// errUploadEmpty 表示上传文件内容为空。
	errUploadEmpty = errors.New("上传文件为空")
	// errProvidedContentEmpty 表示请求显式提供了 content 但正文为空/全空白。
	//
	// 与“字段缺省”区分：缺省时才回退快速文件/重渲染/磁盘 CSV；显式空正文说明前端
	// 筛选后无匹配行，直接返回固定用户错误，避免静默上传其他来源内容。
	errProvidedContentEmpty = errors.New("无匹配结果，无法上传")
	// errGitHubTokenMissing 表示 token 与 tokenFile 都未提供有效 token。
	errGitHubTokenMissing = errors.New("GitHub Token 未配置")
	// errGitHubRepoFormat 表示 repo 不是 owner/repo 形式。
	errGitHubRepoFormat = errors.New("GitHub 仓库格式应为 owner/repo")
	// errQuickUploadMissing 表示 output.github.upload 指定的快速上传文件不存在或无法读取。
	errQuickUploadMissing = errors.New("上传文件不存在或无法读取")
)

// remoteRequestPayload 是 remote/github 与 remote/edgetunnel 的原始负载。
//
// Config 可为空；仅使用其中的 output 覆盖，缺失时回退 Store 当前配置。
// Content 是前端按弹窗内筛选/格式生成的最终上传正文：nil 表示字段缺省，走既有
// 回退链；非 nil 时原样上传（空/全空白返回固定“无匹配结果”错误），从而让弹窗筛选
// 仅影响本次上传。
type remoteRequestPayload struct {
	// Config 是局部配置覆盖原文。
	Config *remoteConfigPatch `json:"config"`
	// Content 是前端生成的上传正文；nil 表示未提供该字段。
	Content *string `json:"content"`
}

// remoteConfigPatch 是上传请求的局部 config 结构，只包含 output。
type remoteConfigPatch struct {
	// Output 是导出与上传配置覆盖；nil 表示未提供。
	Output *config.Output `json:"output"`
}

// remoteResultPayload 是 remote/result 的 data 负载。
type remoteResultPayload struct {
	// Target 是上传目标（github/edgetunnel）。
	Target string `json:"target"`
	// Success 表示上传是否成功。
	Success bool `json:"success"`
	// Message 是面向用户的提示文案。
	Message string `json:"message"`
	// URL 是成功时的下载地址（仅 GitHub）。
	URL string `json:"url,omitempty"`
}

// remoteHandlers 是 remote/ 处理器的实例级状态与可注入依赖。
//
// 所有字段均属于单个注册实例，无包级可变状态；uploadGitHub/uploadEdgeTunnel
// 为测试 seam，默认指向 internal/remote 的真实实现。uploading 用原子标记防止
// 并发上传；网络请求在独立 goroutine 中执行，不阻塞 WS 读循环。
type remoteHandlers struct {
	// ctrl 是全局任务控制器，用于读取最近 CSV 与广播 remote/result。
	ctrl *TaskController
	// store 是配置存储，请求未带 output 时回退其当前值。
	store *config.Store
	// mgr 是管理面运行期代理持有器；每次上传时按当前值构造 HTTP 客户端，
	// 可为 nil（回退直连，便于测试与未注入场景）。
	mgr *proxycfg.Manager
	// logs 是系统日志总线，EdgeTunnel 登录/上传状态经此下发；可为 nil。
	logs *LogHub
	// logf 是服务端内部日志回调，错误细节经脱敏后写服务端日志；可为 nil。
	logf func(string, ...any)
	// uploading 标记是否有上传正在进行，防止并发重复上传。
	uploading atomic.Bool
	// uploadGitHub 执行 GitHub 上传；默认 remote.UploadGitHub。
	uploadGitHub func(context.Context, remote.GitHubOptions) (string, error)
	// uploadEdgeTunnel 执行 EdgeTunnel 上传；默认 remote.UploadEdgeTunnel。
	uploadEdgeTunnel func(context.Context, remote.EdgeTunnelOptions) error
}

// newRemoteHandlers 构造远端上传处理器实例并填充真实实现。
//
// mgr 为管理面运行期代理持有器，可为 nil；注入后每次上传都会按当前值重建
// HTTP 客户端，使 proxy/set 即时生效。
func newRemoteHandlers(ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) *remoteHandlers {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &remoteHandlers{
		ctrl:             ctrl,
		store:            store,
		mgr:              mgr,
		logs:             logs,
		logf:             logf,
		uploadGitHub:     remote.UploadGitHub,
		uploadEdgeTunnel: remote.UploadEdgeTunnel,
	}
}

// RegisterRemoteHandlers 注册 remote/ 命名空间的手动上传处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：全局任务控制器，必须非 nil（读取最近 CSV 并广播结果）；
//   - store：实例级配置存储，必须非 nil；
//   - mgr：管理面运行期代理持有器，可为 nil（回退直连）；
//   - logs：系统日志总线，可为 nil；
//   - logf：可选服务端日志回调；nil 时静默。
//
// 注册 remote/github、remote/edgetunnel 两个上行请求；remote/result 由处理器
// 作为空 id 事件广播下发。任一类型重复注册或参数非法时返回错误，已注册处理器
// 不回滚。
func RegisterRemoteHandlers(reg *Registry, ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) error {
	if reg == nil {
		return errors.New("远端上传处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return errors.New("任务控制器不能为 nil")
	}
	if store == nil {
		return errors.New("配置存储不能为 nil")
	}
	return newRemoteHandlers(ctrl, store, mgr, logs, logf).register(reg)
}

// register 把 remote/github 与 remote/edgetunnel 注册到注册表。
func (h *remoteHandlers) register(reg *Registry) error {
	handlers := []struct {
		typ     string
		handler Handler
	}{
		{TypeRemoteGitHub, func(_ context.Context, _ *Client, env Envelope) error {
			return h.handleGitHub(env)
		}},
		{TypeRemoteEdgeTunnel, func(_ context.Context, _ *Client, env Envelope) error {
			return h.handleEdgeTunnel(env)
		}},
	}
	for _, item := range handlers {
		if err := reg.Register(item.typ, item.handler); err != nil {
			return fmt.Errorf("注册 %s 处理器失败: %w", item.typ, err)
		}
	}
	return nil
}

// handleGitHub 处理 remote/github：解析 output 后异步执行上传。
//
// 本函数运行在 WS 读循环内，必须尽快返回：只做负载解析与并发标记，网络上传在
// goroutine 中用脱离连接的 2 分钟超时上下文执行。已有上传在途时广播固定失败
// 文案；解析失败只写服务端脱敏日志并广播失败，避免前端 pending 悬挂。
func (h *remoteHandlers) handleGitHub(env Envelope) error {
	out, content, err := h.outputFor(env.Data)
	if err != nil {
		logHandlerError(h.logf, TypeRemoteGitHub, env.ID, err)
		h.emit(remoteTargetGitHub, false, remoteParseFailedMessage, "")
		return nil
	}
	if !h.uploading.CompareAndSwap(false, true) {
		h.emit(remoteTargetGitHub, false, remoteBusyMessage, "")
		return nil
	}
	go func() {
		// defer 顺序（LIFO）：cancel → 复位 uploading → recover 并广播失败。
		// 先注册 recover、后注册 Store(false)，确保 panic 时先复位标记再下发结果。
		defer h.recoverUpload(remoteTargetGitHub, remoteGitHubFailedMessage)
		defer h.uploading.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), remoteUploadTimeout)
		defer cancel()
		h.runGitHub(ctx, out, content)
	}()
	return nil
}

// handleEdgeTunnel 处理 remote/edgetunnel：解析 output 后异步执行上传。
//
// 与 handleGitHub 共享并发标记，两个目标同一时刻只允许一个上传。网络上传同样
// 使用脱离连接的 2 分钟超时上下文，不阻塞 WS 读循环。
func (h *remoteHandlers) handleEdgeTunnel(env Envelope) error {
	out, content, err := h.outputFor(env.Data)
	if err != nil {
		logHandlerError(h.logf, TypeRemoteEdgeTunnel, env.ID, err)
		h.emit(remoteTargetEdgeTunnel, false, remoteParseFailedMessage, "")
		return nil
	}
	if !h.uploading.CompareAndSwap(false, true) {
		h.emit(remoteTargetEdgeTunnel, false, remoteBusyMessage, "")
		return nil
	}
	go func() {
		// defer 顺序（LIFO）：cancel → 复位 uploading → recover 并广播失败。
		// 先注册 recover、后注册 Store(false)，确保 panic 时先复位标记再下发结果。
		defer h.recoverUpload(remoteTargetEdgeTunnel, remoteEdgeFailedMessage)
		defer h.uploading.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), remoteUploadTimeout)
		defer cancel()
		h.runEdgeTunnel(ctx, out, content)
	}()
	return nil
}

// runGitHub 执行一次 GitHub 上传并广播结果。
//
// 内容来源优先级：请求携带的 content（前端生成，原样使用）→ output.github.upload
// 快速文件 → 依据配置与内存最近结果重渲染 → 最近落盘 CSV（剥离可选 BOM）。token
// 优先取 output.github.token，为空时读取 tokenFile 并 trim。任何失败只写脱敏
// 服务端日志，广播面向用户的固定文案。
func (h *remoteHandlers) runGitHub(ctx context.Context, out config.Output, provided *string) {
	content, err := h.githubContent(out, provided)
	if err != nil {
		h.failUpload(remoteTargetGitHub, err, remoteGitHubFailedMessage)
		return
	}
	token, err := resolveGitHubToken(out.GitHub)
	if err != nil {
		h.failUpload(remoteTargetGitHub, err, remoteGitHubFailedMessage)
		return
	}
	owner, repo, err := splitGitHubRepo(out.GitHub.Repo)
	if err != nil {
		h.failUpload(remoteTargetGitHub, err, remoteGitHubFailedMessage)
		return
	}
	// 每次上传按当前运行期代理重建客户端，使 proxy/set 即时生效；超时与
	// remote.DefaultClient 对齐为 20s，避免任务因异常上游永久挂起。
	client := managementHTTPClient(h.mgr, 20*time.Second, h.logf, resolverFromStore(h.store))
	defer client.CloseIdleConnections()
	url, err := h.uploadGitHub(ctx, remote.GitHubOptions{
		Token:   token,
		Owner:   owner,
		Repo:    repo,
		Branch:  out.GitHub.Branch,
		Path:    out.GitHub.Path,
		Message: out.GitHub.Message,
		Content: content,
		Client:  client,
	})
	if err != nil {
		h.logf("WS remote/github 上传失败: %s", sanitizeLogField(err.Error()))
		h.emit(remoteTargetGitHub, false, remoteGitHubFailedMessage, "")
		return
	}
	h.emit(remoteTargetGitHub, true, remoteGitHubSuccessMessage, url)
}

// runEdgeTunnel 执行一次 EdgeTunnel 上传并广播结果。
//
// 内容来源优先级：请求携带的 content（前端生成，原样使用）→ 依据配置与内存最近
// 结果重渲染 → 最近落盘 CSV（剥离可选 BOM）；OnStatus 的 legacy 中文状态经
// system/log 下发。失败只写脱敏服务端日志并广播固定文案，不暴露密码/原始错误。
func (h *remoteHandlers) runEdgeTunnel(ctx context.Context, out config.Output, provided *string) {
	content, err := h.edgeContent(out, provided)
	if err != nil {
		h.failUpload(remoteTargetEdgeTunnel, err, remoteEdgeFailedMessage)
		return
	}
	client := managementHTTPClient(h.mgr, 20*time.Second, h.logf, resolverFromStore(h.store))
	defer client.CloseIdleConnections()
	err = h.uploadEdgeTunnel(ctx, remote.EdgeTunnelOptions{
		Host:     out.EdgeTunnel.Host,
		Password: out.EdgeTunnel.Password,
		Content:  content,
		Mode:     out.EdgeTunnel.Mode,
		Client:   client,
		OnStatus: func(message string) {
			h.logs.Log(LogLevelInfo, remoteLogScope, message)
		},
	})
	if err != nil {
		h.logf("WS remote/edgetunnel 上传失败: %s", sanitizeLogField(err.Error()))
		h.emit(remoteTargetEdgeTunnel, false, remoteEdgeFailedMessage, "")
		return
	}
	h.emit(remoteTargetEdgeTunnel, true, remoteEdgeSuccessMessage, "")
}

// githubContent 解析 GitHub 上传正文。
//
// 优先级：
//  1. 请求携带的 content 字段（前端生成）：非 nil 时原样使用，空/全空白返回固定错误；
//  2. output.github.upload 非空时读取服务端快速上传文件（按原字节，支持 ~/ 展开）；
//  3. 依据配置与内存最近结果重渲染（应用数值过滤）；
//  4. 回退最近成功落盘 CSV（剥离 BOM，内存缺失时回退磁盘候选）。
//
// 快速文件不存在/无法读取返回 errQuickUploadMissing；为空/超限返回对应固定错误。
// 回退磁盘 CSV 时若启用了数值过滤，会记录一条“过滤未应用”的服务端日志。
func (h *remoteHandlers) githubContent(out config.Output, provided *string) (string, error) {
	if content, ok, err := resolveProvidedContent(provided); ok || err != nil {
		return content, err
	}
	if path := strings.TrimSpace(out.GitHub.Upload); path != "" {
		data, err := readRemoteFile(expandHomePath(path))
		if err != nil {
			// 缺失映射为面向用户的固定 sentinel；其它读取错误保留通用回退。
			if errors.Is(err, os.ErrNotExist) {
				return "", errQuickUploadMissing
			}
			return "", err
		}
		// 仅剥离 BOM 做空判断；上传仍按原始字节发送。避免仅含 BOM 的文件被当作非空。
		if len(bytes.TrimSpace(bytes.TrimPrefix(data, []byte(utf8BOMPrefix)))) == 0 {
			return "", errUploadEmpty
		}
		return string(data), nil
	}
	if content, ok := h.renderConfiguredContent(out); ok {
		return content, nil
	}
	return h.latestCSVContent(out)
}

// edgeContent 解析 EdgeTunnel 上传正文。
//
// 与 GitHub 类似，但没有“快速上传文件”一步：请求 content（非 nil）→ 内存重渲染 → 落盘 CSV。
func (h *remoteHandlers) edgeContent(out config.Output, provided *string) (string, error) {
	if content, ok, err := resolveProvidedContent(provided); ok || err != nil {
		return content, err
	}
	if content, ok := h.renderConfiguredContent(out); ok {
		return content, nil
	}
	return h.latestCSVContent(out)
}

// resolveProvidedContent 处理请求携带的上传正文。
//
// nil 表示字段缺省（第二个返回值为 false），调用方继续走快速文件/重渲染/磁盘回退；
// 非 nil 时原样使用。超限返回 errUploadTooLarge；显式空/全空白返回
// errProvidedContentEmpty（“无匹配结果，无法上传”），不再静默回退。
func resolveProvidedContent(provided *string) (string, bool, error) {
	if provided == nil {
		return "", false, nil
	}
	if len(*provided) > remoteUploadMaxBytes {
		return "", true, errUploadTooLarge
	}
	if strings.TrimSpace(*provided) == "" {
		return "", true, errProvidedContentEmpty
	}
	return *provided, true, nil
}

// renderConfiguredContent 依据请求覆盖后的配置与内存最近结果重渲染上传正文。
//
// 返回 false 表示内存无最近结果或渲染失败，调用方应继续回退磁盘 CSV。请求仅覆盖
// output，其余配置（如 scan.mode、nsb.compact）沿用 Store 当前值。
func (h *remoteHandlers) renderConfiguredContent(out config.Output) (string, bool) {
	if h.ctrl == nil || h.ctrl.results == nil {
		return "", false
	}
	cfg := h.store.Get()
	cfg.Output = out
	return h.ctrl.results.renderLatest(cfg)
}

// hasActiveNumericFilter 判断导出配置是否启用了任一数值过滤。
func hasActiveNumericFilter(e config.Export) bool {
	if e.LatencyMax != nil && *e.LatencyMax > 0 {
		return true
	}
	if e.LossMax != nil {
		return true
	}
	return e.SpeedMin != nil && *e.SpeedMin > 0
}

// latestCSVContent 读取最近结果 CSV 正文并剥离可选 UTF-8 BOM。
//
// 优先取内存 resultStore 的最近成功 artifact；当内存 artifact 缺失或文件读取失败
// （如进程重启后内存为空）时，回退到磁盘上以**配置中真正写盘用的**
// output.export.file 基名计算的官方测试/官方扫描/非标三个候选（请求 out.Export.File
// 仅在配置基名为空时兜底），取 ModTime 最新者（时间相同 prefer test → scan → nsb）。
// 旧版 <file>-official.csv 已不再参与回退。读取失败/为空/超限
// 沿用既有错误语义：文件丢失或为空返回 errNoRecentCSV，超过 8 MiB 返回
// errUploadTooLarge。
func (h *remoteHandlers) latestCSVContent(out config.Output) (string, error) {
	if artifact, ok := h.ctrl.results.latestArtifact(); ok && strings.TrimSpace(artifact.path) != "" {
		content, err := readCSVContent(artifact.path)
		if err == nil {
			return content, nil
		}
		if errors.Is(err, errUploadTooLarge) {
			return "", err
		}
		// 内存 artifact 存在但文件已丢失/为空时继续尝试磁盘候选。
	}
	path, ok := latestCSVOnDisk(h.latestCSVBase(out))
	if !ok {
		return "", errNoRecentCSV
	}
	// 内存无最近结果（如进程重启后），只能回退磁盘旧 CSV；此时无法再按本次配置
	// 的数值阈值过滤，记录一条脱敏日志便于排查“上传内容未过滤”。
	if hasActiveNumericFilter(out.Export) {
		h.logf("WS remote 上传回退磁盘 CSV，未应用数值过滤 (latencyMax/lossMax/speedMin)")
	}
	return readCSVContent(path)
}

// latestCSVBase 返回磁盘回退使用的文件名基名。
//
// store 非 nil 时**始终**返回配置中真正写盘的 output.export.file（即使为空；空基名
// 由 resultCSVFilename 回退到 cfdata-scan/cfdata-test/cfdata-nsb），不再用请求值兜底，避免
// 请求覆盖与真实落盘位置不一致。仅 store 为 nil 时才回退请求 out.Export.File。
func (h *remoteHandlers) latestCSVBase(out config.Output) string {
	if h.store != nil {
		return h.store.Get().Output.Export.File
	}
	return out.Export.File
}

// readCSVContent 读取 CSV 文件并剥离可选 UTF-8 BOM；空内容返回 errNoRecentCSV。
func readCSVContent(path string) (string, error) {
	data, err := readRemoteFile(path)
	if err != nil {
		return "", err
	}
	data = bytes.TrimPrefix(data, []byte(utf8BOMPrefix))
	if len(bytes.TrimSpace(data)) == 0 {
		return "", errNoRecentCSV
	}
	return string(data), nil
}

// latestCSVOnDisk 按 output.export.file 基名计算官方测试/官方扫描/非标候选并返回最新 mtime 文件。
//
// 返回 false 表示三个候选都不存在。候选顺序为 test → scan → nsb，ModTime 相同时
// 优先靠前者（严格 After 比较），便于行为确定并优先使用更完整的官方详细测试 CSV。
func latestCSVOnDisk(file string) (string, bool) {
	candidates := []string{
		resultCSVFilename(file, resultFileSuffixTest),
		resultCSVFilename(file, resultFileSuffixScan),
		resultCSVFilename(file, resultFileSuffixNSB),
	}
	best := ""
	var bestTime time.Time
	for _, candidate := range candidates {
		resolved := runtimepath.Resolve(candidate)
		info, err := os.Stat(resolved)
		if err != nil || info.IsDir() {
			continue
		}
		if best == "" || info.ModTime().After(bestTime) {
			best = resolved
			bestTime = info.ModTime()
		}
	}
	return best, best != ""
}

// outputFor 解析上传请求中的 output 覆盖与可选正文；缺失时回退 Store 当前配置。
//
// 返回的第二个值是前端生成的上传正文指针：nil 表示请求未提供 content 字段。
func (h *remoteHandlers) outputFor(raw json.RawMessage) (config.Output, *string, error) {
	payload, err := decodeRemotePayload(raw)
	if err != nil {
		return config.Output{}, nil, err
	}
	base := h.store.Get().Output
	if payload.Config != nil && payload.Config.Output != nil {
		return *payload.Config.Output, payload.Content, nil
	}
	return base, payload.Content, nil
}

// emit 广播 remote/result 事件。
func (h *remoteHandlers) emit(target string, success bool, message, url string) {
	h.ctrl.broadcast(TypeRemoteResult, remoteResultPayload{
		Target:  target,
		Success: success,
		Message: message,
		URL:     url,
	})
}

// recoverUpload 在异步上传 goroutine panic 时记录脱敏日志并广播固定失败文案。
//
// 必须直接 defer 调用，才能捕获同 goroutine 中 runGitHub/runEdgeTunnel 或注入
// seam 的 panic；原始 panic 文本经 sanitizeLogField 只写服务端日志，客户端只收到
// target 对应的固定文案。无 panic 时为空操作。
func (h *remoteHandlers) recoverUpload(target, fallback string) {
	rec := recover()
	if rec == nil {
		return
	}
	h.logf("WS remote/%s 上传 panic: %s", target, sanitizeLogField(fmt.Sprint(rec)))
	h.emit(target, false, fallback, "")
}

// failUpload 记录脱敏服务端日志并广播面向用户的失败文案。
//
// 已知固定错误直接使用其文案；未知错误使用 target 对应的通用文案，绝不把原始
// 错误下发客户端。
func (h *remoteHandlers) failUpload(target string, err error, fallback string) {
	h.logf("WS remote/%s 上传失败: %s", target, sanitizeLogField(err.Error()))
	message := userFacingUploadError(err)
	if message == "" {
		message = fallback
	}
	h.emit(target, false, message, "")
}

// userFacingUploadError 返回可安全下发的固定错误文案；未知错误返回空串。
func userFacingUploadError(err error) string {
	switch {
	case errors.Is(err, errNoRecentCSV):
		return errNoRecentCSV.Error()
	case errors.Is(err, errUploadTooLarge):
		return errUploadTooLarge.Error()
	case errors.Is(err, errUploadEmpty):
		return errUploadEmpty.Error()
	case errors.Is(err, errProvidedContentEmpty):
		return errProvidedContentEmpty.Error()
	case errors.Is(err, errGitHubTokenMissing):
		return errGitHubTokenMissing.Error()
	case errors.Is(err, errGitHubRepoFormat):
		return errGitHubRepoFormat.Error()
	case errors.Is(err, errQuickUploadMissing):
		return errQuickUploadMissing.Error()
	default:
		return ""
	}
}

// decodeRemotePayload 解析上传请求负载；缺失或 JSON null 视为空负载。
func decodeRemotePayload(raw json.RawMessage) (remoteRequestPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return remoteRequestPayload{}, nil
	}
	var payload remoteRequestPayload
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return remoteRequestPayload{}, fmt.Errorf("解析上传请求负载失败: %w", err)
	}
	return payload, nil
}

// readRemoteFile 读取上传文件，超过 8 MiB 上限返回 errUploadTooLarge。
//
// 先用 os.Stat 拒绝非普通文件（FIFO/设备等）作为快速失败；随后经
// openRegularReadonlyFile（Unix 下带 O_NONBLOCK）打开，避免 Stat→Open 之间路径被
// 替换为 FIFO 时阻塞式 open 永久挂起 goroutine 导致 uploading 无法复位。Open 后
// 再对 file.Stat() 复核是否为普通文件，进一步缩小 TOCTOU 窗口（与结果 CSV/日志
// 下载共用同一 seam）。普通文件按 8 MiB + 1 字节有界读取，避免超大输入导致 OOM。
func readRemoteFile(path string) ([]byte, error) {
	path = runtimepath.Resolve(path)
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("不是常规文件")
	}
	file, err := openRegularReadonlyFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("不是常规文件")
	}
	data, err := io.ReadAll(io.LimitReader(file, remoteUploadMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > remoteUploadMaxBytes {
		return nil, errUploadTooLarge
	}
	return data, nil
}

// resolveGitHubToken 解析 GitHub token：优先内联 token，为空时读取 tokenFile 并 trim。
//
// tokenFile 是客户端可控路径，必须经有 8 MiB 上限的 readRemoteFile 读取，避免
// /dev/zero 或超大文件导致 OOM；任何读取错误（含超限）统一映射为
// errGitHubTokenMissing，对外文案不含文件内容或绝对路径。
func resolveGitHubToken(github config.GitHub) (string, error) {
	if token := strings.TrimSpace(github.Token); token != "" {
		return token, nil
	}
	path := strings.TrimSpace(github.TokenFile)
	if path == "" {
		return "", errGitHubTokenMissing
	}
	data, err := readRemoteFile(expandHomePath(path))
	if err != nil {
		return "", errGitHubTokenMissing
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errGitHubTokenMissing
	}
	return token, nil
}

// splitGitHubRepo 把 owner/repo 拆成两段；格式非法返回 errGitHubRepoFormat。
func splitGitHubRepo(repo string) (string, string, error) {
	parts := strings.Split(strings.TrimSpace(repo), "/")
	if len(parts) != 2 {
		return "", "", errGitHubRepoFormat
	}
	owner := strings.TrimSpace(parts[0])
	name := strings.TrimSpace(parts[1])
	if owner == "" || name == "" {
		return "", "", errGitHubRepoFormat
	}
	return owner, name, nil
}

// expandHomePath 展开开头的 ~ 与 ~/；无法获取用户目录时原样返回。
func expandHomePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return path
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
