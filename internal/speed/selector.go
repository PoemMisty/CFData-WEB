package speed

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// 测速地址可用性探测参数。
const (
	// probeTimeout 是单次可用性探测客户端的兜底超时；实际耗时仍受调用方 ctx 约束。
	probeTimeout = 5 * time.Second
	// probeBytes 是探测时把 URL 中 bytes=<n> 改写成的目标字节数（越小越快返回）。
	probeBytes = "1024"
	// probeReadLimit 是探测读取响应体的上限，读到任意非空字节即视为可用。
	probeReadLimit = 4096
)

// URLStatus 是单个测速地址的可用性状态。
//
// Tested 表示是否已完成一次探测；Available 仅在 Tested 为 true 时有意义。
// 前端据此在“已测且不可用”时追加“（不可用）”标记。
type URLStatus struct {
	// URL 是测速地址原文（内置项与配置/请求携带的自定义项）。
	URL string `json:"url"`
	// Label 是展示标签：CF/内置/自定义。
	Label string `json:"label"`
	// Available 表示探测是否成功（Tested=false 时恒为 false）。
	Available bool `json:"available"`
	// Tested 表示是否已探测过该地址。
	Tested bool `json:"tested"`
}

// StatusPayload 是测速地址可用性快照，连接后作为 `speed/url_status` 下发。
type StatusPayload struct {
	// Ready 表示内置地址是否已完成至少一轮可用性探测。
	Ready bool `json:"ready"`
	// URLs 是内置候选与自定义候选的状态列表，顺序为 CF 官方在前、内置在后，
	// 自定义项追加在末尾。
	URLs []URLStatus `json:"urls"`
}

// Selector 是测速地址可用性探测与自动选源的实例级持有者。
//
// 无包级可变状态；Ensure/Prepare/Resolve/Status 可并发调用。两个内置源（内置
// speed.okl.abrdns.com、CF 官方）在 Ensure 中并行探测且只探测未测项，未测（未知）
// 在自动选源中等价于可用。自定义 extras 仅参与 Status 展示（标记未测），不探测、
// 不参与自动选源。不进行 ISP 探测或移动判定。
type Selector struct {
	// clientFor 返回可用性探测所用的 HTTP 客户端；调用方通常注入管理面代理客户端。
	// 每次探测单独调用，允许返回独立连接池。nil 时使用带兜底超时的默认客户端。
	clientFor func() *http.Client
	// ensureMu 串行化 Ensure，避免并发重复探测同一内置地址。
	ensureMu sync.Mutex
	// mu 保护 ready/status/selected。
	mu sync.RWMutex
	// ready 表示内置地址是否已完成至少一轮探测。
	ready bool
	// status 记录内置地址的探测结果（url → 是否可用）。
	status map[string]bool
	// selected 是当前自动选源结果（默认内置源 OKLURL）。
	selected string
}

// NewSelector 构造测速地址选择器。
//
// 参数 clientFor 为可用性探测的 HTTP 客户端工厂，可为 nil（回退默认客户端）。
// 返回的 Selector 可直接并发使用；调用方应保证 clientFor 返回的客户端支持并发
// 使用或每次返回独立实例。
func NewSelector(clientFor func() *http.Client) *Selector {
	if clientFor == nil {
		// 默认客户端注入统一内嵌根证书池（仅内嵌 CA，不读取或回退系统证书池），
		// 避免可用性探测依赖平台系统信任库。
		clientFor = func() *http.Client {
			return &http.Client{
				Transport: netx.DefaultTransportWithRootCAs(),
				Timeout:   probeTimeout,
			}
		}
	}
	return &Selector{
		clientFor: clientFor,
		status:    make(map[string]bool),
		selected:  OKLURL,
	}
}

// Ensure 探测内置两源中尚未探测的地址（并行、幂等）。
//
// extras 为调用方额外的测速地址，仅用于 Status 展示，不在此探测。ctx 取消或超时会
// 中止在途探测，且**不写入**探测结果、不置 ready，保留未测状态以便后续重探；这避免
// 连接 5s 内关闭/刷新等短命场景把服务端共享 Selector 永久标成“不可用”。重复调用
// 只探测未测项，不重复网络请求。
func (s *Selector) Ensure(ctx context.Context, extras []string) {
	if s == nil {
		return
	}
	s.ensureMu.Lock()
	defer s.ensureMu.Unlock()

	candidates := CandidateURLs()
	s.mu.RLock()
	pending := make([]string, 0, len(candidates))
	for _, url := range candidates {
		if _, tested := s.status[url]; !tested {
			pending = append(pending, url)
		}
	}
	s.mu.RUnlock()

	if len(pending) > 0 {
		// 并行探测，结果先写入独立切片，最后一次性加锁合并，避免每个 goroutine
		// 各自抢锁与在探测期间阻塞 Status/Resolve 读取。
		results := make([]bool, len(pending))
		var wg sync.WaitGroup
		for i, url := range pending {
			wg.Add(1)
			go func(i int, target string) {
				defer wg.Done()
				results[i] = s.probe(ctx, target)
			}(i, url)
		}
		wg.Wait()

		// 取消/超时表示本轮探测未完成；不落盘，保留未测以便后续重探。
		if ctx.Err() != nil {
			return
		}

		s.mu.Lock()
		for i, url := range pending {
			s.status[url] = results[i]
		}
		s.mu.Unlock()
	}

	// 仅在未被取消时标记 ready，避免断连把共享状态固定为“已探测”。
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	s.ready = true
	s.mu.Unlock()
	// extras 仅用于状态展示，Ensure 不探测它们。
	_ = extras
}

// Prepare 执行 Ensure 并按可用性设定自动选源默认值。
//
// 规则：内置源（speed.okl.abrdns.com）优先；内置已测不可用则取官方 CF 默认源
// DefaultURL（若可用或未测）；两者都不可用时回退 DefaultURL。不进行 ISP 探测。
// extras 仅参与 Status 展示。返回值为本次选定的默认地址。
func (s *Selector) Prepare(ctx context.Context, extras []string) string {
	if s == nil {
		return OKLURL
	}
	s.Ensure(ctx, extras)
	selected := s.selectAuto()
	s.mu.Lock()
	s.selected = selected
	s.mu.Unlock()
	return selected
}

// Resolve 把用户输入的测速地址解析为实际使用地址。
//
// 非 auto/空值原样返回（去首尾空白），不做可用性探测或改写；auto/空值返回当前
// 自动选源结果，未 Prepare 过时为内置源 OKLURL。extras 仅保留签名一致性，不参与。
func (s *Selector) Resolve(raw string, extras []string) string {
	value := strings.TrimSpace(raw)
	if !IsAutoURL(value) {
		return value
	}
	_ = extras
	return s.Selected()
}

// Selected 返回当前自动选源地址；未设置或 Selector 为 nil 时回退内置源 OKLURL。
func (s *Selector) Selected() string {
	if s == nil {
		return OKLURL
	}
	s.mu.RLock()
	value := s.selected
	s.mu.RUnlock()
	if strings.TrimSpace(value) == "" {
		return OKLURL
	}
	return value
}

// Status 返回内置地址与 extras 的可用性快照。
//
// 内置地址按 CandidateURLs 顺序在前、extras 去重后在后；extras 只展示为未测，
// 不做探测。extras 中的空串、auto 与重复项会被忽略。
func (s *Selector) Status(extras []string) StatusPayload {
	if s == nil {
		return StatusPayload{}
	}
	candidates := candidateURLs(extras)
	s.mu.RLock()
	ready := s.ready
	entries := make([]URLStatus, 0, len(candidates))
	for _, url := range candidates {
		available, tested := s.status[url]
		entries = append(entries, URLStatus{
			URL:       url,
			Label:     URLStatusLabel(url),
			Available: tested && available,
			Tested:    tested,
		})
	}
	s.mu.RUnlock()
	return StatusPayload{Ready: ready, URLs: entries}
}

// probe 探测单个地址是否可用。
//
// 把 `bytes=<n>` 改写为 1024 以减少下载量；GET 后要求 2xx 且读到至少一个字节。
// 任何错误或 ctx 取消都返回 false（不可用），不回传敏感错误细节。
func (s *Selector) probe(ctx context.Context, rawURL string) bool {
	client := s.clientFor()
	if client == nil {
		return false
	}
	defer client.CloseIdleConnections()
	parsed, err := ParseURL(probeTarget(rawURL), "https")
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false
	}
	// 只读取少量字节判断非空；不限量读取，避免完整下载大文件。
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probeReadLimit))
	return len(body) > 0
}

// selectAuto 按可用性计算自动选源（内置源 OKLURL 优先，不可用回退官方默认源）。
//
// 未测项视为可用；两者均已测不可用时仍回退官方 DefaultURL，保持稳定默认。
func (s *Selector) selectAuto() string {
	if s.availableOrUnknown(OKLURL) {
		return OKLURL
	}
	if s.availableOrUnknown(DefaultURL) {
		return DefaultURL
	}
	return DefaultURL
}

// availableOrUnknown 返回地址是否可用或尚未探测（未测视为可用）。
func (s *Selector) availableOrUnknown(rawURL string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	available, tested := s.status[rawURL]
	return !tested || available
}

// candidateURLs 返回内置候选 + 去重后的自定义 extras（忽略空串与 auto）。
func candidateURLs(extras []string) []string {
	result := CandidateURLs()
	seen := make(map[string]bool, len(result)+len(extras))
	for _, url := range result {
		seen[url] = true
	}
	for _, raw := range extras {
		url := strings.TrimSpace(raw)
		if url == "" || IsAutoURL(url) || seen[url] {
			continue
		}
		seen[url] = true
		result = append(result, url)
	}
	return result
}

// URLStatusLabel 返回测速地址的展示标签：CF/内置/自定义。
//
// 两个内置源使用短标签（CF、内置），不暴露 URL 或“移动”等额外文案；其余为自定义。
func URLStatusLabel(rawURL string) string {
	switch rawURL {
	case DefaultURL:
		return "CF"
	case OKLURL:
		return "内置"
	default:
		return "自定义"
	}
}

// probeTarget 把 URL 中的 `bytes=<n>` 改写为固定小值，减少探测下载量。
//
// 无 `bytes=` 或其后不是数字时原样返回。
func probeTarget(rawURL string) string {
	const marker = "bytes="
	idx := strings.Index(rawURL, marker)
	if idx < 0 {
		return rawURL
	}
	end := idx + len(marker)
	for end < len(rawURL) && rawURL[end] >= '0' && rawURL[end] <= '9' {
		end++
	}
	if end == idx+len(marker) {
		return rawURL
	}
	return rawURL[:idx+len(marker)] + probeBytes + rawURL[end:]
}
