package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// maxLogFieldBytes 是写入日志前单个字段的最大字节数，避免超长或恶意字段
// 撑爆日志行；超出部分直接截断。
const maxLogFieldBytes = 128

// Options 是 Server 的构造参数。
//
// 所有依赖以字段注入，Server 不读取任何包级全局状态。
type Options struct {
	// Registry 是消息处理器注册表；为 nil 时内部创建空注册表。
	Registry *Registry
	// Authenticator 是可选鉴权钩子；返回非 nil 错误时拒绝升级（401）。
	// 默认 nil 表示不鉴权，因此调用方应仅监听回环地址或自行提供钩子。
	Authenticator func(*http.Request) error
	// Logf 是可选日志回调，格式同 fmt.Printf；nil 时静默丢弃日志。
	Logf func(format string, args ...any)
	// OnConnect 在连接登记成功后调用，可用于发送欢迎消息或登记会话。
	OnConnect func(*Client)
	// OnDisconnect 在连接读循环结束、关闭连接前调用。
	OnDisconnect func(*Client)

	// writeTimeout 是单条消息写超时，仅供包内测试注入；<=0 时使用
	// defaultWriteTimeout。未导出以避免装配层依赖内部调优参数。
	writeTimeout time.Duration
	// readLimit 是单帧读取上限，仅供包内测试注入；<=0 时使用 defaultReadLimit。
	// 未导出以避免装配层依赖内部调优参数。
	readLimit int64
	// forceClose 是 Shutdown 超时后的强制关闭动作，仅供包内测试注入以观测
	// 该分支；nil 时使用默认的 Client.closeNow。未导出以避免装配层替换。
	forceClose func(*Client)
}

// Server 是 WebSocket 接入层服务。
//
// 职责：HTTP 升级、每连接读循环、信封解析、注册表分发、错误回写、panic
// 恢复、广播与优雅关闭。Server 无包级可变状态，可安全并发使用；构造后应
// 长期复用，Shutdown 后不再接受新连接。
type Server struct {
	registry      *Registry
	authenticator func(*http.Request) error
	logf          func(format string, args ...any)
	onConnect     func(*Client)
	onDisconnect  func(*Client)
	writeTimeout  time.Duration
	readLimit     int64
	forceClose    func(*Client)

	baseCtx context.Context
	cancel  context.CancelFunc

	mu      sync.Mutex
	clients map[*Client]struct{}
	closed  bool
	wg      sync.WaitGroup
}

// NewServer 构造 Server。
//
// 内部创建服务级上下文，所有连接上下文均派生于此；Shutdown 会取消该上下文
// 并关闭在途连接。Registry 为 nil 时使用空注册表。写超时取 Options 的内部
// 字段，未设置时使用 defaultWriteTimeout；读上限未设置时使用 defaultReadLimit。
func NewServer(opts Options) *Server {
	registry := opts.Registry
	if registry == nil {
		registry = NewRegistry()
	}
	writeTimeout := opts.writeTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultWriteTimeout
	}
	readLimit := opts.readLimit
	if readLimit <= 0 {
		readLimit = defaultReadLimit
	}
	forceClose := opts.forceClose
	if forceClose == nil {
		forceClose = (*Client).closeNow
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		registry:      registry,
		authenticator: opts.Authenticator,
		logf:          opts.Logf,
		onConnect:     opts.OnConnect,
		onDisconnect:  opts.OnDisconnect,
		writeTimeout:  writeTimeout,
		readLimit:     readLimit,
		forceClose:    forceClose,
		baseCtx:       ctx,
		cancel:        cancel,
		clients:       make(map[*Client]struct{}),
	}
}

// Handler 返回处理 WebSocket 升级的 http.Handler。
//
// 通常挂载到 /ws。鉴权钩子失败返回 401；升级失败由底层库写入 4xx 响应。
// 约定：注册到 Registry 的业务处理器返回的错误文案必须**面向用户**，由
// Server 原样回写到 system/error 的 message；处理器不得在错误文案中携带
// 内部敏感细节（文件绝对路径、令牌、原始网络错误等），此类信息应只写日志。
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.handleUpgrade)
}

// handleUpgrade 完成鉴权与协议升级，并启动独立读循环。
func (s *Server) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "WebSocket 仅支持 GET 升级", http.StatusMethodNotAllowed)
		return
	}
	if s.authenticator != nil {
		if err := s.checkAuth(r); err != nil {
			// 鉴权错误可能含实现细节，写日志前统一转义换行并截断。
			s.log("WS 鉴权失败 addr=%s: %s", r.RemoteAddr, sanitizeLogField(err.Error()))
			http.Error(w, "未授权", http.StatusUnauthorized)
			return
		}
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		// Accept 已向 w 写入 4xx；错误可能包含客户端 Origin，统一脱敏记录。
		s.logUpgradeFailure(r.RemoteAddr, err)
		return
	}

	client := newClient(s.baseCtx, conn, r.RemoteAddr, s.writeTimeout, s.readLimit)
	if !s.addClient(client) {
		// 服务已关闭：不再进行关闭握手，立即释放连接。
		client.closeNow()
		return
	}
	go s.serveClient(client)
}

// logUpgradeFailure 记录升级失败；错误文本（可能含客户端 Origin）先脱敏。
func (s *Server) logUpgradeFailure(addr string, err error) {
	s.log("WS 升级失败 addr=%s: %s", addr, sanitizeLogField(err.Error()))
}

// logReadEnd 记录非正常读取结束；底层错误文本同样先脱敏。
func (s *Server) logReadEnd(addr string, err error) {
	s.log("WS 读取结束 addr=%s: %s", addr, sanitizeLogField(err.Error()))
}

// logBroadcastFailure 记录单连接广播失败；错误文本先脱敏。
func (s *Server) logBroadcastFailure(addr string, err error) {
	s.log("WS 广播失败 addr=%s: %s", addr, sanitizeLogField(err.Error()))
}

// checkAuth 调用鉴权钩子并隔离 panic，钩子 panic 视为鉴权失败。
func (s *Server) checkAuth(r *http.Request) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("鉴权钩子 panic: %v", rec)
		}
	}()
	return s.authenticator(r)
}

// addClient 登记连接并占用一个 WaitGroup 名额，服务已关闭时返回 false。
func (s *Server) addClient(c *Client) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.clients[c] = struct{}{}
	s.wg.Add(1)
	return true
}

// removeClient 从活跃集合中移除连接。
func (s *Server) removeClient(c *Client) {
	s.mu.Lock()
	delete(s.clients, c)
	s.mu.Unlock()
}

// serveClient 运行单连接生命周期：连接/断开钩子与读循环。
func (s *Server) serveClient(c *Client) {
	defer s.wg.Done()
	defer s.removeClient(c)
	defer func() { _ = c.Close() }()

	if s.onConnect != nil {
		s.invokeHook("OnConnect", func() { s.onConnect(c) })
	}
	if s.onDisconnect != nil {
		defer s.invokeHook("OnDisconnect", func() { s.onDisconnect(c) })
	}
	s.readLoop(c)
}

// readLoop 持续读取消息并逐条分发，直到连接关闭或服务取消。
func (s *Server) readLoop(c *Client) {
	ctx := c.Context()
	for {
		_, data, err := c.read(ctx)
		if err != nil {
			// 正常关闭不记为异常；服务取消导致的读取失败也无需刷屏。
			if ctx.Err() == nil && websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				s.logReadEnd(c.RemoteAddr(), err)
			}
			return
		}
		s.handlePayload(ctx, c, data)
	}
}

// handlePayload 解析单条原始消息；非法信封回 system/error 但保持连接。
//
// 信封非法时仍尽力从原始 JSON 中提取字符串 id 并回显，便于客户端把错误
// 关联到发起请求；非字符串或缺失的 id 一律回显空字符串。
func (s *Server) handlePayload(ctx context.Context, c *Client, raw []byte) {
	env, err := ParseEnvelope(raw)
	if err != nil {
		s.replyError(ctx, c, extractStringID(raw), CodeInvalidEnvelope, err)
		return
	}
	s.dispatch(ctx, c, env)
}

// dispatch 调用处理器并把错误映射为 system/error。
//
// 未知类型回显 env.ID；panic 被 recover 后统一为通用错误消息，避免把内部
// 细节泄漏给客户端。普通处理器错误原样回写到 message，因此 Handler 返回的
// 错误文案须面向用户且不含内部敏感细节（见 Handler 文档）。任何路径都不会
// 关闭连接。
func (s *Server) dispatch(ctx context.Context, c *Client, env Envelope) {
	err := s.invokeHandler(ctx, c, env)
	if err == nil {
		return
	}

	// 日志字段来自客户端，先转义换行并截断，避免日志注入与超长行。
	typ := sanitizeLogField(env.Type)
	id := sanitizeLogField(env.ID)
	code := CodeHandlerFailed
	var panicErr *panicError
	switch {
	case errors.As(err, &panicErr):
		code = CodeHandlerPanic
		// 错误文本同样来自处理器，先转义换行并截断，避免日志注入。
		s.log("WS handler panic type=%s id=%s: %s", typ, id, sanitizeLogField(panicErr.Error()))
		err = errors.New("服务器内部错误")
	case errors.Is(err, ErrUnknownMessageType):
		code = CodeUnknownType
		s.log("WS 未知消息类型 type=%s id=%s", typ, id)
	default:
		s.log("WS handler 失败 type=%s id=%s: %s", typ, id, sanitizeLogField(err.Error()))
	}
	s.replyError(ctx, c, env.ID, code, err)
}

// extractStringID 在信封非法时尽力从原始 JSON 中提取字符串 id。
//
// 只接受 JSON 字符串；缺失、非字符串或整体不是 JSON 对象时返回空串。该函数
// 不返回错误，解析失败即视为无 id，用于错误回执的关联提示。
func extractStringID(raw []byte) string {
	var probe struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil || len(probe.ID) == 0 {
		return ""
	}
	var id string
	if err := json.Unmarshal(probe.ID, &id); err != nil {
		return ""
	}
	return id
}

// sanitizeLogField 转义日志字段中的换行并按 maxLogFieldBytes 截断。
//
// 目的是防止客户端可控的 type/id 伪造额外日志行（日志注入）；先替换 \r/\n
// 为字面转义序列，再按字节截断（不保证 UTF-8 边界，仅用于日志展示）。
func sanitizeLogField(s string) string {
	s = strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(s)
	if len(s) > maxLogFieldBytes {
		s = s[:maxLogFieldBytes]
	}
	return s
}

// invokeHandler 调用注册表分发并 recover 处理器 panic。
func (s *Server) invokeHandler(ctx context.Context, c *Client, env Envelope) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &panicError{value: r}
		}
	}()
	return s.registry.Dispatch(ctx, c, env)
}

// replyError 向连接回写 system/error；写失败只记录，不影响读循环。
func (s *Server) replyError(ctx context.Context, c *Client, id, code string, err error) {
	if sendErr := c.Send(ctx, NewSystemErrorFrom(id, code, err)); sendErr != nil && ctx.Err() == nil {
		s.log("WS 回写错误失败 addr=%s: %s", c.RemoteAddr(), sanitizeLogField(sendErr.Error()))
	}
}

// Broadcast 向当前所有活跃连接发送同一信封。
//
// 遍历前在锁内复制连接快照，发送在锁外进行；单连接写由 Client.writeMu
// 串行化，因此 Broadcast 与其他 Send 并发安全。发送失败仅记录日志，不
// 中断对其他连接的广播。
func (s *Server) Broadcast(ctx context.Context, env Envelope) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	clients := make([]*Client, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()

	for _, c := range clients {
		if err := c.Send(ctx, env); err != nil && ctx.Err() == nil {
			s.logBroadcastFailure(c.RemoteAddr(), err)
		}
	}
}

// Shutdown 优雅关闭服务：停止接受新连接，先向在途连接发送正常关闭帧，再取消
// 服务上下文，并等待读循环退出。
//
// 关闭顺序很关键：先完成 Client.Close（发送 1000 正常关闭帧）再取消基上下文。
// 若先取消，连接级上下文取消会触发底层库硬关闭 TCP，对端只能看到 EOF/异常
// 关闭码。ctx 控制等待上限；超时后取消基上下文并异步发起对在途连接的强制关闭
// （默认 Client.closeNow），返回 ctx.Err()。Shutdown 可重复调用。关闭完成后
// Server 不可复用。
//
// 超时强关为 best-effort，仅作用于底层连接：Shutdown 超时前通常已并发发起正常
// Client.Close 并占用底层库的关闭状态，此时默认的 Client.closeNow 往往只是等待
// 已在进行的正常关闭，无法提前关闭 TCP，也不会终止处理器 goroutine。处理器需
// 自行响应 ctx 或最终返回，因此可能短暂残留（有界于处理器实现）。该钩子主要作为
// 观测与兜底缝；Shutdown 仍严格遵守 ctx 截止时间，返回时强关未必已完成，可能
// 晚到且有界。这是已知的、可接受的退出行为。
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	s.closed = true
	clients := make([]*Client, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()

	// 并发执行正常关闭握手；受下方 ctx 截止时间与各连接内部写/关闭超时约束。
	var closeWG sync.WaitGroup
	for _, c := range clients {
		closeWG.Add(1)
		go func(c *Client) {
			defer closeWG.Done()
			_ = c.Close()
		}(c)
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		// 所有读循环已退出，正常关闭完成后再取消基上下文。
		closeWG.Wait()
		s.cancel()
		return nil
	case <-ctx.Done():
		// 超时：取消基上下文并在独立 goroutine 中发起 best-effort 强关。实测当
		// 正常 Close 已在进行、CloseNow 进入 waitGoroutines 时可能阻塞数秒，同步
		// 调用会拖住 Shutdown 返回；因此异步发起，保证超时后尽快返回。
		s.cancel()
		for _, c := range clients {
			go s.forceClose(c)
		}
		return ctx.Err()
	}
}

// invokeHook 调用连接生命周期钩子并隔离 panic，避免拖垮连接 goroutine。
func (s *Server) invokeHook(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			// panic 值可能来自业务代码，统一脱敏后再写日志。
			s.log("WS %s 钩子 panic: %s", name, sanitizeLogField(fmt.Sprint(r)))
		}
	}()
	fn()
}

// log 在配置了日志回调时输出日志。
func (s *Server) log(format string, args ...any) {
	if s.logf != nil {
		s.logf(format, args...)
	}
}

// panicError 承载处理器 panic 的值，供 dispatch 区分错误码。
type panicError struct {
	value any
}

// Error 实现 error 接口；消息仅用于日志，不直接下发客户端。
func (e *panicError) Error() string {
	return fmt.Sprintf("handler panic: %v", e.value)
}
