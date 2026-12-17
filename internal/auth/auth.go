package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// sessionCookieName 是承载会话令牌的 Cookie 名，与 v1 parity。
	sessionCookieName = "session_id"
	// defaultSessionTTL 是未配置或非法会话时长时的回退有效期（720 分钟）。
	defaultSessionTTL = 720 * time.Minute
	// tokenBytes 是会话令牌的随机字节数；hex 编码后为 64 个字符。
	tokenBytes = 32
	// maxLoginBody 是登录请求体上限，避免超大 JSON/表单占用内存。
	maxLoginBody = 64 << 10
	// maxLoginFailures 是同一客户端 IP 在限速窗口内允许的最大连续凭据失败次数；
	// 达到后继续尝试会在窗口内被 429 拒绝（凭据错误本身仍按原逻辑返回）。
	maxLoginFailures = 5
	// loginFailureWindow 是登录失败计数窗口长度；从该窗口内首次失败起算，
	// 到期后计数自动失效恢复登录，不依赖后台定时清理。
	loginFailureWindow = time.Minute
	// maxLoginFailureRecords 是失败记录表的最大条目数，避免大量来源 IP 造成
	// 内存无限增长；达到上限时先清扫过期记录，仍满则淘汰窗口最早的一条。
	maxLoginFailureRecords = 4096
	// loginRateLimitMessage 是触发登录限速时的统一错误文案。
	loginRateLimitMessage = "登录尝试过于频繁，请稍后再试"
)

//go:embed login.html
var loginPageFS embed.FS

// loginPage 是内嵌登录页 HTML（构建期嵌入二进制，不依赖外部文件）。
var loginPage = mustLoginPage()

// mustLoginPage 读取内嵌登录页，缺失时 panic（属构建期错误，编译即可发现）。
func mustLoginPage() []byte {
	data, err := loginPageFS.ReadFile("login.html")
	if err != nil {
		panic("auth: 无法加载内嵌 login.html: " + err.Error())
	}
	return data
}

// Config 是认证器配置。
//
// 仅当 Username 与 Password 同时非空时才启用认证；SessionTTL <= 0 时回退
// 默认 720 分钟。密码以明文保存在内存中比较，不落盘、不哈希。
type Config struct {
	// Username 是管理员用户名。
	Username string
	// Password 是管理员密码明文。
	Password string
	// SessionTTL 是登录会话有效期；<=0 时使用 720 分钟。
	SessionTTL time.Duration
}

// session 是一条内存会话记录。
type session struct {
	// username 是登录用户名，仅用于记录，鉴权只校验令牌是否存在且未过期。
	username string
	// expiresAt 是会话绝对过期时间。
	expiresAt time.Time
}

// loginFailureRecord 是单个客户端 IP 的连续登录失败计数。
type loginFailureRecord struct {
	// count 是当前窗口内累计的凭据失败次数。
	count int
	// windowStart 是当前窗口起点（首次失败时间），到期后计数自动失效。
	windowStart time.Time
}

// Authenticator 负责 Web 登录、会话与鉴权。
//
// 并发约束：sessions 由 mu 保护，所有读写（创建/校验/删除）都必须持锁；
// 令牌校验在锁内完成过期删除，避免并发下的过期泄漏。loginFailures 由
// 独立的 limitMu 保护，避免登录限速的高频失败写入与正常会话校验互相争锁。
// 生命周期：会话与限速计数仅存于进程内存，重启后全部失效（有意差异，见迁移文档）。
type Authenticator struct {
	// username 与 password 是期望凭据；两者同时非空才启用认证。
	username string
	password string
	// ttl 是会话有效期（已归一化为正数）。
	ttl time.Duration
	// now 返回当前时间，便于测试注入；生产固定为 time.Now。
	now func() time.Time
	// mu 保护 sessions。
	mu sync.Mutex
	// sessions 以令牌为键保存会话。
	sessions map[string]session
	// limitMu 保护 loginFailures 与 lastFailureSweep。
	limitMu sync.Mutex
	// loginFailures 以客户端 IP 为键保存连续失败计数；条目数受
	// maxLoginFailureRecords 限制，过期窗口在访问或清扫时惰性删除。
	loginFailures map[string]loginFailureRecord
	// lastFailureSweep 是上次全表清扫过期记录的时间，限制清扫频率避免每次
	// 失败都 O(n) 扫描。
	lastFailureSweep time.Time
}

// New 构造认证器并归一化会话时长。
//
// 参数 cfg 中的空用户名/密码表示不启用认证；SessionTTL <= 0 回退 720 分钟。
// 返回的认证器始终非 nil，可直接用于中间件与登录/登出处理器。
func New(cfg Config) *Authenticator {
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	return &Authenticator{
		username:      cfg.Username,
		password:      cfg.Password,
		ttl:           ttl,
		now:           time.Now,
		sessions:      make(map[string]session),
		loginFailures: make(map[string]loginFailureRecord),
	}
}

// Enabled 报告是否启用认证：用户名与密码同时非空。
//
// 对 nil 接收者返回 false，便于装配层缺省时按“未启用”放行。
func (a *Authenticator) Enabled() bool {
	return a != nil && a.username != "" && a.password != ""
}

// Middleware 返回保护 next 的认证中间件。
//
// 未启用认证时直接放行；已登录（有效会话 Cookie）放行；否则：
//   - WebSocket 升级请求（路径 /ws 或带 Upgrade: websocket）返回 401，**不重定向**，
//     避免 WS 客户端拿到 HTML 登录页；
//   - 其余页面请求 302 跳转 /auth/login。
//
// 中间件本身无共享可变状态，可安全复用于多个路由。
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.Enabled() || a.authenticated(r) {
			next.ServeHTTP(w, r)
			return
		}
		if wantsWebSocket(r) {
			http.Error(w, "未授权", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/auth/login", http.StatusFound)
	})
}

// wantsWebSocket 判断请求是否为 WebSocket 升级或 /ws 路径。
func wantsWebSocket(r *http.Request) bool {
	return r.URL.Path == "/ws" || strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// authenticated 报告请求是否携带有效会话；认证未启用时恒为 true。
func (a *Authenticator) authenticated(r *http.Request) bool {
	if !a.Enabled() {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return a.validateSession(c.Value)
}

// LoginHandler 返回 /auth/login 处理器，支持 GET 展示登录页与 POST 登录。
//
// GET：已登录或未启用认证时 302 "/"，否则返回内嵌登录页（200）。
// POST：见 handleLoginPost。
// 其它方法返回 405。
func (a *Authenticator) LoginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.Enabled() {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if a.authenticated(r) {
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write(loginPage)
		case http.MethodPost:
			a.handleLoginPost(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		}
	})
}

// handleLoginPost 校验凭据并建立会话。
//
// 支持 JSON（Content-Type: application/json，body {"username","password"}）与
// 表单（application/x-www-form-urlencoded）。成功时设置会话 Cookie：JSON 返回
// 200 {"status":"ok"}，表单 302 "/"。失败响应按请求类型区分：JSON 返回 401；
// 表单 302 /auth/login?error=1。请求格式错误时 JSON 返回 400、表单同样 302
// ?error=1；内部创建会话失败时 JSON 返回 500、表单直接返回 500 错误文本。
// 凭据比较使用 crypto/subtle 常量时间比较，且用户名与密码都比较、不短路。
//
// 限速原子性：先解析请求体（格式错误直接 400/302，不计入失败），再把“限速检查
// 与失败计数预占”放进同一个 limitMu 临界区：未达 maxLoginFailures 时预占一个
// 失败名额后放行凭据校验，使并发错误凭据请求中最多 maxLoginFailures 个进入校验
// 并返回 401，其余直接 429，避免“先检查后记录”的 TOCTOU 让并发突破上限。预占
// 计数含在途请求，凭据正确时立即清零（合法登录在未满阈值时不会被误挡）；格式
// 错误（400）不预占。限速期间仍先解析请求体，但不校验凭据、不创建或清除会话，
// 继续尝试直接返回 429（JSON 错误体 / 表单 429 登录页 HTML 并保留状态码与重试提示）。
func (a *Authenticator) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	isJSON := isJSONRequest(r)
	user, pass, ok := parseCredentials(w, r, isJSON)
	if !ok {
		a.loginFailure(w, r, isJSON, http.StatusBadRequest, "请求格式错误")
		return
	}
	client := clientAddress(r)
	// 限速检查与失败计数预占原子完成；预占名额在本次凭据校验失败时即代表该次
	// 失败，成功后由 resetLoginFailures 清零，无需再次加锁记录。
	if retryAfter, blocked := a.reserveLoginAttempt(client); blocked {
		a.writeLoginRateLimited(w, isJSON, retryAfter)
		return
	}
	// 同时比较用户名与密码，避免因短路导致的可观察时序差异。
	userOK := constantTimeEqual(strings.TrimSpace(user), a.username)
	passOK := constantTimeEqual(pass, a.password)
	if !userOK || !passOK {
		// 登录失败时清除旧会话，避免沿用登录前可能残留的会话。
		a.deleteSessionFromRequest(r)
		a.clearSessionCookie(w, r)
		a.loginFailure(w, r, isJSON, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	// 凭据正确即清除该 IP 的失败计数（含本次预占名额），避免历史失败影响后续正常登录。
	a.resetLoginFailures(client)
	// 登录成功前先废弃旧会话，避免同一浏览器留下多条有效会话。
	a.deleteSessionFromRequest(r)
	token, expiresAt, err := a.createSession(strings.TrimSpace(user))
	if err != nil {
		a.loginFailure(w, r, isJSON, http.StatusInternalServerError, "创建登录会话失败")
		return
	}
	a.setSessionCookie(w, r, token, expiresAt)
	if isJSON {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// LogoutHandler 返回 /auth/logout 处理器：仅接受 POST，删除会话、清 Cookie 并
// 302 /auth/login。
//
// 拒绝 GET/HEAD 等其它方法（405 且设置 Allow: POST），且不得删除会话或下发
// 清除 Cookie，避免跨站图片/链接触发的强制登出（logout CSRF）。其它方法不区分
// 认证是否启用，一律 405，保证路由语义一致。
func (a *Authenticator) LogoutHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		a.deleteSessionFromRequest(r)
		a.clearSessionCookie(w, r)
		http.Redirect(w, r, "/auth/login", http.StatusFound)
	})
}

// clientAddress 提取用于登录限速的客户端标识：优先取 RemoteAddr 的主机部分，
// 解析失败时退回去空白的原始字符串，空值统一记为 "unknown"。
//
// 不使用 X-Forwarded-For 等可伪造头，避免客户端随意轮换头部绕过限速；
// 若部署在反向代理后所有请求共享代理地址，属已知取舍。
func clientAddress(r *http.Request) string {
	raw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if host != "" {
			return host
		}
	}
	if raw == "" {
		return "unknown"
	}
	return raw
}

// reserveLoginAttempt 原子地检查限速并为当前请求预占一个失败名额。
//
// 返回 blocked=true 与建议重试等待时长表示该客户端在本窗口内已达到
// maxLoginFailures，本次请求不得进入凭据校验；返回 false 时调用方已获得一个
// 预占名额（计数 +1，含在途请求）。
//
// 并发与内存约束：全程持有 limitMu，且不在此锁内执行任何 I/O 或凭据校验，
// 避免持锁耗时操作。窗口过期时重建记录并从 1 开始；周期性（窗口粒度）清扫
// 全表过期条目；新增记录达到 maxLoginFailureRecords 上限时再次清扫，仍满则
// 淘汰窗口起点最早的一条，保证内存有界。失败计数封顶于 maxLoginFailures。
//
// 语义说明：预占计数把“正在校验中”的请求也计入在途名额，因此并发错误凭据
// 请求中最多 maxLoginFailures 个进入校验，其余立即 429，消除检查与记录分离
// 导致的 TOCTOU；凭据正确的请求随后调用 resetLoginFailures 清零（含本次预占），
// 未满阈值的合法登录不会被误挡。
func (a *Authenticator) reserveLoginAttempt(client string) (time.Duration, bool) {
	now := a.now()
	a.limitMu.Lock()
	defer a.limitMu.Unlock()
	// 每隔一个窗口最多全表清扫一次；首次调用因零值时间也会触发（表通常为空）。
	if now.Sub(a.lastFailureSweep) >= loginFailureWindow {
		a.sweepLoginFailuresLocked(now)
		a.lastFailureSweep = now
	}
	rec, ok := a.loginFailures[client]
	if ok {
		elapsed := now.Sub(rec.windowStart)
		if elapsed >= loginFailureWindow {
			delete(a.loginFailures, client)
			ok = false
		} else if rec.count >= maxLoginFailures {
			retry := loginFailureWindow - elapsed
			if retry > loginFailureWindow {
				retry = loginFailureWindow
			}
			return retry, true
		}
	}
	if !ok {
		if len(a.loginFailures) >= maxLoginFailureRecords {
			a.sweepLoginFailuresLocked(now)
			if len(a.loginFailures) >= maxLoginFailureRecords {
				a.evictOldestLoginFailureLocked()
			}
		}
		rec = loginFailureRecord{windowStart: now}
	}
	if rec.count < maxLoginFailures {
		rec.count++
	}
	a.loginFailures[client] = rec
	return 0, false
}

// sweepLoginFailuresLocked 删除所有过期窗口的登录失败记录；调用方必须持 limitMu。
func (a *Authenticator) sweepLoginFailuresLocked(now time.Time) {
	for key, rec := range a.loginFailures {
		if now.Sub(rec.windowStart) >= loginFailureWindow {
			delete(a.loginFailures, key)
		}
	}
}

// evictOldestLoginFailureLocked 淘汰窗口起点最早的一条记录；调用方必须持
// limitMu，且通常在表满且无可清扫条目时调用，用于给新 IP 腾出位置。
func (a *Authenticator) evictOldestLoginFailureLocked() {
	var oldestKey string
	var oldest time.Time
	first := true
	for key, rec := range a.loginFailures {
		if first || rec.windowStart.Before(oldest) {
			oldestKey = key
			oldest = rec.windowStart
			first = false
		}
	}
	if !first {
		delete(a.loginFailures, oldestKey)
	}
}

// resetLoginFailures 清除指定客户端的失败记录，成功登录后调用。
func (a *Authenticator) resetLoginFailures(client string) {
	a.limitMu.Lock()
	delete(a.loginFailures, client)
	a.limitMu.Unlock()
}

// writeLoginRateLimited 输出登录限速响应。
//
// JSON 返回 429 与 {"status":"error","message":...}；表单返回 429 状态码 + 完整
// 登录页 HTML（不是 302 丢失状态码，也不是裸文本），通过专用占位注入
// role="alert" 的限速提示（区别于 ?error=1 的“用户名或密码错误”），且不创建
// 会话、不设置 Cookie。统一设置 Retry-After（秒，向上取整且至少 1）与
// Cache-Control: no-store。
func (a *Authenticator) writeLoginRateLimited(w http.ResponseWriter, isJSON bool, retryAfter time.Duration) {
	seconds := retryAfterSeconds(retryAfter)
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	if isJSON {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"status":  "error",
			"message": loginRateLimitMessage,
		})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write(renderLoginRateLimitedPage(seconds))
}

// loginRateLimitPlaceholder 是 login.html 中用于注入限速提示的专用占位注释。
const loginRateLimitPlaceholder = "<!--AUTH_RATE_LIMIT_ALERT-->"

// renderLoginRateLimitedPage 返回带限速提示的登录页 HTML。
//
// 服务端在固定占位处注入 role="alert" 提示（含重试秒数），不依赖 URL 查询参数
// 或前端脚本，确保 429 响应直接可读；文案由固定常量与整数秒数拼成，无用户输入，
// 不存在 HTML 注入风险。
func renderLoginRateLimitedPage(retrySeconds int) []byte {
	alert := `<div class="error" id="rateLimitAlert" role="alert">` +
		loginRateLimitMessage + `（请在 ` + strconv.Itoa(retrySeconds) + ` 秒后重试）。</div>`
	return []byte(strings.Replace(string(loginPage), loginRateLimitPlaceholder, alert, 1))
}

// retryAfterSeconds 将等待时长向上取整为至少 1 秒的 Retry-After 值。
func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	secs := int((d + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

// isJSONRequest 判断请求 Content-Type 是否为 JSON（忽略 charset 等参数）。
func isJSONRequest(r *http.Request) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	return ct == "application/json"
}

// parseCredentials 解析 JSON 或表单凭据；解析失败返回 ok=false。
//
// 表单请求经 http.MaxBytesReader 限制请求体大小后 ParseForm。JSON 请求同样限流。
func parseCredentials(w http.ResponseWriter, r *http.Request, isJSON bool) (user, pass string, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if isJSON {
		var payload struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			return "", "", false
		}
		return payload.Username, payload.Password, true
	}
	if err := r.ParseForm(); err != nil {
		return "", "", false
	}
	return r.FormValue("username"), r.FormValue("password"), true
}

// loginFailure 按请求类型返回登录失败响应。
//
// JSON 返回对应状态码与 {"status":"error","message":...}；表单在 4xx 时 302
// /auth/login?error=1，5xx 时直接返回错误文本（无法用查询参数表达内部错误）。
func (a *Authenticator) loginFailure(w http.ResponseWriter, r *http.Request, isJSON bool, status int, message string) {
	if isJSON {
		writeJSON(w, status, map[string]string{"status": "error", "message": message})
		return
	}
	if status >= http.StatusInternalServerError {
		http.Error(w, message, status)
		return
	}
	http.Redirect(w, r, "/auth/login?error=1", http.StatusFound)
}

// writeJSON 以 JSON 写出响应。
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// createSession 生成随机令牌并登记会话，返回令牌与过期时间。
//
// 令牌来自 crypto/rand 的 32 字节，hex 编码为 64 字符，保证不可预测与唯一。
// 持锁登记新会话时顺带清扫已过期条目：过期项只在 validateSession 命中自身
// 令牌时才发现，若不在此扫描，长期不再使用的过期会话会无界堆积。该扫描为
// O(n) 且与登记在同一次持锁内完成，避免额外的锁往返。
func (a *Authenticator) createSession(username string) (string, time.Time, error) {
	token, err := newToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := a.now()
	expiresAt := now.Add(a.ttl)
	a.mu.Lock()
	for tok, s := range a.sessions {
		if !now.Before(s.expiresAt) {
			delete(a.sessions, tok)
		}
	}
	a.sessions[token] = session{username: username, expiresAt: expiresAt}
	a.mu.Unlock()
	return token, expiresAt, nil
}

// newToken 生成 32 字节随机令牌并以 hex 编码返回。
func newToken() (string, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// validateSession 校验令牌存在且未过期；过期令牌在校验时删除。
func (a *Authenticator) validateSession(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[token]
	if !ok {
		return false
	}
	if !now.Before(s.expiresAt) {
		delete(a.sessions, token)
		return false
	}
	return true
}

// deleteSession 删除指定令牌的会话；空令牌无操作。
func (a *Authenticator) deleteSession(token string) {
	if token == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
}

// deleteSessionFromRequest 删除请求 Cookie 中的会话（若有）。
func (a *Authenticator) deleteSessionFromRequest(r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		a.deleteSession(c.Value)
	}
}

// setSessionCookie 写入会话 Cookie。
//
// 固定 Path=/、HttpOnly、SameSite=Lax；Secure 依据 r.TLS 或 X-Forwarded-Proto=https
// 判断（兼容反向代理 TLS 终止）。Expires 与 MaxAge 随会话 TTL；MaxAge 至少为 1 秒，
// 避免亚秒级正 TTL 被截断为 0 而退化成会话 Cookie，与服务端过期时间不一致。
func (a *Authenticator) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secureRequest(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		MaxAge:   max(1, int(a.ttl/time.Second)),
	})
}

// clearSessionCookie 让浏览器立即删除会话 Cookie（Expires=epoch、MaxAge=-1）。
func (a *Authenticator) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secureRequest(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
	})
}

// secureRequest 判断是否应以 Secure 标记 Cookie：直连 TLS 或反向代理声明 https。
func secureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// constantTimeEqual 以常量时间比较两个字符串，长度不同直接返回 false。
//
// 使用 crypto/subtle.ConstantTimeCompare：当长度相同时比较耗时与内容无关，
// 降低通过时序猜测密码的风险。长度不同会提前返回（长度本身不是秘密）。
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
