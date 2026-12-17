package auth

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTestAuth 构造启用认证的测试认证器，并返回可变时钟以便控制过期。
//
// 返回的 now 变量可被测试修改，validateSession/createSession 都读取同一时钟，
// 从而在不 sleep 的情况下验证“过期即删除”的不变量。
func newTestAuth(t *testing.T) (*Authenticator, *time.Time) {
	t.Helper()
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := New(Config{Username: "admin", Password: "secret", SessionTTL: time.Hour})
	a.now = func() time.Time { return clock }
	return a, &clock
}

// doAuthRequest 用给定方法、路径与请求体执行 handler，并可携带 Cookie。
func doAuthRequest(t *testing.T, h http.Handler, method, target, body, contentType string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// doAuthRequestFrom 与 doAuthRequest 相同，但可指定 RemoteAddr 用于限速分 IP 测试。
func doAuthRequestFrom(t *testing.T, h http.Handler, method, target, body, contentType string, cookie *http.Cookie, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// findCookie 返回响应中指定名字的 Set-Cookie。
func findCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("响应未设置 Cookie %q", name)
	return nil
}

// TestEnabled 验证仅当用户名与密码同时非空才启用认证，nil 接收者按未启用处理。
func TestEnabled(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// cfg 是认证配置。
		cfg Config
		// want 是期望的启用状态。
		want bool
	}{
		{name: "都为空", cfg: Config{}, want: false},
		{name: "仅用户名", cfg: Config{Username: "u"}, want: false},
		{name: "仅密码", cfg: Config{Password: "p"}, want: false},
		{name: "同时非空", cfg: Config{Username: "u", Password: "p"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := New(tc.cfg).Enabled(); got != tc.want {
				t.Fatalf("Enabled() = %t，期望 %t", got, tc.want)
			}
		})
	}
	var nilAuth *Authenticator
	if nilAuth.Enabled() {
		t.Fatal("nil 认证器应视为未启用")
	}
}

// TestNewNormalizesTTL 验证 SessionTTL <= 0 时回退 720 分钟。
func TestNewNormalizesTTL(t *testing.T) {
	if got := New(Config{}).ttl; got != 720*time.Minute {
		t.Fatalf("默认 TTL = %v，期望 720m", got)
	}
	if got := New(Config{SessionTTL: -time.Second}).ttl; got != 720*time.Minute {
		t.Fatalf("负 TTL 回退 = %v，期望 720m", got)
	}
	if got := New(Config{SessionTTL: 5 * time.Minute}).ttl; got != 5*time.Minute {
		t.Fatalf("显式 TTL = %v，期望 5m", got)
	}
}

// TestMiddlewareDisabledPassesThrough 验证未启用认证时中间件无条件放行。
func TestMiddlewareDisabledPassesThrough(t *testing.T) {
	a := New(Config{})
	called := false
	h := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	rec := doAuthRequest(t, h, http.MethodGet, "/", "", "", nil)
	if !called || rec.Code != http.StatusOK {
		t.Fatalf("未启用认证时应放行，called=%t code=%d", called, rec.Code)
	}
}

// TestMiddlewareUnauthenticated 验证未登录时页面 302、WS 401（不重定向）。
func TestMiddlewareUnauthenticated(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rec := doAuthRequest(t, h, http.MethodGet, "/", "", "", nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("未登录页面请求应 302 /auth/login，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}

	rec = doAuthRequest(t, h, http.MethodGet, "/ws", "", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录 /ws 应 401，实际 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("/ws 不应重定向，实际 Location=%q", loc)
	}
}

// TestLoginPageGET 验证 GET 登录页：未启用 302 /，未登录 200，已登录 302 /。
func TestLoginPageGET(t *testing.T) {
	// 未启用认证：直接跳首页。
	disabled := New(Config{})
	rec := doAuthRequest(t, disabled.LoginHandler(), http.MethodGet, "/auth/login", "", "", nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("未启用时 GET 应 302 /，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 已启用未登录：返回内嵌页面。
	a, _ := newTestAuth(t)
	rec = doAuthRequest(t, a.LoginHandler(), http.MethodGet, "/auth/login", "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("未登录 GET 应 200，实际 %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<form`) || !strings.Contains(body, "登录") {
		t.Fatalf("登录页内容异常: %q", body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("登录页 Content-Type = %q", ct)
	}

	// 已登录：跳首页。
	rec = doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login", "username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	cookie := findCookie(t, rec, sessionCookieName)
	rec = doAuthRequest(t, a.LoginHandler(), http.MethodGet, "/auth/login", "", "", cookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("已登录 GET 应 302 /，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// TestLoginForm 验证表单登录成功 302 / 且失败 302 /auth/login?error=1。
func TestLoginForm(t *testing.T) {
	a, _ := newTestAuth(t)

	ok := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	if ok.Code != http.StatusFound || ok.Header().Get("Location") != "/" {
		t.Fatalf("表单登录成功应 302 /，实际 %d %q", ok.Code, ok.Header().Get("Location"))
	}
	cookie := findCookie(t, ok, sessionCookieName)
	if cookie.Value == "" {
		t.Fatal("登录成功应设置非空会话令牌")
	}

	bad := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=wrong", "application/x-www-form-urlencoded", nil)
	if bad.Code != http.StatusFound || bad.Header().Get("Location") != "/auth/login?error=1" {
		t.Fatalf("表单登录失败应 302 ?error=1，实际 %d %q", bad.Code, bad.Header().Get("Location"))
	}
}

// TestLoginJSON 验证 JSON 登录成功 200 {"status":"ok"}、失败 401、格式错误 400。
func TestLoginJSON(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.LoginHandler()

	ok := doAuthRequest(t, h, http.MethodPost, "/auth/login",
		`{"username":"admin","password":"secret"}`, "application/json", nil)
	if ok.Code != http.StatusOK {
		t.Fatalf("JSON 登录成功应 200，实际 %d", ok.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(ok.Body.Bytes(), &payload); err != nil {
		t.Fatalf("解析成功响应失败: %v", err)
	}
	if payload["status"] != "ok" {
		t.Fatalf("成功响应 status = %q", payload["status"])
	}
	findCookie(t, ok, sessionCookieName)

	bad := doAuthRequest(t, h, http.MethodPost, "/auth/login",
		`{"username":"admin","password":"wrong"}`, "application/json", nil)
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("JSON 登录失败应 401，实际 %d", bad.Code)
	}
	malformed := doAuthRequest(t, h, http.MethodPost, "/auth/login",
		`{not-json`, "application/json", nil)
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("JSON 格式错误应 400，实际 %d", malformed.Code)
	}
}

// TestLoginMethodNotAllowed 验证 GET/POST 之外的方法返回 405。
func TestLoginMethodNotAllowed(t *testing.T) {
	a, _ := newTestAuth(t)
	rec := doAuthRequest(t, a.LoginHandler(), http.MethodPut, "/auth/login", "", "", nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT 应 405，实际 %d", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, POST" {
		t.Fatalf("Allow = %q", allow)
	}
}

// TestCookieFlags 验证会话 Cookie 的 Path/HttpOnly/SameSite 以及 Secure 三态。
func TestCookieFlags(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// tls 表示是否模拟直连 TLS。
		tls bool
		// xfp 是 X-Forwarded-Proto 头。
		xfp string
		// wantSecure 是期望的 Secure 标记。
		wantSecure bool
	}{
		{name: "明文", wantSecure: false},
		{name: "直连 TLS", tls: true, wantSecure: true},
		{name: "反向代理 https", xfp: "https", wantSecure: true},
		{name: "反向代理 HTTPS 大小写", xfp: "HTTPS", wantSecure: true},
		{name: "反向代理 http", xfp: "http", wantSecure: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newTestAuth(t)
			req := httptest.NewRequest(http.MethodPost, "/auth/login",
				strings.NewReader("username=admin&password=secret"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			if tc.xfp != "" {
				req.Header.Set("X-Forwarded-Proto", tc.xfp)
			}
			rec := httptest.NewRecorder()
			a.LoginHandler().ServeHTTP(rec, req)
			c := findCookie(t, rec, sessionCookieName)
			if !c.HttpOnly {
				t.Fatal("Cookie 应 HttpOnly")
			}
			if c.Path != "/" {
				t.Fatalf("Cookie Path = %q", c.Path)
			}
			if c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("Cookie SameSite = %v", c.SameSite)
			}
			if c.Secure != tc.wantSecure {
				t.Fatalf("Cookie Secure = %t，期望 %t", c.Secure, tc.wantSecure)
			}
			if c.MaxAge <= 0 || c.Expires.IsZero() {
				t.Fatalf("Cookie 应带正 MaxAge 与 Expires，实际 MaxAge=%d Expires=%v", c.MaxAge, c.Expires)
			}
		})
	}
}

// TestLogoutClearsSession 验证 POST 登出清 Cookie 并使旧会话失效。
func TestLogoutClearsSession(t *testing.T) {
	a, _ := newTestAuth(t)
	login := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	cookie := findCookie(t, login, sessionCookieName)
	if !a.validateSession(cookie.Value) {
		t.Fatal("登录后会话应有效")
	}

	rec := doAuthRequest(t, a.LogoutHandler(), http.MethodPost, "/auth/logout", "", "", cookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("登出应 302 /auth/login，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}
	cleared := findCookie(t, rec, sessionCookieName)
	if cleared.MaxAge >= 0 {
		t.Fatalf("登出 Cookie 应删除（MaxAge<0），实际 %d", cleared.MaxAge)
	}
	if a.validateSession(cookie.Value) {
		t.Fatal("登出后旧会话应失效")
	}
}

// TestLogoutMethodNotAllowedPreservesSession 验证 GET/PUT 等非 POST 登出返回 405，
// 且不下发 Set-Cookie、不删除既有会话（防止跨站强制登出）。
func TestLogoutMethodNotAllowedPreservesSession(t *testing.T) {
	a, _ := newTestAuth(t)
	login := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	cookie := findCookie(t, login, sessionCookieName)

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete} {
		rec := doAuthRequest(t, a.LogoutHandler(), method, "/auth/logout", "", "", cookie)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s 登出应 405，实际 %d", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "POST" {
			t.Fatalf("%s Allow = %q，期望 POST", method, allow)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s 登出不应下发 Set-Cookie: %v", method, rec.Result().Cookies())
		}
		if !a.validateSession(cookie.Value) {
			t.Fatalf("%s 登出被拒绝后会话应仍有效", method)
		}
	}
}

// TestSessionExpiry 验证过期会话在校验时被删除且失效。
func TestSessionExpiry(t *testing.T) {
	a, clock := newTestAuth(t)
	login := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	cookie := findCookie(t, login, sessionCookieName)
	if !a.validateSession(cookie.Value) {
		t.Fatal("刚创建的会话应有效")
	}
	// 推进到过期后：会话应失效且从 map 中删除。
	*clock = clock.Add(2 * time.Hour)
	if a.validateSession(cookie.Value) {
		t.Fatal("过期会话应失效")
	}
	a.mu.Lock()
	_, exists := a.sessions[cookie.Value]
	a.mu.Unlock()
	if exists {
		t.Fatal("过期会话应从内存中删除")
	}
}

// TestTokenUnique 验证两次登录得到不同的随机令牌。
func TestTokenUnique(t *testing.T) {
	seen := map[string]struct{}{}
	for i := 0; i < 50; i++ {
		token, err := newToken()
		if err != nil {
			t.Fatalf("生成令牌失败: %v", err)
		}
		if len(token) != tokenBytes*2 {
			t.Fatalf("令牌长度 = %d，期望 %d", len(token), tokenBytes*2)
		}
		if _, dup := seen[token]; dup {
			t.Fatal("出现重复令牌")
		}
		seen[token] = struct{}{}
	}
}

// TestConstantTimeEqual 验证常量时间比较的等价语义（用于凭据比较）。
func TestConstantTimeEqual(t *testing.T) {
	cases := []struct {
		// a 是左值。
		a string
		// b 是右值。
		b string
		// want 是期望结果。
		want bool
	}{
		{a: "secret", b: "secret", want: true},
		{a: "secret", b: "secreT", want: false},
		{a: "", b: "", want: true},
		{a: "short", b: "longer", want: false},
		{a: "密码", b: "密码", want: true},
	}
	for _, tc := range cases {
		if got := constantTimeEqual(tc.a, tc.b); got != tc.want {
			t.Fatalf("constantTimeEqual(%q,%q) = %t，期望 %t", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestConcurrentSessions 在并发下创建/校验/删除会话，配合 -race 检测数据竞争。
func TestConcurrentSessions(t *testing.T) {
	a, _ := newTestAuth(t)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, _, err := a.createSession("admin")
			if err != nil {
				t.Errorf("并发创建会话失败: %v", err)
				return
			}
			if !a.validateSession(token) {
				t.Error("并发创建后应可校验")
			}
			a.deleteSession(token)
			_ = a.validateSession(token)
		}()
	}
	wg.Wait()
}

// TestSessionFixationOnLogin 验证再次登录会废弃旧令牌，防止会话固定。
func TestSessionFixationOnLogin(t *testing.T) {
	a, _ := newTestAuth(t)
	first := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	oldCookie := findCookie(t, first, sessionCookieName)
	if !a.validateSession(oldCookie.Value) {
		t.Fatal("首次登录会话应有效")
	}

	second := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", oldCookie)
	newCookie := findCookie(t, second, sessionCookieName)
	if newCookie.Value == oldCookie.Value {
		t.Fatal("再次登录应换发新令牌，避免会话固定")
	}
	if a.validateSession(oldCookie.Value) {
		t.Fatal("旧令牌在再次登录后应失效")
	}
	if !a.validateSession(newCookie.Value) {
		t.Fatal("新令牌应有效")
	}
}

// TestLoginFailureClearsExistingSession 验证登录失败会清除请求携带的旧会话。
func TestLoginFailureClearsExistingSession(t *testing.T) {
	a, _ := newTestAuth(t)
	login := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	cookie := findCookie(t, login, sessionCookieName)
	if !a.validateSession(cookie.Value) {
		t.Fatal("登录后会话应有效")
	}

	rec := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=wrong", "application/x-www-form-urlencoded", cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("登录失败应 302，实际 %d", rec.Code)
	}
	if a.validateSession(cookie.Value) {
		t.Fatal("登录失败后旧会话应被清除")
	}
	cleared := findCookie(t, rec, sessionCookieName)
	if cleared.MaxAge >= 0 {
		t.Fatalf("登录失败应下发删除 Cookie，MaxAge=%d", cleared.MaxAge)
	}
}

// TestSetSessionCookieMinMaxAge 验证亚秒级正 TTL 的 MaxAge 至少为 1，不退化为会话 Cookie。
func TestSetSessionCookieMinMaxAge(t *testing.T) {
	a := New(Config{Username: "admin", Password: "secret", SessionTTL: 500 * time.Millisecond})
	rec := doAuthRequest(t, a.LoginHandler(), http.MethodPost, "/auth/login",
		"username=admin&password=secret", "application/x-www-form-urlencoded", nil)
	c := findCookie(t, rec, sessionCookieName)
	if c.MaxAge != 1 {
		t.Fatalf("亚秒 TTL 的 MaxAge = %d，期望 1", c.MaxAge)
	}
}

// TestClientAddress 验证限速客户端标识提取的稳健性（畸形 RemoteAddr 不 panic）。
func TestClientAddress(t *testing.T) {
	cases := []struct {
		// remoteAddr 是原始 r.RemoteAddr。
		remoteAddr string
		// want 是期望的客户端标识。
		want string
	}{
		{remoteAddr: "192.0.2.1:1234", want: "192.0.2.1"},
		{remoteAddr: " 192.0.2.1:1234 ", want: "192.0.2.1"},
		{remoteAddr: "[::1]:9999", want: "::1"},
		{remoteAddr: "malformed", want: "malformed"},
		{remoteAddr: "", want: "unknown"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = tc.remoteAddr
		if got := clientAddress(req); got != tc.want {
			t.Fatalf("clientAddress(%q) = %q，期望 %q", tc.remoteAddr, got, tc.want)
		}
	}
}

// TestLoginRateLimitJSON 验证 JSON 登录凭据失败达到阈值后返回 429，窗口过期恢复，
// 且限速期间不下发 Cookie（不创建新会话）。
func TestLoginRateLimitJSON(t *testing.T) {
	a, clock := newTestAuth(t)
	h := a.LoginHandler()
	badBody := `{"username":"admin","password":"wrong"}`

	for i := 0; i < maxLoginFailures; i++ {
		rec := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败应 401，实际 %d", i+1, rec.Code)
		}
	}
	blocked := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
	if blocked.Code != http.StatusTooManyRequests {
		t.Fatalf("超过阈值应 429，实际 %d", blocked.Code)
	}
	if blocked.Header().Get("Retry-After") == "" {
		t.Fatal("限速响应应设置 Retry-After")
	}
	var payload map[string]string
	if err := json.Unmarshal(blocked.Body.Bytes(), &payload); err != nil {
		t.Fatalf("解析 429 响应失败: %v", err)
	}
	if payload["status"] != "error" || payload["message"] != loginRateLimitMessage {
		t.Fatalf("429 响应体异常: %+v", payload)
	}
	if len(blocked.Result().Cookies()) != 0 {
		t.Fatalf("限速响应不应设置 Cookie: %v", blocked.Result().Cookies())
	}

	// 即使提交正确凭据，限速窗口内仍应 429 且不放行。
	correct := doAuthRequest(t, h, http.MethodPost, "/auth/login",
		`{"username":"admin","password":"secret"}`, "application/json", nil)
	if correct.Code != http.StatusTooManyRequests {
		t.Fatalf("窗口内正确凭据也应 429，实际 %d", correct.Code)
	}
	if len(correct.Result().Cookies()) != 0 {
		t.Fatalf("限速响应不应建立会话: %v", correct.Result().Cookies())
	}

	// 窗口到期后自动恢复：失败计数从新窗口重新开始，正确凭据可登录。
	*clock = clock.Add(loginFailureWindow + time.Second)
	retry := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
	if retry.Code != http.StatusUnauthorized {
		t.Fatalf("窗口过期后失败应恢复 401，实际 %d", retry.Code)
	}
	ok := doAuthRequest(t, h, http.MethodPost, "/auth/login",
		`{"username":"admin","password":"secret"}`, "application/json", nil)
	if ok.Code != http.StatusOK {
		t.Fatalf("窗口过期后正确凭据应 200，实际 %d", ok.Code)
	}
	findCookie(t, ok, sessionCookieName)
}

// TestLoginRateLimitForm 验证表单登录达到阈值返回 429 登录页 HTML 并保留状态码、
// Retry-After、no-store，带 role=alert 限速提示且不建立会话。
func TestLoginRateLimitForm(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.LoginHandler()
	form := "username=admin&password=wrong"
	for i := 0; i < maxLoginFailures; i++ {
		rec := doAuthRequest(t, h, http.MethodPost, "/auth/login", form, "application/x-www-form-urlencoded", nil)
		if rec.Code != http.StatusFound {
			t.Fatalf("第 %d 次表单失败应 302，实际 %d", i+1, rec.Code)
		}
	}
	blocked := doAuthRequest(t, h, http.MethodPost, "/auth/login", form, "application/x-www-form-urlencoded", nil)
	if blocked.Code != http.StatusTooManyRequests {
		t.Fatalf("表单超过阈值应 429，实际 %d", blocked.Code)
	}
	if blocked.Header().Get("Location") != "" {
		t.Fatalf("429 不应重定向，Location=%q", blocked.Header().Get("Location"))
	}
	if blocked.Header().Get("Retry-After") == "" {
		t.Fatal("429 表单响应应设置 Retry-After")
	}
	if got := blocked.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 表单响应 Cache-Control = %q，期望 no-store", got)
	}
	if ct := blocked.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("429 表单响应 Content-Type = %q，期望 text/html", ct)
	}
	body := blocked.Body.String()
	if !strings.Contains(body, `<form`) {
		t.Fatalf("429 表单响应应为完整登录页 HTML，实际 %q", body)
	}
	if !strings.Contains(body, `role="alert"`) || !strings.Contains(body, loginRateLimitMessage) {
		t.Fatalf("429 表单响应应含 role=alert 限流提示，实际 %q", body)
	}
	if !strings.Contains(body, `id="rateLimitAlert"`) {
		t.Fatalf("429 表单响应应使用专用限速提示节点，实际 %q", body)
	}
	if strings.Contains(body, loginRateLimitPlaceholder) {
		t.Fatalf("429 表单响应不应残留占位符，实际 %q", body)
	}
	if len(blocked.Result().Cookies()) != 0 {
		t.Fatalf("限速响应不应设置 Cookie: %v", blocked.Result().Cookies())
	}
}

// TestLoginRateLimitConcurrentAtomic 验证并发错误凭据请求下最多只有
// maxLoginFailures 个进入凭据校验并返回 401，其余全部 429（无 TOCTOU 突破）。
func TestLoginRateLimitConcurrentAtomic(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.LoginHandler()
	const total = 30
	codes := make(chan int, total)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := doAuthRequestFrom(t, h, http.MethodPost, "/auth/login",
				`{"username":"admin","password":"wrong"}`, "application/json", nil, "198.51.100.9:4321")
			codes <- rec.Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)
	var ok401, limited429 int
	for code := range codes {
		switch code {
		case http.StatusUnauthorized:
			ok401++
		case http.StatusTooManyRequests:
			limited429++
		default:
			t.Fatalf("并发错误凭据出现意外状态码 %d", code)
		}
	}
	if ok401 > maxLoginFailures {
		t.Fatalf("进入校验并 401 的次数 = %d，超过上限 %d", ok401, maxLoginFailures)
	}
	if limited429 != total-ok401 {
		t.Fatalf("其余请求应全部 429: 401=%d 429=%d total=%d", ok401, limited429, total)
	}
}

// TestLoginRateLimitResetOnSuccess 验证成功登录清除该 IP 的失败计数。
func TestLoginRateLimitResetOnSuccess(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.LoginHandler()
	badBody := `{"username":"admin","password":"wrong"}`
	// 先累计 maxLoginFailures-1 次失败，再成功登录清零。
	for i := 0; i < maxLoginFailures-1; i++ {
		rec := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("失败应 401，实际 %d", rec.Code)
		}
	}
	ok := doAuthRequest(t, h, http.MethodPost, "/auth/login",
		`{"username":"admin","password":"secret"}`, "application/json", nil)
	if ok.Code != http.StatusOK {
		t.Fatalf("正确凭据应 200，实际 %d", ok.Code)
	}
	// 清零后可再次承受完整的 maxLoginFailures 次失败而不被 429。
	for i := 0; i < maxLoginFailures; i++ {
		rec := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("成功登录后第 %d 次失败应 401，实际 %d", i+1, rec.Code)
		}
	}
	blocked := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
	if blocked.Code != http.StatusTooManyRequests {
		t.Fatalf("重新累计达到阈值后应 429，实际 %d", blocked.Code)
	}
}

// TestLoginRateLimitMalformedNotCounted 验证格式错误（400）不占用登录失败名额：
// 解析先于限速预占，连续或穿插发送畸形 JSON 请求后，仍可完整承受
// maxLoginFailures 次错误凭据返回 401，第 maxLoginFailures+1 次才返回 429。
func TestLoginRateLimitMalformedNotCounted(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.LoginHandler()
	const malformed = `{not-json`
	badBody := `{"username":"admin","password":"wrong"}`

	// 连续发送超过阈值的畸形请求：应全部 400，且不得消耗任何失败名额。
	for i := 0; i < maxLoginFailures*2; i++ {
		rec := doAuthRequest(t, h, http.MethodPost, "/auth/login", malformed, "application/json", nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("第 %d 次畸形请求应 400，实际 %d", i+1, rec.Code)
		}
	}

	// 畸形请求与错误凭据交替穿插：每轮畸形请求后仍应有一次 401 名额。
	for i := 0; i < maxLoginFailures; i++ {
		malformedRec := doAuthRequest(t, h, http.MethodPost, "/auth/login", malformed, "application/json", nil)
		if malformedRec.Code != http.StatusBadRequest {
			t.Fatalf("第 %d 轮畸形请求应 400，实际 %d", i+1, malformedRec.Code)
		}
		rec := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误凭据应 401（畸形请求不应计数），实际 %d", i+1, rec.Code)
		}
	}

	// 已用满 maxLoginFailures 个名额：下一次错误凭据必须 429。
	blocked := doAuthRequest(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil)
	if blocked.Code != http.StatusTooManyRequests {
		t.Fatalf("超过阈值应 429，实际 %d", blocked.Code)
	}
	// 限速期间仍先解析请求体：畸形请求返回 400 且不改变限速状态。
	stillMalformed := doAuthRequest(t, h, http.MethodPost, "/auth/login", malformed, "application/json", nil)
	if stillMalformed.Code != http.StatusBadRequest {
		t.Fatalf("限速期间畸形请求仍应 400，实际 %d", stillMalformed.Code)
	}
}

// TestLoginRateLimitPerIP 验证不同客户端 IP 的失败计数互不影响。
func TestLoginRateLimitPerIP(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.LoginHandler()
	badBody := `{"username":"admin","password":"wrong"}`
	const ipA = "192.0.2.1:1111"
	const ipB = "203.0.113.9:2222"
	for i := 0; i < maxLoginFailures; i++ {
		rec := doAuthRequestFrom(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil, ipA)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("IP A 第 %d 次失败应 401，实际 %d", i+1, rec.Code)
		}
	}
	blockedA := doAuthRequestFrom(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil, ipA)
	if blockedA.Code != http.StatusTooManyRequests {
		t.Fatalf("IP A 应被限速 429，实际 %d", blockedA.Code)
	}
	// 同一主机不同端口的检索仍归并到主机部分，应同样被限速。
	blockedA2 := doAuthRequestFrom(t, h, http.MethodPost, "/auth/login", badBody, "application/json", nil, "192.0.2.1:9999")
	if blockedA2.Code != http.StatusTooManyRequests {
		t.Fatalf("同主机不同端口应共享限速 429，实际 %d", blockedA2.Code)
	}
	// IP B 不受影响，正确凭据应可成功登录。
	okB := doAuthRequestFrom(t, h, http.MethodPost, "/auth/login",
		`{"username":"admin","password":"secret"}`, "application/json", nil, ipB)
	if okB.Code != http.StatusOK {
		t.Fatalf("IP B 不应受影响，应 200，实际 %d", okB.Code)
	}
	findCookie(t, okB, sessionCookieName)
}

// TestLoginRateLimitConcurrent 并发失败/成功请求，配合 -race 验证限速状态并发安全。
func TestLoginRateLimitConcurrent(t *testing.T) {
	a, _ := newTestAuth(t)
	h := a.LoginHandler()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := `{"username":"admin","password":"wrong"}`
			ct := "application/json"
			if i%5 == 0 {
				body = "username=admin&password=secret"
				ct = "application/x-www-form-urlencoded"
			}
			rec := doAuthRequestFrom(t, h, http.MethodPost, "/auth/login", body, ct, nil,
				"198.51.100.7:1234")
			switch rec.Code {
			case http.StatusUnauthorized, http.StatusOK, http.StatusFound, http.StatusTooManyRequests:
			default:
				t.Errorf("并发请求出现意外状态码 %d", rec.Code)
			}
		}(i)
	}
	wg.Wait()
}

// TestLoginFailureRecordsBounded 验证失败记录表容量有界，不会随大量来源 IP 无限增长。
func TestLoginFailureRecordsBounded(t *testing.T) {
	a, _ := newTestAuth(t)
	for i := 0; i < maxLoginFailureRecords+100; i++ {
		_, _ = a.reserveLoginAttempt("198.51.100." + strconv.Itoa(i))
	}
	a.limitMu.Lock()
	size := len(a.loginFailures)
	a.limitMu.Unlock()
	if size > maxLoginFailureRecords {
		t.Fatalf("失败记录条目数 = %d，超过上限 %d", size, maxLoginFailureRecords)
	}
}

// TestCreateSessionPurgesExpired 验证 createSession 会顺带清扫过期会话。
func TestCreateSessionPurgesExpired(t *testing.T) {
	a, clock := newTestAuth(t)
	expired, _, err := a.createSession("admin")
	if err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	// 推进过期后不调用 validateSession，直接创建新会话触发清扫。
	*clock = clock.Add(2 * time.Hour)
	fresh, _, err := a.createSession("admin")
	if err != nil {
		t.Fatalf("创建新会话失败: %v", err)
	}
	a.mu.Lock()
	_, hasExpired := a.sessions[expired]
	_, hasFresh := a.sessions[fresh]
	a.mu.Unlock()
	if hasExpired {
		t.Fatal("过期会话应在 createSession 时被清扫")
	}
	if !hasFresh {
		t.Fatal("新会话应已登记")
	}
}
