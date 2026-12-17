package ws

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// registerLogDownloadForTest 用给定路径/启用状态注册日志下载预检处理器。
func registerLogDownloadForTest(
	t *testing.T,
	path string,
	active func() bool,
	logf func(string, ...any),
) *Registry {
	t.Helper()
	reg := NewRegistry()
	if err := RegisterLogDownloadHandler(reg, path, active, logf); err != nil {
		t.Fatalf("注册日志下载处理器失败: %v", err)
	}
	return reg
}

// writeDebugLog 在临时目录写入指定内容的调试日志并返回路径。
func writeDebugLog(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfdata-debug.log")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("写入调试日志失败: %v", err)
	}
	return path
}

// readLogDownloadPayload 从 system/log_download_result 解码负载。
func readLogDownloadPayload(t *testing.T, env Envelope) LogDownloadResultPayload {
	t.Helper()
	if env.Type != TypeSystemLogDownloadResult {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeSystemLogDownloadResult)
	}
	var payload LogDownloadResultPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/log_download_result 失败: %v", err)
	}
	return payload
}

// TestLogDownloadPrecheckAvailable 验证预检成功时回显 id 并返回正确大小。
func TestLogDownloadPrecheckAvailable(t *testing.T) {
	const content = "第一行\n第二行\n"
	path := writeDebugLog(t, content)
	ts, _ := startServer(t, Options{Registry: registerLogDownloadForTest(
		t, path, func() bool { return true }, nil,
	)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-1"}`)
	env := readEnvelope(t, conn)
	if env.ID != "log-1" {
		t.Fatalf("id = %q，期望回显 log-1", env.ID)
	}
	payload := readLogDownloadPayload(t, env)
	if !payload.Available {
		t.Fatal("available 应为 true")
	}
	if payload.Size != int64(len(content)) {
		t.Fatalf("size = %d，期望 %d", payload.Size, len(content))
	}
}

// TestLogDownloadPrecheckDisabled 验证调试日志未开启时回固定 disabled 文案。
func TestLogDownloadPrecheckDisabled(t *testing.T) {
	path := writeDebugLog(t, "x")
	ts, _ := startServer(t, Options{Registry: registerLogDownloadForTest(
		t, path, func() bool { return false }, nil,
	)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-off"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemError || env.ID != "log-off" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 失败: %v", err)
	}
	if payload.Message != logDownloadDisabledMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, logDownloadDisabledMessage)
	}
}

// TestLogDownloadPrecheckNilActiveDisabled 验证未注入 active 时 fail-closed 回 disabled。
func TestLogDownloadPrecheckNilActiveDisabled(t *testing.T) {
	path := writeDebugLog(t, "x")
	ts, _ := startServer(t, Options{Registry: registerLogDownloadForTest(t, path, nil, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-nil"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemError || env.ID != "log-nil" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 失败: %v", err)
	}
	if payload.Message != logDownloadDisabledMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, logDownloadDisabledMessage)
	}
}

// TestLogDownloadPrecheckMissing 验证日志文件不存在时按未开启处理。
func TestLogDownloadPrecheckMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.log")
	ts, _ := startServer(t, Options{Registry: registerLogDownloadForTest(
		t, path, func() bool { return true }, nil,
	)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-missing"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemError || env.ID != "log-missing" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 失败: %v", err)
	}
	if payload.Message != logDownloadDisabledMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, logDownloadDisabledMessage)
	}
}

// TestLogDownloadPrecheckNonRegular 验证目录等非普通文件回读取失败文案。
func TestLogDownloadPrecheckNonRegular(t *testing.T) {
	dir := t.TempDir()
	ts, _ := startServer(t, Options{Registry: registerLogDownloadForTest(
		t, dir, func() bool { return true }, nil,
	)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-dir"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemError || env.ID != "log-dir" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 失败: %v", err)
	}
	if payload.Message != logDownloadReadFailedMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, logDownloadReadFailedMessage)
	}
}

// TestLogDownloadPrecheckStatError 验证 stat 非 IsNotExist 错误回 readFailed。
//
// 用普通文件作为父路径触发 ENOTDIR（Windows 会归为不存在，故跳过），确保与
// “文件不存在”分支区分；同时断言 WS 读取失败日志带 `WS system/log_download`
// 来源前缀、含 basename 且不泄露完整父路径。
func TestLogDownloadPrecheckStatError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 将 ENOTDIR 归为路径不存在")
	}
	parent := filepath.Join(t.TempDir(), "parent")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatalf("创建父普通文件失败: %v", err)
	}
	path := filepath.Join(parent, "cfdata-debug.log")
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	ts, _ := startServer(t, Options{Registry: registerLogDownloadForTest(
		t, path, func() bool { return true }, logf,
	)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-enotdir"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemError || env.ID != "log-enotdir" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 失败: %v", err)
	}
	if payload.Message != logDownloadReadFailedMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, logDownloadReadFailedMessage)
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, logDownloadSourceWS+" 读取日志失败") {
		t.Fatalf("日志缺少 WS 来源前缀: %q", joined)
	}
	if !strings.Contains(joined, "cfdata-debug.log") {
		t.Fatalf("日志应包含 basename: %q", joined)
	}
	if strings.Contains(joined, parent) {
		t.Fatalf("日志不应泄露完整父路径: %q", joined)
	}
}

// TestLogDownloadPrecheckSingleFlight 验证预检在途时第二条请求立即回忙文案。
//
// active 在首个预检内阻塞，使单飞标志保持占用；第二条请求应在读循环内立即被拒，
// 而非排队等待。释放后首个请求正常返回结果，且第三条请求能再次成功（证明单飞
// 标志已复位）。
func TestLogDownloadPrecheckSingleFlight(t *testing.T) {
	path := writeDebugLog(t, "data")
	started := make(chan struct{})
	release := make(chan struct{}, 1)
	defer func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}()
	var calls atomic.Int32
	active := func() bool {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return true
	}
	ts, _ := startServer(t, Options{Registry: registerLogDownloadForTest(t, path, active, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-first"}`)
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("首个预检未启动")
	}

	writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-busy"}`)
	busy := readEnvelope(t, conn)
	if busy.Type != TypeSystemError || busy.ID != "log-busy" {
		t.Fatalf("忙回执异常: %+v", busy)
	}
	var busyPayload ErrorPayload
	if err := json.Unmarshal(busy.Data, &busyPayload); err != nil {
		t.Fatalf("解析忙回执失败: %v", err)
	}
	if busyPayload.Message != logDownloadBusyMessage {
		t.Fatalf("忙 message = %q，期望 %q", busyPayload.Message, logDownloadBusyMessage)
	}

	release <- struct{}{}
	first := readEnvelope(t, conn)
	if first.Type != TypeSystemLogDownloadResult || first.ID != "log-first" {
		t.Fatalf("首个预检响应异常: %+v", first)
	}
	// 首个 goroutine 在 send 返回后经 defer 复位单飞标志，完成时序不保证；用带 deadline
	// 的短轮询直到第三条不再 busy，避免固定 sleep 带来的调度 flake。
	deadline := time.Now().Add(testWaitTimeout)
	for {
		writeRaw(t, conn, `{"v":2,"type":"system/log_download","id":"log-third"}`)
		third := readEnvelope(t, conn)
		if third.Type == TypeSystemLogDownloadResult && third.ID == "log-third" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待单飞复位超时，最后回执: %+v", third)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestRegisterLogDownloadHandlerValidation 验证 nil 注册表与重复注册返回错误。
func TestRegisterLogDownloadHandlerValidation(t *testing.T) {
	if err := RegisterLogDownloadHandler(nil, "", nil, nil); err == nil {
		t.Fatal("nil 注册表应报错")
	}
	reg := NewRegistry()
	if err := RegisterLogDownloadHandler(reg, "", nil, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterLogDownloadHandler(reg, "", nil, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}

// TestLogDownloadHTTPGet 验证 GET 返回完整内容与附件下载响应头。
func TestLogDownloadHTTPGet(t *testing.T) {
	const content = "debug line 1\ndebug line 2\n"
	path := writeDebugLog(t, content)
	handler := NewLogDownloadHTTPHandler(path, func() bool { return true }, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logs/debug", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d，期望 200", rec.Code)
	}
	if rec.Body.String() != content {
		t.Fatalf("body = %q，期望 %q", rec.Body.String(), content)
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="cfdata-debug.log"` {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q，期望 text/plain", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q，期望 no-store", got)
	}
}

// TestLogDownloadHTTPHead 验证 HEAD 返回 200、空 body、正确长度与附件响应头。
func TestLogDownloadHTTPHead(t *testing.T) {
	const content = "head-content\n"
	path := writeDebugLog(t, content)
	handler := NewLogDownloadHTTPHandler(path, func() bool { return true }, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/logs/debug", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d，期望 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD body 长度 = %d，期望 0", rec.Body.Len())
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(content)) {
		t.Fatalf("Content-Length = %q，期望 %d", got, len(content))
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="cfdata-debug.log"` {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q，期望 text/plain", got)
	}
}

// TestLogDownloadHTTPStatErrorReadFailure 验证 stat 非 IsNotExist 错误回 409 且日志来源为 HTTP。
func TestLogDownloadHTTPStatErrorReadFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 将 ENOTDIR 归为路径不存在")
	}
	parent := filepath.Join(t.TempDir(), "parent")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatalf("创建父普通文件失败: %v", err)
	}
	path := filepath.Join(parent, "cfdata-debug.log")
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	handler := NewLogDownloadHTTPHandler(path, func() bool { return true }, logf)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logs/debug", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("状态码 = %d，期望 409", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), logDownloadReadFailedMessage) {
		t.Fatalf("body = %q，缺少 readFailed 文案", rec.Body.String())
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, logDownloadSourceHTTP+" 读取日志失败") {
		t.Fatalf("日志缺少 HTTP 来源前缀: %q", joined)
	}
	if !strings.Contains(joined, "cfdata-debug.log") {
		t.Fatalf("日志应包含 basename: %q", joined)
	}
	if strings.Contains(joined, parent) {
		t.Fatalf("日志不应泄露完整父路径: %q", joined)
	}
}

// TestLogDownloadHTTPRange 验证 Range 请求由 ServeContent 返回 206 与片段。
func TestLogDownloadHTTPRange(t *testing.T) {
	const content = "0123456789"
	path := writeDebugLog(t, content)
	handler := NewLogDownloadHTTPHandler(path, func() bool { return true }, nil)

	req := httptest.NewRequest(http.MethodGet, "/logs/debug", nil)
	req.Header.Set("Range", "bytes=0-4")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusPartialContent {
		t.Fatalf("状态码 = %d，期望 206", rec.Code)
	}
	if rec.Body.String() != "01234" {
		t.Fatalf("body = %q，期望 01234", rec.Body.String())
	}
	if got := rec.Header().Get("Content-Range"); got != "bytes 0-4/10" {
		t.Fatalf("Content-Range = %q", got)
	}
}

// TestLogDownloadHTTPDisabledAndMissing 验证未开启/文件不存在均回 409 disabled。
func TestLogDownloadHTTPDisabledAndMissing(t *testing.T) {
	existing := writeDebugLog(t, "x")
	cases := []struct {
		name   string
		path   string
		active func() bool
	}{
		{name: "未开启", path: existing, active: func() bool { return false }},
		{name: "nil active", path: existing, active: nil},
		{name: "文件不存在", path: filepath.Join(t.TempDir(), "missing.log"), active: func() bool { return true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := NewLogDownloadHTTPHandler(tc.path, tc.active, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logs/debug", nil))
			if rec.Code != http.StatusConflict {
				t.Fatalf("状态码 = %d，期望 409", rec.Code)
			}
			if !strings.Contains(rec.Body.String(), logDownloadDisabledMessage) {
				t.Fatalf("body = %q，缺少 disabled 文案", rec.Body.String())
			}
		})
	}
}

// TestLogDownloadHTTPMethodNotAllowed 验证仅 GET/HEAD，其它方法回 405。
func TestLogDownloadHTTPMethodNotAllowed(t *testing.T) {
	path := writeDebugLog(t, "x")
	handler := NewLogDownloadHTTPHandler(path, func() bool { return true }, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/logs/debug", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("状态码 = %d，期望 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("Allow = %q，期望 GET, HEAD", allow)
	}
}

// TestLogDownloadHTTPNonRegular 验证目录等非普通文件回 409 读取失败文案。
func TestLogDownloadHTTPNonRegular(t *testing.T) {
	dir := t.TempDir()
	handler := NewLogDownloadHTTPHandler(dir, func() bool { return true }, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logs/debug", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("状态码 = %d，期望 409", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), logDownloadReadFailedMessage) {
		t.Fatalf("body = %q，缺少 readFailed 文案", rec.Body.String())
	}
}
