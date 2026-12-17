package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// startServer 启动带 Handler 的测试 HTTP 服务，并在清理时优雅关闭。
func startServer(t *testing.T, opts Options) (*httptest.Server, *Server) {
	t.Helper()
	server := NewServer(opts)
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		ts.Close()
	})
	return ts, server
}

// dialWS 建立到测试服务的 WebSocket 连接。
func dialWS(t *testing.T, ts *httptest.Server) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("拨号失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "") })
	return conn
}

// waitClient 从 OnConnect 通道取一个已登记的客户端，超时即失败。
func waitClient(t *testing.T, ch <-chan *Client) *Client {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("未收到 OnConnect 回调")
		return nil
	}
}

// writeRaw 发送一条原始文本消息。
func writeRaw(t *testing.T, conn *websocket.Conn, payload string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, []byte(payload)); err != nil {
		t.Fatalf("写入消息失败: %v", err)
	}
}

// readEnvelope 读取并解析一条下行信封。
func readEnvelope(t *testing.T, conn *websocket.Conn) Envelope {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("读取消息失败: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("消息类型 = %v，期望文本", typ)
	}
	env, err := ParseEnvelope(data)
	if err != nil {
		t.Fatalf("解析下行信封失败: %v (%s)", err, data)
	}
	return env
}

// assertSystemError 断言信封为 system/error 且 id/code 符合预期。
func assertSystemError(t *testing.T, env Envelope, wantID, wantCode string) {
	t.Helper()
	if env.Type != TypeSystemError {
		t.Fatalf("Type = %q，期望 %q", env.Type, TypeSystemError)
	}
	if env.ID != wantID {
		t.Fatalf("ID = %q，期望 %q", env.ID, wantID)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 负载失败: %v", err)
	}
	if payload.Code != wantCode {
		t.Fatalf("code = %q，期望 %q", payload.Code, wantCode)
	}
	if payload.Message == "" {
		t.Fatal("message 不应为空")
	}
}

// assertSanitizedLog 从 logs 取一条日志，断言其无真实换行且超长字段被截断。
func assertSanitizedLog(t *testing.T, logs <-chan string, label string) {
	t.Helper()
	select {
	case line := <-logs:
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("%s未转义换行: %q", label, line)
		}
		if strings.Contains(line, strings.Repeat("x", maxLogFieldBytes)) {
			t.Fatalf("%s未按 %d 字节截断: %q", label, maxLogFieldBytes, line)
		}
	case <-time.After(testWaitTimeout):
		t.Fatalf("未捕获%s", label)
	}
}

// waitLogContaining 循环读取 logs，返回首条包含 substr 的日志行，超时即失败。
// 用于真实场景下钉住“对应日志调用点确实发射”，不依赖其为第一条日志。
func waitLogContaining(t *testing.T, logs <-chan string, substr string) string {
	t.Helper()
	deadline := time.After(testWaitTimeout)
	for {
		select {
		case line := <-logs:
			if strings.Contains(line, substr) {
				return line
			}
		case <-deadline:
			t.Fatalf("未捕获包含 %q 的日志", substr)
			return ""
		}
	}
}

// newLogSink 返回非阻塞的日志回调与只读通道。通道满时静默丢弃该条日志，避免
// 服务端 goroutine 在断言失败（t.Fatalf）后因通道满而阻塞，进而拖住 cleanup 中
// 的 Shutdown→wg.Wait()。目标日志通常是早期/少量，容量足够，丢弃不影响现有断言。
func newLogSink(capacity int) (func(string, ...any), <-chan string) {
	ch := make(chan string, capacity)
	logf := func(format string, args ...any) {
		select {
		case ch <- fmt.Sprintf(format, args...):
		default:
		}
	}
	return logf, ch
}

func TestServerUnknownTypeKeepsConnection(t *testing.T) {
	ts, _ := startServer(t, Options{Registry: NewRegistry()})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"nope/one","id":"r1"}`)
	assertSystemError(t, readEnvelope(t, conn), "r1", CodeUnknownType)

	// 无 id 的未知类型同样回显空 id，且连接仍可继续收发。
	writeRaw(t, conn, `{"v":2,"type":"nope/two","data":null}`)
	assertSystemError(t, readEnvelope(t, conn), "", CodeUnknownType)
}

func TestServerInvalidEnvelopesKeepConnection(t *testing.T) {
	ts, _ := startServer(t, Options{Registry: NewRegistry()})
	conn := dialWS(t, ts)

	payloads := []string{
		`{not json`,
		`{"v":1,"type":"x"}`,
		`{"v":2,"type":123}`,
		`{"v":2,"type":"x","id":7}`,
	}
	for _, payload := range payloads {
		writeRaw(t, conn, payload)
		assertSystemError(t, readEnvelope(t, conn), "", CodeInvalidEnvelope)
	}

	// 非法信封之后连接仍然可用：再发一个合法未知类型并收到回执。
	writeRaw(t, conn, `{"v":2,"type":"still/alive","id":"ok"}`)
	assertSystemError(t, readEnvelope(t, conn), "ok", CodeUnknownType)
}

func TestServerHandlerPanicKeepsConnection(t *testing.T) {
	reg := NewRegistry()
	err := reg.Register("boom/panic", func(context.Context, *Client, Envelope) error {
		panic("kaboom-secret")
	})
	if err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"boom/panic","id":"p1"}`)
	env := readEnvelope(t, conn)
	assertSystemError(t, env, "p1", CodeHandlerPanic)
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析错误负载失败: %v", err)
	}
	if strings.Contains(payload.Message, "kaboom-secret") {
		t.Fatalf("panic 细节不应泄漏给客户端: %q", payload.Message)
	}

	writeRaw(t, conn, `{"v":2,"type":"still/alive","id":"ok"}`)
	assertSystemError(t, readEnvelope(t, conn), "ok", CodeUnknownType)
}

func TestClientConcurrentSend(t *testing.T) {
	clients := make(chan *Client, 1)
	ts, _ := startServer(t, Options{
		Registry: NewRegistry(),
		OnConnect: func(c *Client) {
			clients <- c
		},
	})
	conn := dialWS(t, ts)

	var client *Client
	select {
	case client = <-clients:
	case <-time.After(5 * time.Second):
		t.Fatal("未收到 OnConnect 回调")
	}

	const total = 32
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			env, err := NewEnvelope("test/ping", fmt.Sprintf("id-%d", i), map[string]int{"i": i})
			if err != nil {
				t.Errorf("构造信封失败: %v", err)
				return
			}
			if err := client.Send(context.Background(), env); err != nil {
				t.Errorf("并发 Send 失败: %v", err)
			}
		}(i)
	}
	wg.Wait()

	seen := make(map[string]bool, total)
	for i := 0; i < total; i++ {
		env := readEnvelope(t, conn)
		if env.Type != "test/ping" {
			t.Fatalf("Type = %q，期望 test/ping", env.Type)
		}
		seen[env.ID] = true
	}
	if len(seen) != total {
		t.Fatalf("收到 %d 条唯一消息，期望 %d", len(seen), total)
	}
}

func TestServerShutdownClosesClient(t *testing.T) {
	ts, server := startServer(t, Options{Registry: NewRegistry()})
	conn := dialWS(t, ts)

	// 先完成一次往返，确保连接已被服务端登记并进入读循环。
	writeRaw(t, conn, `{"v":2,"type":"nope/one","id":"r1"}`)
	assertSystemError(t, readEnvelope(t, conn), "r1", CodeUnknownType)

	// 并发读取，配合服务端完成关闭握手；否则空闲对端不会回应关闭帧。
	readErr := make(chan error, 1)
	go func() {
		readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer readCancel()
		_, _, err := conn.Read(readCtx)
		readErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Shutdown 后读取应失败")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown 后读取未返回")
	}
}

// broadcastFixture 聚合广播测试所需的双连接与已关联的服务端 Client。
type broadcastFixture struct {
	server       *Server
	conn1        *websocket.Conn
	conn2        *websocket.Conn
	c1           *Client
	c2           *Client
	blockStarted <-chan struct{}
	release      func()
}

// newBroadcastFixture 建立两条连接，用 init 标识帧把连接 id 与服务端 Client
// 关联，并注册会阻塞的处理器；释放动作由 t.Cleanup 兜底。opts 允许调用方注入
// Logf 等观测项，Registry 由 fixture 内部覆盖。
func newBroadcastFixture(t *testing.T, opts Options) *broadcastFixture {
	t.Helper()
	var mu sync.Mutex
	byID := make(map[string]*Client)
	blockStarted := make(chan struct{}, 2)
	releaseCh := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
	t.Cleanup(release)

	reg := NewRegistry()
	if err := reg.Register("test/init", func(ctx context.Context, c *Client, env Envelope) error {
		mu.Lock()
		byID[env.ID] = c
		mu.Unlock()
		marker, err := NewEnvelope("test/marker", env.ID, nil)
		if err != nil {
			return err
		}
		return c.Send(ctx, marker)
	}); err != nil {
		t.Fatalf("注册 init 处理器失败: %v", err)
	}
	if err := reg.Register("test/block", func(context.Context, *Client, Envelope) error {
		blockStarted <- struct{}{}
		<-releaseCh
		return nil
	}); err != nil {
		t.Fatalf("注册 block 处理器失败: %v", err)
	}

	opts.Registry = reg
	ts, server := startServer(t, opts)
	conn1 := dialWS(t, ts)
	conn2 := dialWS(t, ts)
	writeRaw(t, conn1, `{"v":2,"type":"test/init","id":"conn-1"}`)
	writeRaw(t, conn2, `{"v":2,"type":"test/init","id":"conn-2"}`)
	if m := readEnvelope(t, conn1); m.Type != "test/marker" || m.ID != "conn-1" {
		t.Fatalf("conn1 标识帧异常: %+v", m)
	}
	if m := readEnvelope(t, conn2); m.Type != "test/marker" || m.ID != "conn-2" {
		t.Fatalf("conn2 标识帧异常: %+v", m)
	}
	mu.Lock()
	c1, c2 := byID["conn-1"], byID["conn-2"]
	mu.Unlock()
	if c1 == nil || c2 == nil {
		t.Fatal("未通过标识帧关联到服务端 Client")
	}
	if c1.RemoteAddr() == "" {
		t.Fatal("RemoteAddr 不应为空")
	}
	return &broadcastFixture{
		server: server, conn1: conn1, conn2: conn2, c1: c1, c2: c2,
		blockStarted: blockStarted, release: release,
	}
}

func TestServerBroadcastConcurrency(t *testing.T) {
	f := newBroadcastFixture(t, Options{})
	broadcastEnv, err := NewEnvelope("test/broadcast", "b-1", map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("构造广播信封失败: %v", err)
	}
	sendEnv, err := NewEnvelope("test/direct", "s-1", nil)
	if err != nil {
		t.Fatalf("构造直发信封失败: %v", err)
	}

	// 交叉执行：并发 Broadcast 与对 c1 的 Send，在 -race 下可检出写路径竞争。
	const rounds = 8
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			f.server.Broadcast(context.Background(), broadcastEnv)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			if err := f.c1.Send(context.Background(), sendEnv); err != nil {
				t.Errorf("并发 Send 失败: %v", err)
			}
		}
	}()
	wg.Wait()

	// conn1 收到 rounds 条广播 + rounds 条直发；conn2 只收到 rounds 条广播。
	countIDs(t, f.conn1, rounds*2, map[string]int{"b-1": rounds, "s-1": rounds})
	countIDs(t, f.conn2, rounds, map[string]int{"b-1": rounds})
}

func TestServerBroadcastNilContextEmpty(t *testing.T) {
	// 全新空 Server 没有任何客户端，用于单独覆盖 Broadcast 的 nil ctx 回退分支。
	server := NewServer(Options{})
	env, err := NewEnvelope("test/broadcast", "b-nil", nil)
	if err != nil {
		t.Fatalf("构造广播信封失败: %v", err)
	}
	done := make(chan struct{})
	go func() {
		server.Broadcast(nil, env)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testNonBlockTimeout):
		t.Fatal("空 Server 的 nil ctx Broadcast 未立即返回")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}
}

func TestServerBroadcastToClosedClient(t *testing.T) {
	logf, logs := newLogSink(8)
	f := newBroadcastFixture(t, Options{
		Logf: logf,
	})

	// 让 conn2 进入阻塞处理器，确保它仍登记在 s.clients 后再 closeNow。
	writeRaw(t, f.conn2, `{"v":2,"type":"test/block","id":"blk"}`)
	select {
	case <-f.blockStarted:
	case <-time.After(testWaitTimeout):
		t.Fatal("阻塞处理器未启动")
	}
	f.c2.closeNow()

	// 此时 c2 仍被登记（removeClient 要等处理器返回），Broadcast 会覆盖到
	// 其已取消的连接，从而执行 Send 的“连接已关闭”早返回分支。
	afterEnv, err := NewEnvelope("test/broadcast", "b-2", nil)
	if err != nil {
		t.Fatalf("构造广播信封失败: %v", err)
	}
	done := make(chan struct{})
	go func() {
		f.server.Broadcast(context.Background(), afterEnv)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testNonBlockTimeout):
		t.Fatal("向已关闭连接广播发生阻塞")
	}

	// 幸存连接必须仍收到该次广播。
	if env := readEnvelope(t, f.conn1); env.Type != "test/broadcast" || env.ID != "b-2" {
		t.Fatalf("幸存连接未收到关闭后的广播: %+v", env)
	}
	// 真实广播失败路径必须发出“广播失败”日志；换行/截断由
	// TestServerErrorLogsSanitized 覆盖，这里钉住调用点确实发射。
	logLine := waitLogContaining(t, logs, "广播失败")
	if !strings.Contains(logLine, "addr=") {
		t.Fatalf("广播失败日志缺少 addr 信息: %q", logLine)
	}
	if strings.ContainsAny(logLine, "\r\n") {
		t.Fatalf("广播失败日志含真实换行: %q", logLine)
	}
	f.release()
}

// countIDs 读取 n 条下行信封，并校验各 id 出现次数符合期望。
func countIDs(t *testing.T, conn *websocket.Conn, n int, want map[string]int) {
	t.Helper()
	got := make(map[string]int, len(want))
	for i := 0; i < n; i++ {
		got[readEnvelope(t, conn).ID]++
	}
	for id, wantCount := range want {
		if got[id] != wantCount {
			t.Fatalf("id %q 出现 %d 次，期望 %d 次（全部=%v）", id, got[id], wantCount, got)
		}
	}
}

func TestServerAuthFailure(t *testing.T) {
	t.Run("鉴权返回错误", func(t *testing.T) {
		logf, logs := newLogSink(4)
		ts, _ := startServer(t, Options{
			Registry: NewRegistry(),
			Authenticator: func(*http.Request) error {
				// 错误文本同时含换行与超长内容，用于验证日志脱敏。
				return errors.New("secret-internal-token-detail\nINJECT\r" + strings.Repeat("x", maxLogFieldBytes+20))
			},
			Logf: logf,
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
		conn, resp, err := websocket.Dial(ctx, url, nil)
		if err == nil {
			_ = conn.Close(websocket.StatusNormalClosure, "")
			t.Fatal("鉴权失败时不应升级成功")
		}
		if resp == nil {
			t.Fatal("期望返回 HTTP 响应")
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("状态码 = %d，期望 401", resp.StatusCode)
		}
		if strings.Contains(string(body), "secret-internal-token-detail") {
			t.Fatalf("响应体泄漏内部鉴权错误细节: %q", body)
		}

		assertSanitizedLog(t, logs, "鉴权失败日志")
	})

	t.Run("鉴权钩子 panic", func(t *testing.T) {
		ts, _ := startServer(t, Options{
			Registry: NewRegistry(),
			Authenticator: func(*http.Request) error {
				panic("auth-secret-panic")
			},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
		conn, resp, err := websocket.Dial(ctx, url, nil)
		if err == nil {
			_ = conn.Close(websocket.StatusNormalClosure, "")
			t.Fatal("鉴权钩子 panic 时不应升级成功")
		}
		if resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("期望 401，实际响应=%v", resp)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(string(body), "auth-secret-panic") {
			t.Fatalf("响应体泄漏鉴权 panic 细节: %q", body)
		}
	})

	t.Run("非 GET 返回 405", func(t *testing.T) {
		ts, _ := startServer(t, Options{Registry: NewRegistry()})
		resp, err := http.Post(ts.URL+"/ws", "text/plain", strings.NewReader("x"))
		if err != nil {
			t.Fatalf("请求失败: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("状态码 = %d，期望 405", resp.StatusCode)
		}
		if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
			t.Fatalf("Allow = %q，期望 GET", allow)
		}
	})
}

func TestServerInvalidEnvelopeEchoesID(t *testing.T) {
	ts, _ := startServer(t, Options{Registry: NewRegistry()})
	conn := dialWS(t, ts)

	// 信封非法但 id 为字符串时尽力回显。
	writeRaw(t, conn, `{"v":3,"type":"x","id":"c-1"}`)
	assertSystemError(t, readEnvelope(t, conn), "c-1", CodeInvalidEnvelope)

	// 非字符串或缺失的 id 仍回显空字符串。
	writeRaw(t, conn, `{"v":3,"type":"x","id":7}`)
	assertSystemError(t, readEnvelope(t, conn), "", CodeInvalidEnvelope)
	writeRaw(t, conn, `{"v":3,"type":"x"}`)
	assertSystemError(t, readEnvelope(t, conn), "", CodeInvalidEnvelope)
}

func TestServerLogSanitizesClientFields(t *testing.T) {
	logf, logs := newLogSink(8)
	reg := NewRegistry()
	evilType := "evil\nFAKE"
	if err := reg.Register(evilType, func(context.Context, *Client, Envelope) error {
		return errors.New("boom")
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{
		Registry: reg,
		Logf:     logf,
	})
	conn := dialWS(t, ts)

	payload, err := json.Marshal(map[string]any{"v": 2, "type": evilType, "id": "id\r\nFAKE"})
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	writeRaw(t, conn, string(payload))
	assertSystemError(t, readEnvelope(t, conn), "id\r\nFAKE", CodeHandlerFailed)

	select {
	case line := <-logs:
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("日志未转义换行，存在注入风险: %q", line)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未收到处理器失败日志")
	}
}

func TestSanitizeLogField(t *testing.T) {
	got := sanitizeLogField("a\nb\r\nc")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("结果不应含真实换行: %q", got)
	}
	if !strings.Contains(got, `\n`) || !strings.Contains(got, `\r`) {
		t.Fatalf("换行应转义为字面序列: %q", got)
	}

	long := strings.Repeat("x", maxLogFieldBytes+50)
	if n := len(sanitizeLogField(long)); n != maxLogFieldBytes {
		t.Fatalf("截断后长度 = %d，期望 %d", n, maxLogFieldBytes)
	}
}

func TestServerHandlerError(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register("demo/fail", func(context.Context, *Client, Envelope) error {
		return errors.New("面向用户的失败提示")
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"demo/fail","id":"e1"}`)
	env := readEnvelope(t, conn)
	assertSystemError(t, env, "e1", CodeHandlerFailed)
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析错误负载失败: %v", err)
	}
	if payload.Message != "面向用户的失败提示" {
		t.Fatalf("message = %q，期望原样回写", payload.Message)
	}
}

func TestServerShutdownTimeoutForcesClose(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()

	reg := NewRegistry()
	if err := reg.Register("demo/block", func(ctx context.Context, _ *Client, _ Envelope) error {
		started <- struct{}{}
		// 故意忽略 ctx，模拟不响应取消的处理器，以触发 Shutdown 超时路径。
		<-release
		return nil
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, server := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"demo/block","id":"b1"}`)
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("处理器未启动")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- server.Shutdown(shutdownCtx) }()

	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown 错误 = %v，期望 DeadlineExceeded", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown 未在超时保护内返回")
	}

	// 在释放阻塞处理器之前，连接应已被 Shutdown 关闭（正常关闭帧或强制关闭
	// 都会让读返回）。此断言确认超时返回时连接已不可用，但强关路径本身由
	// TestClientCloseNow 直接覆盖，避免过度声明单一测试的判别力。
	readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer readCancel()
	if _, _, err := conn.Read(readCtx); err == nil {
		t.Fatal("超时强制关闭前读取应失败")
	}

	releaseAll()
}

func TestServerShutdownTimeoutInvokesForceClose(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()

	var mu sync.Mutex
	forced := 0
	reg := NewRegistry()
	if err := reg.Register("demo/block", func(context.Context, *Client, Envelope) error {
		started <- struct{}{}
		<-release
		return nil
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, server := startServer(t, Options{
		Registry: reg,
		forceClose: func(c *Client) {
			mu.Lock()
			forced++
			mu.Unlock()
			c.closeNow()
		},
	})
	conn := dialWS(t, ts)
	writeRaw(t, conn, `{"v":2,"type":"demo/block","id":"b1"}`)
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("处理器未启动")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := server.Shutdown(shutdownCtx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown 错误 = %v，期望 DeadlineExceeded", err)
	}
	// 异步强关不得拖住返回：超时后应很快返回（上限防挂）。
	if elapsed > 2*time.Second {
		t.Fatalf("Shutdown 超时路径返回过慢: %v", elapsed)
	}

	// 强制关闭在独立 goroutine 中执行，允许短暂调度延迟后断言每个客户端被调用。
	deadline := time.After(testWaitTimeout)
	for {
		mu.Lock()
		n := forced
		mu.Unlock()
		if n == 1 {
			break
		}
		if n > 1 {
			t.Fatalf("强制关闭钩子调用 %d 次，期望 1 次", n)
		}
		select {
		case <-deadline:
			t.Fatal("Shutdown 超时未调用强制关闭钩子")
		case <-time.After(10 * time.Millisecond):
		}
	}
	releaseAll()
}

func TestServerShutdownSendsNormalCloseCode(t *testing.T) {
	ts, server := startServer(t, Options{Registry: NewRegistry()})
	conn := dialWS(t, ts)

	// 先完成一次往返，确保连接已被登记并进入读循环。
	writeRaw(t, conn, `{"v":2,"type":"nope/one","id":"r1"}`)
	assertSystemError(t, readEnvelope(t, conn), "r1", CodeUnknownType)

	// 并发读取以完成关闭握手并捕获关闭码。
	readErr := make(chan error, 1)
	go func() {
		readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer readCancel()
		_, _, err := conn.Read(readCtx)
		readErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Shutdown 后读取应失败")
		}
		if status := websocket.CloseStatus(err); status != websocket.StatusNormalClosure {
			t.Fatalf("关闭码 = %v，期望正常关闭 %v（err=%v）", status, websocket.StatusNormalClosure, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown 后读取未返回")
	}
}

func TestServerReadLimitRejectsOversizedMessage(t *testing.T) {
	logf, logs := newLogSink(8)
	// 注入较小读上限，避免生产默认 64 MiB 时构造数十 MiB 帧拖慢测试；行为与
	// 生产路径一致，仅阈值不同。
	const testReadLimit = 1024
	ts, _ := startServer(t, Options{
		Registry:  NewRegistry(),
		Logf:      logf,
		readLimit: testReadLimit,
	})
	conn := dialWS(t, ts)

	big := make([]byte, testReadLimit+1)
	for i := range big {
		big[i] = 'a'
	}
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = conn.Write(writeCtx, websocket.MessageText, big)
	writeCancel()

	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer readCancel()
	_, _, err := conn.Read(readCtx)
	if err == nil {
		t.Fatal("超限报文应导致连接被关闭")
	}
	if status := websocket.CloseStatus(err); status != websocket.StatusMessageTooBig {
		t.Fatalf("关闭码 = %v，期望 %v（err=%v）", status, websocket.StatusMessageTooBig, err)
	}

	// 真实读结束路径必须发出“读取结束”日志；换行/截断由
	// TestServerErrorLogsSanitized 覆盖，这里钉住调用点确实发射。
	logLine := waitLogContaining(t, logs, "读取结束")
	if !strings.Contains(logLine, "addr=") {
		t.Fatalf("读取结束日志缺少 addr 信息: %q", logLine)
	}
	if strings.ContainsAny(logLine, "\r\n") {
		t.Fatalf("读取结束日志含真实换行: %q", logLine)
	}
}

func TestServerLogSanitizesErrorMessage(t *testing.T) {
	logf, logs := newLogSink(8)
	reg := NewRegistry()
	if err := reg.Register("fail/newline", func(context.Context, *Client, Envelope) error {
		return errors.New("bad\nline\rboom")
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	if err := reg.Register("panic/newline", func(context.Context, *Client, Envelope) error {
		panic("panic\nvalue\rboom")
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{
		Registry: reg,
		Logf:     logf,
	})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"fail/newline","id":"f1"}`)
	assertSystemError(t, readEnvelope(t, conn), "f1", CodeHandlerFailed)
	writeRaw(t, conn, `{"v":2,"type":"panic/newline","id":"p1"}`)
	assertSystemError(t, readEnvelope(t, conn), "p1", CodeHandlerPanic)

	for i := 0; i < 2; i++ {
		select {
		case line := <-logs:
			if strings.ContainsAny(line, "\r\n") {
				t.Fatalf("错误文本未脱敏，存在日志注入风险: %q", line)
			}
		case <-time.After(testWaitTimeout):
			t.Fatal("未收到预期日志")
		}
	}
}

func TestNewServerWriteTimeoutDefaults(t *testing.T) {
	if defaultWriteTimeout != 10*time.Second {
		t.Fatalf("defaultWriteTimeout = %v，期望 10s（字面值锁定）", defaultWriteTimeout)
	}
	dflt := NewServer(Options{})
	if dflt.writeTimeout != defaultWriteTimeout {
		t.Fatalf("默认写超时 = %v，期望 %v", dflt.writeTimeout, defaultWriteTimeout)
	}
	if err := dflt.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}

	custom := 123 * time.Millisecond
	overridden := NewServer(Options{writeTimeout: custom})
	if overridden.writeTimeout != custom {
		t.Fatalf("注入写超时 = %v，期望 %v", overridden.writeTimeout, custom)
	}
	if err := overridden.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}
}

func TestNewServerNilRegistry(t *testing.T) {
	server := NewServer(Options{})
	if server.registry == nil {
		t.Fatal("nil Registry 时应创建空注册表")
	}
	err := server.registry.Dispatch(context.Background(), nil, Envelope{Type: "missing"})
	if !errors.Is(err, ErrUnknownMessageType) {
		t.Fatalf("空注册表分发错误 = %v，期望 ErrUnknownMessageType", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}
}

func TestNewSystemErrorEmptyMessageFallback(t *testing.T) {
	env := NewSystemError("id-1", "", "code")
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析负载失败: %v", err)
	}
	if payload.Message != "未知错误" {
		t.Fatalf("空 message 应回退为占位文本，实际 %q", payload.Message)
	}
}

func TestServerRejectsConnectionAfterShutdown(t *testing.T) {
	ts, server := startServer(t, Options{Registry: NewRegistry()})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}

	// Shutdown 后升级仍可能完成，但应被 addClient 拒绝并立即关闭。
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	conn, resp, err := websocket.Dial(dialCtx, url, nil)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer readCancel()
	if _, _, err := conn.Read(readCtx); err == nil {
		t.Fatal("Shutdown 后新连接应被拒绝并关闭")
	}
}

func TestServerOnDisconnectHook(t *testing.T) {
	disconnected := make(chan struct{}, 1)
	ts, _ := startServer(t, Options{
		Registry: NewRegistry(),
		OnDisconnect: func(*Client) {
			disconnected <- struct{}{}
		},
	})
	conn := dialWS(t, ts)

	// 一次往返确保服务端已登记并进入读循环。
	writeRaw(t, conn, `{"v":2,"type":"nope/one","id":"r1"}`)
	assertSystemError(t, readEnvelope(t, conn), "r1", CodeUnknownType)
	_ = conn.Close(websocket.StatusNormalClosure, "")

	select {
	case <-disconnected:
	case <-time.After(testWaitTimeout):
		t.Fatal("OnDisconnect 未被触发")
	}
}

func TestServerHookPanicIsolation(t *testing.T) {
	disconnected := make(chan struct{}, 1)
	logf, logs := newLogSink(8)
	ts, _ := startServer(t, Options{
		Registry: NewRegistry(),
		OnConnect: func(*Client) {
			panic("onconnect\npanic")
		},
		OnDisconnect: func(*Client) {
			disconnected <- struct{}{}
		},
		Logf: logf,
	})
	conn := dialWS(t, ts)

	// OnConnect panic 被隔离后读循环仍应工作。
	writeRaw(t, conn, `{"v":2,"type":"nope/one","id":"r1"}`)
	assertSystemError(t, readEnvelope(t, conn), "r1", CodeUnknownType)
	_ = conn.Close(websocket.StatusNormalClosure, "")

	select {
	case <-disconnected:
	case <-time.After(testWaitTimeout):
		t.Fatal("OnConnect panic 后 OnDisconnect 未触发")
	}

	// 钩子 panic 日志同样应脱敏，不得含真实换行。
	deadline := time.After(testWaitTimeout)
	for {
		select {
		case line := <-logs:
			if strings.Contains(line, "钩子 panic") {
				if strings.ContainsAny(line, "\r\n") {
					t.Fatalf("钩子 panic 日志未转义换行: %q", line)
				}
				return
			}
		case <-deadline:
			t.Fatal("未捕获钩子 panic 日志")
		}
	}
}

func TestClientSendSerializationError(t *testing.T) {
	client := &Client{}
	env := Envelope{V: ProtocolVersion, Type: "test/bad", Data: json.RawMessage("{bad")}
	if err := client.Send(context.Background(), env); err == nil {
		t.Fatal("非法 Data 应导致序列化失败")
	}
}

func TestClientSendWriteFailure(t *testing.T) {
	t.Run("底层连接已关闭", func(t *testing.T) {
		_, _, client := captureSingleClient(t, Options{})
		// 绕过 Client.closeNow，不取消 ctx，以便命中写入失败而非取消早返回。
		_ = client.conn.CloseNow()
		env, err := NewEnvelope("test/ping", "x", nil)
		if err != nil {
			t.Fatalf("构造信封失败: %v", err)
		}
		// 传 nil 覆盖 Send 的默认上下文分支；底层连接已关闭使写失败。
		if err := client.Send(nil, env); err == nil {
			t.Fatal("底层连接关闭后 Send 应返回错误")
		}
	})

	t.Run("注入写超时", func(t *testing.T) {
		// 通过 Options.writeTimeout 注入 100ms，直接覆盖写超时语义，
		// 而非依赖调用方 ctx 或 10s 的 defaultWriteTimeout。
		_, _, client := captureSingleClient(t, Options{writeTimeout: 100 * time.Millisecond})
		// 前提：负载需大于内核发送/接收缓冲，客户端不读取时写才会阻塞。
		// 若目标环境缓冲异常大导致偶发不阻塞，应调大负载而非放宽断言。
		big, err := json.Marshal(strings.Repeat("a", 16<<20))
		if err != nil {
			t.Fatalf("构造大负载失败: %v", err)
		}
		env := Envelope{V: ProtocolVersion, Type: "test/big", Data: big}
		start := time.Now()
		err = client.Send(context.Background(), env)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("写阻塞应在注入的写超时后返回错误")
		}
		// 不以时长下界判定，改看错误是否体现超时语义；上限仅防挂。
		if !strings.Contains(err.Error(), "context deadline exceeded") {
			t.Fatalf("写错误未体现超时语义: %v", err)
		}
		// 上限放宽到 testWaitTimeout（10s）：并行/竞态/高负载下写阻塞返回可能明显
		// 延迟，10s 仍能判别“未按注入的 100ms 超时返回”这一退化，避免误报。
		if elapsed > testWaitTimeout {
			t.Fatalf("写超时耗时过长: %v", elapsed)
		}
	})
}

func TestClientCloseNow(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()

	clients := make(chan *Client, 1)
	reg := NewRegistry()
	if err := reg.Register("test/block", func(context.Context, *Client, Envelope) error {
		started <- struct{}{}
		<-release
		return nil
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{
		Registry:  reg,
		OnConnect: func(c *Client) { clients <- c },
	})
	conn := dialWS(t, ts)
	client := waitClient(t, clients)

	writeRaw(t, conn, `{"v":2,"type":"test/block","id":"b1"}`)
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("阻塞处理器未启动")
	}
	// 此时读循环阻塞在处理器、未进行 Read，仅 cancel 不会关闭底层 TCP，
	// 因此只有 closeNow 真正调用 CloseNow 才能立即关闭连接。
	client.closeNow()
	if client.Context().Err() == nil {
		t.Fatal("closeNow 应取消连接上下文")
	}

	start := time.Now()
	readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer readCancel()
	_, _, err := conn.Read(readCtx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("closeNow 后对端读取应失败")
	}
	// overlay 移除 CloseNow 调用后，读会阻塞到 ctx 超时，据此证伪。
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("closeNow 未立即关闭底层连接: %v", err)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("closeNow 未立即生效: %v", elapsed)
	}
	releaseAll()
}

// captureSingleClient 建立一个测试连接并返回 Server、客户端连接与服务端 Client。
func captureSingleClient(t *testing.T, opts Options) (*Server, *websocket.Conn, *Client) {
	t.Helper()
	clients := make(chan *Client, 1)
	opts.OnConnect = func(c *Client) { clients <- c }
	ts, server := startServer(t, opts)
	conn := dialWS(t, ts)
	return server, conn, waitClient(t, clients)
}

func TestServerReplyErrorWriteFailureLogged(t *testing.T) {
	logf, logs := newLogSink(8)
	reg := NewRegistry()
	if err := reg.Register("test/close-and-fail", func(_ context.Context, c *Client, _ Envelope) error {
		// 关闭底层但不取消连接上下文，使 dispatch 之后的错误回写失败。
		_ = c.conn.CloseNow()
		return errors.New("force reply failure")
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{
		Registry: reg,
		Logf:     logf,
	})
	conn := dialWS(t, ts)
	writeRaw(t, conn, `{"v":2,"type":"test/close-and-fail","id":"r1"}`)

	deadline := time.After(testWaitTimeout)
	for {
		select {
		case line := <-logs:
			if strings.Contains(line, "回写错误失败") {
				return
			}
		case <-deadline:
			t.Fatal("未记录错误回写失败日志")
		}
	}
}

func TestServerShutdownNilContext(t *testing.T) {
	server := NewServer(Options{})
	if err := server.Shutdown(nil); err != nil {
		t.Fatalf("nil ctx 的 Shutdown 应成功: %v", err)
	}
}

func TestRegistryNilMapLookup(t *testing.T) {
	var r Registry
	if err := r.Dispatch(context.Background(), nil, Envelope{Type: "missing"}); !errors.Is(err, ErrUnknownMessageType) {
		t.Fatalf("零值 Registry 分发错误 = %v，期望 ErrUnknownMessageType", err)
	}
	// Register 仍应在零值 Registry 上惰性初始化 map。
	if err := r.Register("ok", func(context.Context, *Client, Envelope) error { return nil }); err != nil {
		t.Fatalf("零值 Registry 注册失败: %v", err)
	}
}

func TestNewEnvelopeMarshalFailure(t *testing.T) {
	if _, err := NewEnvelope("test/bad", "", make(chan int)); err == nil {
		t.Fatal("不可序列化的 data 应返回错误")
	}
}

func TestServerOriginPolicy(t *testing.T) {
	logf, logs := newLogSink(4)
	ts, _ := startServer(t, Options{
		Registry: NewRegistry(),
		Logf:     logf,
	})
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	host := strings.TrimPrefix(ts.URL, "http://")

	t.Run("同源允许", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{
			HTTPHeader: http.Header{"Origin": {"http://" + host}},
		})
		if err != nil {
			t.Fatalf("同源握手失败: %v（resp=%v）", err, resp)
		}
		_ = conn.Close(websocket.StatusNormalClosure, "")
	})

	t.Run("异源拒绝", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{
			HTTPHeader: http.Header{"Origin": {"http://evil.example"}},
		})
		if err == nil {
			_ = conn.Close(websocket.StatusNormalClosure, "")
			t.Fatal("异源应被拒绝")
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("期望 403，实际响应=%v", resp)
		}
		if resp.Body != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		// 真实升级失败路径的日志也应无真实换行（换行注入由辅助单测覆盖）。
		assertSanitizedLog(t, logs, "WS 升级失败日志")
	})
}

func TestServerErrorLogsSanitized(t *testing.T) {
	logf, logs := newLogSink(4)
	server := NewServer(Options{
		Logf: logf,
	})
	// 构造含换行且超长的错误文本，等价覆盖三条日志路径的脱敏逻辑。
	evil := errors.New("bad\nline\r" + strings.Repeat("x", maxLogFieldBytes+20))
	server.logUpgradeFailure("127.0.0.1:1", evil)
	assertSanitizedLog(t, logs, "WS 升级失败日志")
	server.logReadEnd("127.0.0.1:1", evil)
	assertSanitizedLog(t, logs, "WS 读取结束日志")
	server.logBroadcastFailure("127.0.0.1:1", evil)
	assertSanitizedLog(t, logs, "WS 广播失败日志")

	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown 失败: %v", err)
	}
}

func TestNewServerDefaultForceClose(t *testing.T) {
	server, conn, client := captureSingleClient(t, Options{})
	// 调用 NewServer 默认接线的 forceClose（应为 closeNow），对端应立即读到关闭。
	server.forceClose(client)
	readCtx, readCancel := context.WithTimeout(context.Background(), time.Second)
	defer readCancel()
	start := time.Now()
	_, _, err := conn.Read(readCtx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("默认 forceClose 后对端读取应失败")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("默认 forceClose 未接成 closeNow（读超时）: %v", err)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("默认 forceClose 未立即生效: %v", elapsed)
	}
}
