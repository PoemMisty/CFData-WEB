package ws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// registerSystemForTest 用给定的检查函数注册 system 处理器；失败即终止测试。
func registerSystemForTest(
	t *testing.T,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
	check versionCheckFunc,
) *Registry {
	t.Helper()
	reg := NewRegistry()
	if err := registerSystemHandlers(reg, version, mgr, logf, check); err != nil {
		t.Fatalf("注册 system 处理器失败: %v", err)
	}
	return reg
}

// TestSystemVersionCheckSuccess 验证成功时回显 id 并下发 VersionInfo。
func TestSystemVersionCheckSuccess(t *testing.T) {
	want := remote.VersionInfo{
		Current:   "1.0.0",
		Latest:    "v1.2.0",
		HasUpdate: true,
		URL:       "https://github.com/PoemMisty/CFData-WEB/releases/tag/v1.2.0",
	}
	seen := make(chan string, 1)
	check := func(_ context.Context, client *http.Client, current string) (remote.VersionInfo, error) {
		if client == nil {
			t.Error("检查函数收到的 client 不应为 nil")
		}
		seen <- current
		return want, nil
	}
	ts, _ := startServer(t, Options{Registry: registerSystemForTest(t, want.Current, nil, nil, check)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/version_check","id":"v-1"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemVersion {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeSystemVersion)
	}
	if env.ID != "v-1" {
		t.Fatalf("id = %q，期望回显 v-1", env.ID)
	}
	var payload remote.VersionInfo
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/version 失败: %v", err)
	}
	if payload != want {
		t.Fatalf("payload = %+v，期望 %+v", payload, want)
	}
	select {
	case current := <-seen:
		if current != want.Current {
			t.Fatalf("检查函数 current = %q，期望 %q", current, want.Current)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("检查函数未被调用")
	}
}

// TestSystemVersionCheckFailureSanitized 验证失败只回固定文案，不泄露内部细节。
func TestSystemVersionCheckFailureSanitized(t *testing.T) {
	const secret = "topsecret-token"
	check := func(context.Context, *http.Client, string) (remote.VersionInfo, error) {
		return remote.VersionInfo{}, errors.New("https://api.github.com/x?token=" + secret)
	}
	logf, _ := newLogSink(8)
	ts, _ := startServer(t, Options{Registry: registerSystemForTest(t, "1.0.0", nil, logf, check)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/version_check","id":"v-fail"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemError {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeSystemError)
	}
	if env.ID != "v-fail" {
		t.Fatalf("id = %q，期望回显 v-fail", env.ID)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 失败: %v", err)
	}
	if payload.Message != versionCheckFailedMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, versionCheckFailedMessage)
	}
	if strings.Contains(payload.Message, secret) || strings.Contains(payload.Message, "api.github.com") {
		t.Fatalf("回执泄露内部细节: %q", payload.Message)
	}
}

// TestSystemVersionCheckDoesNotBlockReadLoop 验证版本检查异步执行，读循环可继续处理其它消息。
func TestSystemVersionCheckDoesNotBlockReadLoop(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{}, 1)
	// 兜底释放阻塞中的检查 goroutine，避免断言失败时泄漏。
	defer func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}()

	check := func(context.Context, *http.Client, string) (remote.VersionInfo, error) {
		close(started)
		<-release
		return remote.VersionInfo{Current: "v1.0.0", Latest: "v1.0.0"}, nil
	}
	ts, _ := startServer(t, Options{Registry: registerSystemForTest(t, "v1.0.0", nil, nil, check)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/version_check","id":"v-slow"}`)
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("版本检查 goroutine 未启动")
	}

	// 检查仍阻塞时，读循环应能继续处理下一条消息（未知类型立即回 system/error）。
	writeRaw(t, conn, `{"v":2,"type":"nope/async","id":"n-1"}`)
	assertSystemError(t, readEnvelope(t, conn), "n-1", CodeUnknownType)

	release <- struct{}{}
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemVersion || env.ID != "v-slow" {
		t.Fatalf("异步版本响应异常: %+v", env)
	}
}

// TestSystemVersionCheckSingleFlight 验证检查在途时第二条请求被立即拒绝。
func TestSystemVersionCheckSingleFlight(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{}, 1)
	// 兜底释放阻塞中的首个检查，避免断言失败时泄漏 goroutine。
	defer func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}()

	check := func(context.Context, *http.Client, string) (remote.VersionInfo, error) {
		close(started)
		<-release
		return remote.VersionInfo{Current: "v1.0.0", Latest: "v1.0.0"}, nil
	}
	ts, _ := startServer(t, Options{Registry: registerSystemForTest(t, "v1.0.0", nil, nil, check)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/version_check","id":"v-first"}`)
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("首个版本检查未启动")
	}

	// 首个检查阻塞期间，第二条请求应立即收到忙提示。
	writeRaw(t, conn, `{"v":2,"type":"system/version_check","id":"v-busy"}`)
	busy := readEnvelope(t, conn)
	if busy.Type != TypeSystemError || busy.ID != "v-busy" {
		t.Fatalf("忙回执异常: %+v", busy)
	}
	var busyPayload ErrorPayload
	if err := json.Unmarshal(busy.Data, &busyPayload); err != nil {
		t.Fatalf("解析忙回执失败: %v", err)
	}
	if busyPayload.Message != versionCheckBusyMessage {
		t.Fatalf("忙 message = %q，期望 %q", busyPayload.Message, versionCheckBusyMessage)
	}

	// 释放首个检查，应收到其 system/version 响应。
	release <- struct{}{}
	first := readEnvelope(t, conn)
	if first.Type != TypeSystemVersion || first.ID != "v-first" {
		t.Fatalf("首个检查响应异常: %+v", first)
	}
}

// TestSystemVersionCheckPanicRecovered 验证检查 goroutine panic 时回固定错误而非崩溃进程。
func TestSystemVersionCheckPanicRecovered(t *testing.T) {
	const secret = "panic-secret"
	check := func(context.Context, *http.Client, string) (remote.VersionInfo, error) {
		panic(secret)
	}
	logf, logs := newLogSink(8)
	ts, _ := startServer(t, Options{Registry: registerSystemForTest(t, "v1.0.0", nil, logf, check)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/version_check","id":"v-panic"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeSystemError || env.ID != "v-panic" {
		t.Fatalf("panic 回执异常: %+v", env)
	}
	var payload ErrorPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 system/error 失败: %v", err)
	}
	if payload.Message != versionCheckFailedMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, versionCheckFailedMessage)
	}
	if strings.Contains(payload.Message, secret) {
		t.Fatalf("回执泄露 panic 文本: %q", payload.Message)
	}

	// panic 日志应在发送回执前写入；读取日志断言原始文本只进服务端日志且无裸换行。
	deadline := time.After(testWaitTimeout)
	for {
		select {
		case line := <-logs:
			if !strings.Contains(line, TypeSystemVersionCheck) || !strings.Contains(line, secret) {
				continue
			}
			if strings.ContainsAny(line, "\r\n") {
				t.Fatalf("panic 日志含裸换行: %q", line)
			}
			return
		case <-deadline:
			t.Fatalf("未捕获含 panic 文本 %q 的 %s 日志", secret, TypeSystemVersionCheck)
		}
	}
}

// TestRegisterSystemHandlersValidation 验证 nil 注册表与重复注册均返回错误。
func TestRegisterSystemHandlersValidation(t *testing.T) {
	if err := RegisterSystemHandlers(nil, "1.0.0", nil, nil); err == nil {
		t.Fatal("nil 注册表应报错")
	}

	reg := NewRegistry()
	if err := RegisterSystemHandlers(reg, "1.0.0", nil, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterSystemHandlers(reg, "1.0.0", nil, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}
