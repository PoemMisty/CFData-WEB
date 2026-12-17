package ws

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
)

// newProxyManager 构造带指定初始值的运行期代理管理器。
func newProxyManager(t *testing.T, raw string) *proxycfg.Manager {
	t.Helper()
	mgr := proxycfg.ResolveInitial(raw, nil, nil)
	if raw != "" && mgr.Get() == "" {
		t.Fatalf("测试初始化代理 %q 失败", raw)
	}
	return mgr
}

// registerProxyForTest 注册 proxy 处理器并返回注册表；失败即终止测试。
func registerProxyForTest(t *testing.T, mgr *proxycfg.Manager, logf func(string, ...any)) *Registry {
	t.Helper()
	reg := NewRegistry()
	if err := RegisterProxyHandlers(reg, mgr, logf); err != nil {
		t.Fatalf("注册 proxy 处理器失败: %v", err)
	}
	return reg
}

// TestProxyGetHandler 验证 proxy/get 回显 id 并返回归一化运行期值。
func TestProxyGetHandler(t *testing.T) {
	mgr := newProxyManager(t, "socks5h://user:pass@127.0.0.1:1080")
	ts, _ := startServer(t, Options{Registry: registerProxyForTest(t, mgr, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"proxy/get","id":"g-1"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeProxyData {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeProxyData)
	}
	if env.ID != "g-1" {
		t.Fatalf("id = %q，期望回显 g-1", env.ID)
	}
	var payload proxyDataPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 proxy/data 失败: %v", err)
	}
	if want := "socks5://user:pass@127.0.0.1:1080"; payload.Proxy != want {
		t.Fatalf("proxy = %q，期望归一化值 %q", payload.Proxy, want)
	}
}

// TestProxySetSuccess 验证合法设置成功更新 Manager 并回 success=true。
func TestProxySetSuccess(t *testing.T) {
	mgr := newProxyManager(t, "")
	ts, _ := startServer(t, Options{Registry: registerProxyForTest(t, mgr, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"proxy/set","id":"s-1","data":{"proxy":"socks5h://u:p@127.0.0.1:1080"}}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeProxySaved || env.ID != "s-1" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload proxySavedPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 proxy/saved 失败: %v", err)
	}
	if !payload.Success {
		t.Fatalf("设置应成功，message=%q", payload.Message)
	}
	if payload.Message != "" {
		t.Fatalf("成功回执不应携带 message: %q", payload.Message)
	}
	if got, want := mgr.Get(), "socks5://u:p@127.0.0.1:1080"; got != want {
		t.Fatalf("Manager 未更新: got=%q want=%q", got, want)
	}
}

// TestProxySetClear 验证空字符串表示清除，且回 success=true。
func TestProxySetClear(t *testing.T) {
	mgr := newProxyManager(t, "http://127.0.0.1:8080")
	ts, _ := startServer(t, Options{Registry: registerProxyForTest(t, mgr, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"proxy/set","id":"s-clear","data":{"proxy":""}}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeProxySaved || env.ID != "s-clear" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload proxySavedPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 proxy/saved 失败: %v", err)
	}
	if !payload.Success {
		t.Fatalf("清除应成功，message=%q", payload.Message)
	}
	if got := mgr.Get(); got != "" {
		t.Fatalf("Manager 未清空: %q", got)
	}
}

// TestProxySetFailures 验证各类非法负载回 success=false、状态不变、回执脱敏。
func TestProxySetFailures(t *testing.T) {
	const baseline = "http://127.0.0.1:8080"
	const secret = "topsecret"
	mgr := newProxyManager(t, baseline)
	logf, _ := newLogSink(64)
	ts, _ := startServer(t, Options{Registry: registerProxyForTest(t, mgr, logf)})
	conn := dialWS(t, ts)

	cases := []struct {
		name         string
		payload      string
		wantFixedMsg bool
	}{
		{name: "缺少 data", payload: `{"v":2,"type":"proxy/set","id":"f-nodata"}`, wantFixedMsg: true},
		{name: "data 为 null", payload: `{"v":2,"type":"proxy/set","id":"f-null","data":null}`, wantFixedMsg: true},
		{name: "data 非对象", payload: `{"v":2,"type":"proxy/set","id":"f-raw","data":123}`, wantFixedMsg: true},
		{name: "缺少 proxy", payload: `{"v":2,"type":"proxy/set","id":"f-noproxy","data":{}}`, wantFixedMsg: true},
		{name: "proxy 为 null", payload: `{"v":2,"type":"proxy/set","id":"f-pnull","data":{"proxy":null}}`, wantFixedMsg: true},
		{name: "proxy 非字符串", payload: `{"v":2,"type":"proxy/set","id":"f-ptype","data":{"proxy":123}}`, wantFixedMsg: true},
		{name: "非法 URL", payload: `{"v":2,"type":"proxy/set","id":"f-url","data":{"proxy":"socks5://user:` + secret + `@127.0.0.1:1080/%zz"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeRaw(t, conn, tc.payload)
			env := readEnvelope(t, conn)
			if env.Type != TypeProxySaved {
				t.Fatalf("type = %q，期望 %q", env.Type, TypeProxySaved)
			}
			var payload proxySavedPayload
			if err := json.Unmarshal(env.Data, &payload); err != nil {
				t.Fatalf("解析 proxy/saved 失败: %v", err)
			}
			if payload.Success {
				t.Fatalf("%s 应失败", tc.name)
			}
			if tc.wantFixedMsg && payload.Message != proxySaveInvalidMessage {
				t.Fatalf("message = %q，期望 %q", payload.Message, proxySaveInvalidMessage)
			}
			if !tc.wantFixedMsg {
				// 非法 URL 必须走 netx 校验错误分支：给出非空且区别于负载解析
				// 固定文案的面向用户提示，同时不得回显敏感内容。
				if payload.Message == "" {
					t.Fatal("非法 URL 失败回执应给出面向用户错误")
				}
				if payload.Message == proxySaveInvalidMessage {
					t.Fatalf("非法 URL 不应复用负载解析固定文案: %q", payload.Message)
				}
				if strings.Contains(payload.Message, "127.0.0.1:1080/%zz") {
					t.Fatalf("回执泄露原始 URL 片段: %q", payload.Message)
				}
			}
			if strings.Contains(payload.Message, secret) {
				t.Fatalf("回执泄露 userinfo: %q", payload.Message)
			}
			if strings.Contains(payload.Message, "user:"+secret) {
				t.Fatalf("回执泄露原始 URL 片段: %q", payload.Message)
			}
			if got := mgr.Get(); got != baseline {
				t.Fatalf("失败设置改变了状态: %q", got)
			}
		})
	}
}

// TestProxySetNoAtSecretNotLeaked 验证无 @ 的非法代理（口令片段被 url.Parse
// 视作非法端口）在回执与日志中均不泄露 secret/原始 URL。
func TestProxySetNoAtSecretNotLeaked(t *testing.T) {
	const baseline = "http://127.0.0.1:8080"
	const secret = "topsecret-noat"
	const rawURL = "socks5://user:" + secret
	mgr := newProxyManager(t, baseline)
	logf, logs := newLogSink(8)
	ts, _ := startServer(t, Options{Registry: registerProxyForTest(t, mgr, logf)})
	conn := dialWS(t, ts)

	payload, err := json.Marshal(map[string]any{
		"v": 2, "type": TypeProxySet, "id": "f-noat",
		"data": map[string]string{"proxy": rawURL},
	})
	if err != nil {
		t.Fatalf("构造无 @ 代理负载失败: %v", err)
	}
	writeRaw(t, conn, string(payload))
	env := readEnvelope(t, conn)
	if env.Type != TypeProxySaved || env.ID != "f-noat" {
		t.Fatalf("回执异常: %+v", env)
	}
	var saved proxySavedPayload
	if err := json.Unmarshal(env.Data, &saved); err != nil {
		t.Fatalf("解析 proxy/saved 失败: %v", err)
	}
	if saved.Success {
		t.Fatal("无 @ 非法代理应设置失败")
	}
	if saved.Message == "" {
		t.Fatal("失败回执应给出面向用户错误")
	}
	if strings.Contains(saved.Message, secret) || strings.Contains(saved.Message, rawURL) {
		t.Fatalf("回执泄露 secret/原始 URL: %q", saved.Message)
	}
	if strings.Contains(saved.Message, "socks5://user:") {
		t.Fatalf("回执泄露原始 URL 片段: %q", saved.Message)
	}
	if got := mgr.Get(); got != baseline {
		t.Fatalf("失败设置改变了状态: %q", got)
	}

	line := readLogLine(t, logs, "无 @ proxy/set 失败")
	if strings.Contains(line, secret) || strings.Contains(line, rawURL) {
		t.Fatalf("日志泄露 secret/原始 URL: %q", line)
	}
	if strings.Contains(line, "socks5://user:") {
		t.Fatalf("日志泄露原始 URL 片段: %q", line)
	}
}

// TestProxyHandlersSendFailureLogged 验证发送失败只记录日志、不返回错误。
func TestProxyHandlersSendFailureLogged(t *testing.T) {
	mgr := newProxyManager(t, "http://127.0.0.1:8080")
	logf, logs := newLogSink(8)
	_, _, client := captureSingleClient(t, Options{})
	client.closeNow()

	ctx := context.Background()
	if err := handleProxyGet(ctx, client, Envelope{ID: "g-1"}, mgr, logf); err != nil {
		t.Fatalf("get 发送失败不应返回错误: %v", err)
	}
	raw, err := json.Marshal(map[string]string{"proxy": "http://127.0.0.1:9090"})
	if err != nil {
		t.Fatalf("构造 set 负载失败: %v", err)
	}
	if err := handleProxySet(ctx, client, Envelope{ID: "s-1", Data: raw}, mgr, logf); err != nil {
		t.Fatalf("set 发送失败不应返回错误: %v", err)
	}

	// nil client 与 nil logf 组合必须安全且静默。
	if err := handleProxyGet(ctx, nil, Envelope{ID: "g-nil"}, mgr, nil); err != nil {
		t.Fatalf("nil client 不应返回错误: %v", err)
	}
	badRaw, err := json.Marshal(map[string]string{"proxy": "ftp://127.0.0.1:21"})
	if err != nil {
		t.Fatalf("构造非法 set 负载失败: %v", err)
	}
	if err := handleProxySet(ctx, nil, Envelope{ID: "s-nil", Data: badRaw}, mgr, nil); err != nil {
		t.Fatalf("nil client 不应返回错误: %v", err)
	}

	for _, want := range []string{TypeProxyData, TypeProxySaved} {
		select {
		case line := <-logs:
			if !strings.Contains(line, want) || !strings.Contains(line, "发送失败") {
				t.Fatalf("发送失败日志缺少 %s: %q", want, line)
			}
		case <-time.After(testWaitTimeout):
			t.Fatalf("未收到 %s 发送失败日志", want)
		}
	}
}

// TestRegisterProxyHandlersValidation 验证 nil 参数与重复注册返回错误。
func TestRegisterProxyHandlersValidation(t *testing.T) {
	mgr := newProxyManager(t, "")
	if err := RegisterProxyHandlers(nil, mgr, nil); err == nil {
		t.Fatal("nil 注册表应报错")
	}
	if err := RegisterProxyHandlers(NewRegistry(), nil, nil); err == nil {
		t.Fatal("nil Manager 应报错")
	}

	reg := NewRegistry()
	if err := RegisterProxyHandlers(reg, mgr, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterProxyHandlers(reg, mgr, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}
