package ws

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// speedURLTestTransport 按被测主机名返回可用/不可用，避免真实外网。
type speedURLTestTransport struct {
	// ok 为 true 的主机返回 200 + 非空体。
	ok map[string]bool
}

// RoundTrip 构造内存响应。
func (t speedURLTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	code := http.StatusInternalServerError
	if t.ok[req.URL.Hostname()] {
		code = http.StatusOK
	}
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader("x")),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

// newTestSelector 返回按 host 可用性返回的 Selector。
func newTestSelector(okHosts ...string) *speed.Selector {
	ok := make(map[string]bool, len(okHosts))
	for _, host := range okHosts {
		ok[host] = true
	}
	return speed.NewSelector(func() *http.Client {
		return &http.Client{Transport: speedURLTestTransport{ok: ok}}
	})
}

// TestBuildSpeedURLStatusEnvelope 验证负载形状、标签与未测状态。
func TestBuildSpeedURLStatusEnvelope(t *testing.T) {
	sel := speed.NewSelector(nil)
	extras := []string{"custom.example/x", "auto", "  "}
	env, err := buildSpeedURLStatusEnvelope(sel, extras)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	if env.V != ProtocolVersion || env.Type != TypeSpeedURLStatus || env.ID != "" {
		t.Fatalf("信封字段异常: %+v", env)
	}
	var payload speedURLStatusPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析负载失败: %v", err)
	}
	if payload.Ready {
		t.Fatal("未探测时 ready 应为 false")
	}
	wantLabels := []string{"CF", "内置", "自定义"}
	if len(payload.URLs) != len(wantLabels) {
		t.Fatalf("状态项 = %d，期望 %d: %+v", len(payload.URLs), len(wantLabels), payload.URLs)
	}
	for i, label := range wantLabels {
		if payload.URLs[i].Label != label {
			t.Fatalf("第 %d 项标签 = %q，期望 %q", i, payload.URLs[i].Label, label)
		}
		if payload.URLs[i].Tested || payload.URLs[i].Available {
			t.Fatalf("未探测项应为未测: %+v", payload.URLs[i])
		}
	}
}

// TestBuildSpeedURLStatusEnvelopeReady 验证探测后 ready 与可用性同步。
func TestBuildSpeedURLStatusEnvelopeReady(t *testing.T) {
	sel := newTestSelector("speed.okl.abrdns.com")
	sel.Prepare(context.Background(), nil)
	env, err := buildSpeedURLStatusEnvelope(sel, nil)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	var payload speedURLStatusPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析负载失败: %v", err)
	}
	if !payload.Ready {
		t.Fatal("探测后 ready 应为 true")
	}
	// CF 不可用、内置可用。
	if payload.URLs[0].Available || !payload.URLs[0].Tested {
		t.Fatalf("CF 应为已测不可用: %+v", payload.URLs[0])
	}
	if !payload.URLs[1].Available || !payload.URLs[1].Tested {
		t.Fatalf("内置应为已测可用: %+v", payload.URLs[1])
	}
}

// TestResolveSpeedURLUsesSelector 验证动作期按选择器解析 auto、显式地址不改写。
func TestResolveSpeedURLUsesSelector(t *testing.T) {
	env := newSpeedTestEnv(t)
	cfg := config.Default()
	// 默认选择器未 Prepare 时 auto 按新默认回退内置源 OKLURL。
	if got := env.handlers.resolveSpeedURL(cfg, "auto"); got != speed.OKLURL {
		t.Fatalf("默认 auto 应回退内置源，实际 %q", got)
	}
	// 注入一个 CF 可用、内置不可用的选择器：内置优先但不可用时回退 CF 官方源。
	cfSel := newTestSelector("speed.cloudflare.com")
	cfSel.Prepare(context.Background(), nil)
	env.handlers.selector = cfSel
	if got := env.handlers.resolveSpeedURL(cfg, "auto"); got != speed.DefaultURL {
		t.Fatalf("内置不可用应回退 CF 官方源，实际 %q", got)
	}
	// 再注入内置可用、CF 不可用的选择器：auto 优先内置源。
	sel := newTestSelector(speed.OKLURL)
	sel.Prepare(context.Background(), nil)
	env.handlers.selector = sel

	if got := env.handlers.resolveSpeedURL(cfg, "auto"); got != speed.OKLURL {
		t.Fatalf("auto 应优先内置源，实际 %q", got)
	}
	if got := env.handlers.resolveSpeedURL(cfg, ""); got != speed.OKLURL {
		t.Fatalf("空值应按自动选源，实际 %q", got)
	}
	if got := env.handlers.resolveSpeedURL(cfg, "custom.example/x"); got != "custom.example/x" {
		t.Fatalf("显式地址不应改写，实际 %q", got)
	}
}

// readURLStatus 读取一帧 `speed/url_status` 并解析负载。
func readURLStatus(t *testing.T, ctx context.Context, conn *websocket.Conn) speedURLStatusPayload {
	t.Helper()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("读取 speed/url_status 帧失败: %v", err)
	}
	env, err := ParseEnvelope(data)
	if err != nil {
		t.Fatalf("解析信封失败: %v", err)
	}
	if env.Type != TypeSpeedURLStatus || env.ID != "" {
		t.Fatalf("信封异常: %+v", env)
	}
	var payload speedURLStatusPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析负载失败: %v", err)
	}
	return payload
}

// TestSpeedURLStatusSenderPreparesAutoSelection 验证 OnConnect 两阶段真实装配。
//
// 不手工调用 Prepare：由 SpeedURLStatusSender 驱动探测与自动选源，再让处理器用同一
// Selector 解析 auto，确保 CF 不可用时回退内置源（覆盖“阶段二只 Ensure”的缺陷）。
func TestSpeedURLStatusSenderPreparesAutoSelection(t *testing.T) {
	logf, _ := newLogSink(8)
	_, conn, client := captureSingleClient(t, Options{})
	store := config.NewStore("", config.Default())
	sel := newTestSelector(speed.OKLURL) // CF 不可用、内置可用
	sender := SpeedURLStatusSender(store, sel, logf)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	sender(client)

	// 阶段一：同步快照，尚未探测。
	first := readURLStatus(t, ctx, conn)
	if first.Ready {
		t.Fatal("首帧 ready 应为 false")
	}
	// 阶段二：异步 Prepare 后 ready=true，CF 不可用、内置可用。
	second := readURLStatus(t, ctx, conn)
	if !second.Ready {
		t.Fatal("第二帧 ready 应为 true")
	}
	if second.URLs[0].Available || !second.URLs[0].Tested {
		t.Fatalf("CF 应为已测不可用: %+v", second.URLs[0])
	}
	if !second.URLs[1].Available || !second.URLs[1].Tested {
		t.Fatalf("内置应为已测可用: %+v", second.URLs[1])
	}

	// 与处理器共享同一 Selector；不手工 Prepare，真实 speed/start 应回退内置。
	env := newSpeedTestEnv(t)
	env.handlers.selector = sel
	if got := env.handlers.resolveSpeedURL(config.Default(), "auto"); got != speed.OKLURL {
		t.Fatalf("OnConnect 探测后 auto 应回退内置源，实际 %q", got)
	}
	optsCh := make(chan speed.Options, 1)
	env.handlers.measure = func(_ context.Context, opts speed.Options) (speed.Measurement, error) {
		optsCh <- opts
		return speed.Measurement{IP: opts.IP, Port: opts.Port, Tested: true, MBps: 5, Text: "5.00MB/s"}, nil
	}
	if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"ip":"1.1.1.1","port":443}`)}); err != nil {
		t.Fatalf("handleStart 返回错误: %v", err)
	}
	select {
	case opts := <-optsCh:
		if opts.URL != speed.OKLURL {
			t.Fatalf("speed/start 自动选源应回退内置，实际 %q", opts.URL)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未调用 measure")
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedURLStatusSenderNilSafe 验证 nil 参数不 panic。
func TestSpeedURLStatusSenderNilSafe(t *testing.T) {
	sender := SpeedURLStatusSender(nil, nil, nil)
	if sender == nil {
		t.Fatal("应返回非 nil 回调")
	}
	sender(nil)
}

// TestSendSpeedURLStatusLive 验证首阶段可正常下发空 id 的 `speed/url_status` 快照。
func TestSendSpeedURLStatusLive(t *testing.T) {
	logf, _ := newLogSink(4)
	_, conn, client := captureSingleClient(t, Options{})
	sel := newTestSelector() // 假 Transport，未探测
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	sendSpeedURLStatus(ctx, client, sel, nil, logf)
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("读取发送帧失败: %v", err)
	}
	env, err := ParseEnvelope(data)
	if err != nil {
		t.Fatalf("解析信封失败: %v", err)
	}
	if env.Type != TypeSpeedURLStatus || env.ID != "" {
		t.Fatalf("信封异常: %+v", env)
	}
	var payload speedURLStatusPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析负载失败: %v", err)
	}
	if payload.Ready {
		t.Fatal("未探测时 ready 应为 false")
	}
}

// TestSpeedURLStatusSenderCanceledSilent 验证关停期不记录发送失败噪声。
func TestSpeedURLStatusSenderCanceledSilent(t *testing.T) {
	logf, logs := newLogSink(4)
	_, _, client := captureSingleClient(t, Options{})
	client.closeNow() // 模拟连接关停，客户端上下文已取消
	store := config.NewStore("", config.Default())
	sender := SpeedURLStatusSender(store, newTestSelector(), logf)
	sender(client)
	select {
	case line := <-logs:
		t.Fatalf("关停期不应记录日志: %q", line)
	case <-time.After(100 * time.Millisecond):
	}
}
