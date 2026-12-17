package ws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/proxycheck"
)

// proxyCountryStore 构造带指定 skipGeo 的配置存储。
func proxyCountryStore(skip bool) *config.Store {
	cfg := config.Default()
	cfg.Runtime.SkipGeo = skip
	return config.NewStore("", cfg)
}

// proxyCountryRegistry 用固定检测结果注册 system/proxy_country。
func proxyCountryRegistry(t *testing.T, store *config.Store, det proxycheck.Detection) *Registry {
	t.Helper()
	reg := NewRegistry()
	detect := func(context.Context, *http.Client, string) proxycheck.Detection { return det }
	if err := registerProxyCountryHandlers(reg, store, "v2.0.0", nil, nil, detect); err != nil {
		t.Fatalf("注册失败: %v", err)
	}
	return reg
}

// decodeProxyCountry 解析 system/proxy_country 负载。
func decodeProxyCountry(t *testing.T, env Envelope) proxyCountryPayload {
	t.Helper()
	if env.Type != TypeSystemProxyCountry {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeSystemProxyCountry)
	}
	var payload proxyCountryPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析负载失败: %v", err)
	}
	return payload
}

// TestProxyCountryRequestWarns 验证非白名单标签回包告警并回显 id。
func TestProxyCountryRequestWarns(t *testing.T) {
	reg := proxyCountryRegistry(t, proxyCountryStore(false), proxycheck.Detection{Country: "HK", OK: true})
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/proxy_country","id":"p-1"}`)
	env := readEnvelope(t, conn)
	if env.ID != "p-1" {
		t.Fatalf("id = %q，期望回显 p-1", env.ID)
	}
	payload := decodeProxyCountry(t, env)
	if !payload.ProxyWarning || payload.CFCountry != "HK" {
		t.Fatalf("payload = %+v，期望 HK 告警", payload)
	}
	if payload.GeoCheckOK == nil || !*payload.GeoCheckOK {
		t.Fatalf("geoCheckOK 应为 true，实际 %+v", payload.GeoCheckOK)
	}
	if payload.SkipGeoCheck {
		t.Fatal("正常检测不应标记 skipGeoCheck")
	}
}

// TestProxyCountryRequestAllowed 验证 CN 标签不告警。
func TestProxyCountryRequestAllowed(t *testing.T) {
	reg := proxyCountryRegistry(t, proxyCountryStore(false), proxycheck.Detection{Country: "CN", OK: true})
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/proxy_country","id":"p-2"}`)
	payload := decodeProxyCountry(t, readEnvelope(t, conn))
	if payload.ProxyWarning || payload.CFCountry != "CN" {
		t.Fatalf("payload = %+v，期望 CN 不告警", payload)
	}
}

// TestProxyCountrySkip 验证 skipGeo 时回固定 SKIPPED 且省略 geoCheckOK。
func TestProxyCountrySkip(t *testing.T) {
	reg := proxyCountryRegistry(t, proxyCountryStore(true), proxycheck.Detection{Country: "HK", OK: true})
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/proxy_country","id":"p-skip"}`)
	payload := decodeProxyCountry(t, readEnvelope(t, conn))
	if payload.CFCountry != proxyCountrySkipped || payload.ProxyWarning || !payload.SkipGeoCheck {
		t.Fatalf("payload = %+v，期望 SKIPPED 跳过", payload)
	}
	if payload.GeoCheckOK != nil {
		t.Fatalf("跳过时应省略 geoCheckOK，实际 %v", *payload.GeoCheckOK)
	}
}

// TestProxyCountryDetectionFailureWarns 验证检测失败按告警回包。
func TestProxyCountryDetectionFailureWarns(t *testing.T) {
	reg := proxyCountryRegistry(t, proxyCountryStore(false), proxycheck.Detection{Err: errors.New("boom")})
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/proxy_country","id":"p-fail"}`)
	payload := decodeProxyCountry(t, readEnvelope(t, conn))
	if !payload.ProxyWarning {
		t.Fatalf("检测失败应告警，实际 %+v", payload)
	}
	if payload.GeoCheckOK == nil || *payload.GeoCheckOK {
		t.Fatalf("geoCheckOK 应为 false，实际 %+v", payload.GeoCheckOK)
	}
}

// TestProxyCountryRequestDoesNotBlockReadLoop 验证请求检测异步执行，不阻塞读循环，
// 且回包仍回显请求 id。
func TestProxyCountryRequestDoesNotBlockReadLoop(t *testing.T) {
	store := proxyCountryStore(false)
	entered := make(chan struct{})
	release := make(chan struct{})
	detect := func(context.Context, *http.Client, string) proxycheck.Detection {
		close(entered)
		<-release
		return proxycheck.Detection{Country: "CN", OK: true}
	}
	reg := NewRegistry()
	if err := registerProxyCountryHandlers(reg, store, "v1", nil, nil, detect); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("demo/ping", func(ctx context.Context, c *Client, env Envelope) error {
		sendEnvelopeLogged(ctx, c, Envelope{V: ProtocolVersion, Type: "demo/pong", ID: env.ID}, nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"system/proxy_country","id":"p-slow"}`)
	select {
	case <-entered:
	case <-time.After(testWaitTimeout):
		t.Fatal("检测未开始")
	}
	// 检测仍阻塞时发送其它请求：读循环应可继续处理，说明请求检测未阻塞连接。
	writeRaw(t, conn, `{"v":2,"type":"demo/ping","id":"r-1"}`)
	env := readEnvelope(t, conn)
	if env.Type != "demo/pong" || env.ID != "r-1" {
		t.Fatalf("读循环被阻塞，收到 %+v", env)
	}
	close(release)
	result := readEnvelope(t, conn)
	if result.Type != TypeSystemProxyCountry || result.ID != "p-slow" {
		t.Fatalf("异步回包异常: %+v", result)
	}
}

// TestProxyCountryInitSenderPushes 验证连接后异步主动下发空 id 结果。
func TestProxyCountryInitSenderPushes(t *testing.T) {
	store := proxyCountryStore(false)
	detect := func(context.Context, *http.Client, string) proxycheck.Detection {
		return proxycheck.Detection{Country: "US", OK: true}
	}
	reg := NewRegistry()
	if err := registerProxyCountryHandlers(reg, store, "v1", nil, nil, detect); err != nil {
		t.Fatal(err)
	}
	ts, _ := startServer(t, Options{
		Registry: reg,
		OnConnect: func(c *Client) {
			sendInitialProxyCountry(c, store, "v1", nil, nil, detect)
		},
	})
	conn := dialWS(t, ts)

	env := readEnvelope(t, conn)
	if env.ID != "" {
		t.Fatalf("主动下发 id 应为空，实际 %q", env.ID)
	}
	payload := decodeProxyCountry(t, env)
	if payload.CFCountry != "US" || !payload.ProxyWarning {
		t.Fatalf("payload = %+v，期望 US 告警", payload)
	}
}

// TestProxyCountryInitSenderDoesNotBlockReadLoop 验证主动下发异步执行，不阻塞读循环。
func TestProxyCountryInitSenderDoesNotBlockReadLoop(t *testing.T) {
	store := proxyCountryStore(false)
	entered := make(chan struct{})
	release := make(chan struct{})
	detect := func(context.Context, *http.Client, string) proxycheck.Detection {
		close(entered)
		<-release
		return proxycheck.Detection{Country: "CN", OK: true}
	}
	reg := NewRegistry()
	if err := reg.Register("demo/ping", func(ctx context.Context, c *Client, env Envelope) error {
		sendEnvelopeLogged(ctx, c, Envelope{V: ProtocolVersion, Type: "demo/pong", ID: env.ID}, nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ts, _ := startServer(t, Options{
		Registry:  reg,
		OnConnect: func(c *Client) { go sendInitialProxyCountry(c, store, "v1", nil, nil, detect) },
	})
	conn := dialWS(t, ts)
	select {
	case <-entered:
	case <-time.After(testWaitTimeout):
		t.Fatal("检测未开始")
	}
	// 检测仍阻塞时发送请求：读循环应可继续处理，说明主动下发未阻塞连接。
	writeRaw(t, conn, `{"v":2,"type":"demo/ping","id":"r-1"}`)
	env := readEnvelope(t, conn)
	if env.Type != "demo/pong" || env.ID != "r-1" {
		t.Fatalf("读循环被阻塞，收到 %+v", env)
	}
	close(release)
}
