package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycheck"
)

// system/proxy_country 消息与负载约定。
const (
	// TypeSystemProxyCountry 是客户端请求/服务端回包共用的消息类型。
	//
	// v2 采用“同类型请求 + 同 id 回包”：客户端上行带 id，服务端以同类型原样
	// 回显 id；连接建立后服务端还会异步主动下发一次（id 为空）。
	TypeSystemProxyCountry = "system/proxy_country"
	// proxyCountryTimeout 是一次检测的整体超时，与 v1 的 7s 一致。
	proxyCountryTimeout = 7 * time.Second
	// proxyCountrySkipped 是跳过检测时回填的固定标签。
	proxyCountrySkipped = "SKIPPED"
)

// proxyCountryPayload 是 system/proxy_country 的 data 负载。
//
// 字段对齐 v1：正常检测回 cfCountry/proxyWarning/geoCheckOK；跳过检测时回
// cfCountry="SKIPPED"、proxyWarning=false、skipGeoCheck=true（省略 geoCheckOK）。
// GeoCheckOK 使用指针以便区分“检测失败(false)”与“跳过未检测(省略)”。
type proxyCountryPayload struct {
	// CFCountry 是 Cloudflare trace 的 loc 标签；跳过时为 SKIPPED。
	CFCountry string `json:"cfCountry"`
	// ProxyWarning 表示是否应提示当前可能处于代理/VPN 环境。
	ProxyWarning bool `json:"proxyWarning"`
	// GeoCheckOK 表示检测是否成功；跳过时省略。
	GeoCheckOK *bool `json:"geoCheckOK,omitempty"`
	// SkipGeoCheck 表示本次是否跳过了检测（配置 runtime.skipGeo）。
	SkipGeoCheck bool `json:"skipGeoCheck,omitempty"`
}

// proxyCountryDetectFunc 是地区/代理检测的抽象，便于测试注入固定结果。
//
// 默认实现为 proxycheck.DetectCountry；参数语义与其一致。
type proxyCountryDetectFunc func(ctx context.Context, client *http.Client, userAgent string) proxycheck.Detection

// RegisterProxyCountryHandlers 注册 system/proxy_country 请求处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - store：实例级配置存储，必须非 nil，用于读取 runtime.skipGeo；
//   - version：原始构建版本号，用于 User-Agent（CFData-WEB/<version>）；
//   - mgr：管理面代理来源，可为 nil（直连）；检测与 v1 一致经管理面代理；
//   - logf：可选日志回调；nil 时静默。检测失败只写脱敏日志，不回传细节。
//
// 成功注册返回 nil；参数非法或类型重复注册时返回错误。处理器在独立 goroutine
// 中执行检测（最多 7s，保证 8s 前端超时先于服务端返回）并以同 id 回包，不阻塞
// 连接读循环；连接后主动下发见 ProxyCountryInitSender。
func RegisterProxyCountryHandlers(
	reg *Registry,
	store *config.Store,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
) error {
	return registerProxyCountryHandlers(reg, store, version, mgr, logf, proxycheck.DetectCountry)
}

// registerProxyCountryHandlers 是 RegisterProxyCountryHandlers 的可注入实现。
func registerProxyCountryHandlers(
	reg *Registry,
	store *config.Store,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
	detect proxyCountryDetectFunc,
) error {
	if reg == nil {
		return errors.New("地区/代理处理器注册表不能为 nil")
	}
	if store == nil {
		return errors.New("配置存储不能为 nil")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if detect == nil {
		detect = proxycheck.DetectCountry
	}
	handler := func(ctx context.Context, c *Client, env Envelope) error {
		// 检测可能耗时最多 7s，放到独立 goroutine，避免阻塞连接读循环（与
		// system/version_check 一致）；回包仍回显请求 id。
		go sendProxyCountryResult(c, env.ID, store, version, mgr, logf, detect)
		return nil
	}
	if err := reg.Register(TypeSystemProxyCountry, handler); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeSystemProxyCountry, err)
	}
	return nil
}

// sendProxyCountryResult 在 goroutine 中执行一次检测并按给定 id 下发结果。
//
// panic 被 recover 后仅写脱敏日志；检测使用连接上下文，连接关闭会取消请求。
// c 为 nil 时直接返回。
func sendProxyCountryResult(
	c *Client,
	id string,
	store *config.Store,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
	detect proxyCountryDetectFunc,
) {
	if c == nil || store == nil {
		return
	}
	ctx := c.Context()
	defer func() {
		if rec := recover(); rec != nil {
			logf("WS %s 检测 panic: %s", TypeSystemProxyCountry, sanitizeLogField(fmt.Sprint(rec)))
		}
	}()
	payload := evaluateProxyCountry(ctx, store.Get().Runtime.SkipGeo, version, mgr, logf, detect, resolverForConfig(store.Get()))
	sendProxyCountry(ctx, c, id, payload, logf)
}

// ProxyCountryInitSender 返回可用于连接建立后主动下发检测结果的回调。
//
// 该回调只读取 store 快照并在独立 goroutine 中执行检测，不阻塞 config/init 等
// 同步下发；下发使用空 id 的广播语义。连接关闭时 ctx 取消会尽快结束检测。
// store 或 client 为 nil 时安全跳过，logf 为 nil 时静默。
func ProxyCountryInitSender(
	store *config.Store,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
) func(*Client) {
	// 在返回闭包前归一化一次 logf，避免在闭包内就地改写被多个 goroutine 捕获的
	// 变量（数据竞争）；之后闭包只读该归一化值。
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return func(c *Client) {
		if c == nil || store == nil {
			return
		}
		go sendInitialProxyCountry(c, store, version, mgr, logf, proxycheck.DetectCountry)
	}
}

// sendInitialProxyCountry 在 goroutine 中执行检测并主动下发一次 system/proxy_country。
//
// panic 被 recover 后仅写脱敏日志，避免单个连接的异常检测影响服务；发送失败由
// sendEnvelopeLogged 记录并吞掉。
func sendInitialProxyCountry(
	c *Client,
	store *config.Store,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
	detect proxyCountryDetectFunc,
) {
	defer func() {
		if rec := recover(); rec != nil {
			logf("WS %s 主动下发 panic: %s", TypeSystemProxyCountry, sanitizeLogField(fmt.Sprint(rec)))
		}
	}()
	payload := evaluateProxyCountry(c.Context(), store.Get().Runtime.SkipGeo, version, mgr, logf, detect, resolverForConfig(store.Get()))
	sendProxyCountry(c.Context(), c, "", payload, logf)
}

// evaluateProxyCountry 执行一次检测并构造负载。
//
// 跳过检测时返回固定 SKIPPED 负载；否则经管理面代理构造 7s 客户端执行检测。
// 检测失败按告警处理（proxyWarning=true、geoCheckOK=false），并在服务端日志记录
// 已脱敏的错误文本。ctx 取消会中止请求并按失败返回。
func evaluateProxyCountry(
	ctx context.Context,
	skip bool,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
	detect proxyCountryDetectFunc,
	resolvers ...*netx.Resolver,
) proxyCountryPayload {
	if skip {
		return proxyCountryPayload{
			CFCountry:    proxyCountrySkipped,
			ProxyWarning: false,
			SkipGeoCheck: true,
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, proxyCountryTimeout)
	defer cancel()
	client := managementHTTPClient(mgr, proxyCountryTimeout, logf, resolvers...)
	defer client.CloseIdleConnections()
	det := detect(reqCtx, client, proxycheck.UserAgent(version))
	if det.Err != nil {
		logf("WS %s 检测失败: %s", TypeSystemProxyCountry, sanitizeLogField(det.Err.Error()))
	}
	ok := det.OK
	warning := !ok || proxycheck.ShouldWarnProxyCountry(det.Country)
	return proxyCountryPayload{
		CFCountry:    det.Country,
		ProxyWarning: warning,
		GeoCheckOK:   &ok,
	}
}

// sendProxyCountry 序列化负载并以给定 id 下发 system/proxy_country。
//
// 序列化失败只写脱敏日志（理论上不会发生）；发送失败由 sendEnvelopeLogged 处理。
func sendProxyCountry(
	ctx context.Context,
	c *Client,
	id string,
	payload proxyCountryPayload,
	logf func(string, ...any),
) {
	raw, err := json.Marshal(payload)
	if err != nil {
		logHandlerError(logf, TypeSystemProxyCountry, id, err)
		return
	}
	sendEnvelopeLogged(ctx, c, Envelope{
		V:    ProtocolVersion,
		Type: TypeSystemProxyCountry,
		ID:   id,
		Data: raw,
	}, logf)
}
