package ws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// speedURLProbeTimeout 是连接后主动探测测速地址可用性的整体超时。
//
// 与 CLI/v1 的 5s 一致；实际客户端由 Selector 注入（管理面代理 + 5s）。
const speedURLProbeTimeout = 5 * time.Second

// NewSpeedSelector 构造带管理面代理客户端的测速地址选择器。
//
// 每次探测通过 proxyGet 读取当前运行期代理（可为 nil，表示无代理），并构造独立
// 5s 客户端，保证配置变更后探测使用最新代理、探测之间不共享连接池。logf 用于
// 记录客户端构造告警，nil 时静默。返回的实例无包级状态，可并发使用。
func NewSpeedSelector(proxyGet func() string, logf func(string, ...any), stores ...*config.Store) *speed.Selector {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	var store *config.Store
	if len(stores) > 0 {
		store = stores[0]
	}
	return speed.NewSelector(func() *http.Client {
		proxy := ""
		if proxyGet != nil {
			proxy = proxyGet()
		}
		return netx.ManagementHTTPClient(proxy, speedURLProbeTimeout, logf, resolverFromStore(store))
	})
}

// SpeedURLStatusSender 返回用于 OnConnect 的测速地址可用性下发回调。
//
// 两阶段下发：连接建立后先**同步**发送当前快照（此时可能 ready=false），随后在
// 独立 goroutine 中经 `Prepare` 探测内置源、回填自动选源结果并重发 ready 快照。同步
// 阶段不探测，避免阻塞 config/init 之后的读循环。
//
// 探测使用 `context.WithoutCancel(c.Context())` + 5s 超时：连接关闭/刷新时探测仍能
// 完成并写入共享 Selector，避免短命连接把可用性固定为未测/不可用；发送阶段仍用
// 连接上下文，断连时静默。store、selector 或 client 为 nil 时安全跳过；logf 为 nil
// 时静默。
func SpeedURLStatusSender(
	store *config.Store,
	selector *speed.Selector,
	logf func(string, ...any),
) func(*Client) {
	// 返回闭包前归一化一次 logf，避免在闭包内改写被多个 goroutine 捕获的变量。
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return func(c *Client) {
		if c == nil || store == nil || selector == nil {
			return
		}
		extras := speedURLExtrasFromConfig(store.Get())
		// 阶段一：立即下发当前快照（可能尚未探测，ready=false）。
		sendSpeedURLStatus(c.Context(), c, selector, extras, logf)
		// 阶段二：异步探测后重发 ready 快照，不阻塞读循环。
		go func() {
			// 探测脱离连接生命周期，断连后仍完成；Resolve 的自动选源依赖 Prepare
			// 写入的 selected，否则 speed/start|batch 的 auto 会恒为 CF。
			ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Context()), speedURLProbeTimeout)
			defer cancel()
			selector.Prepare(ctx, extras)
			sendSpeedURLStatus(c.Context(), c, selector, extras, logf)
		}()
	}
}

// buildSpeedURLStatusEnvelope 构造 `speed/url_status` 下行信封（空 id）。
//
// 负载直接使用 speed.StatusPayload（字段 ready/urls[url,label,available,tested]），
// 与前端 `web/src/lib/ws/protocol.ts` 保持一致。编码失败返回错误。
func buildSpeedURLStatusEnvelope(selector *speed.Selector, extras []string) (Envelope, error) {
	raw, err := json.Marshal(selector.Status(extras))
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{V: ProtocolVersion, Type: TypeSpeedURLStatus, Data: raw}, nil
}

// sendSpeedURLStatus 把当前可用性快照编码为 `speed/url_status`（空 id）下发。
//
// 编码失败或发送失败仅经 logf 记录脱敏日志，不返回错误，避免影响连接读循环。
// 连接关停期（上下文已取消或写入返回取消/超时）属正常路径，静默返回，避免刷
// “发送失败”噪声；其它真实写入失败仍记录。
func sendSpeedURLStatus(
	ctx context.Context,
	c *Client,
	selector *speed.Selector,
	extras []string,
	logf func(string, ...any),
) {
	if c == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// 已取消的连接无需编码与写入。
	if ctx.Err() != nil {
		return
	}
	env, err := buildSpeedURLStatusEnvelope(selector, extras)
	if err != nil {
		if logf != nil {
			logf("WS %s 编码失败: %s", TypeSpeedURLStatus, sanitizeLogField(err.Error()))
		}
		return
	}
	if err := c.Send(ctx, env); err != nil {
		// 关停期取消属正常路径，不记录；其它错误仍脱敏记录。
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return
		}
		if logf != nil {
			logf("WS %s 发送失败 id=: %s", TypeSpeedURLStatus, sanitizeLogField(err.Error()))
		}
	}
}

// speedURLStatusPayload 是 `speed/url_status` 的负载形状（与 speed.StatusPayload 一致）。
//
// 仅用于文档/测试引用，实际序列化直接使用 speed.StatusPayload；保留别名避免测试
// 依赖内部字段时出现形状漂移。
type speedURLStatusPayload = speed.StatusPayload
