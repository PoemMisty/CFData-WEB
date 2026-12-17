package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// system/ 版本相关消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeSystemVersionCheck 是客户端检查更新的上行请求，无业务负载。
	TypeSystemVersionCheck = "system/version_check"
	// TypeSystemVersion 是 system/version_check 的下行响应，回显请求 id。
	TypeSystemVersion = "system/version"
)

// versionCheckTimeout 是版本检查出站请求的超时时间。
const versionCheckTimeout = 10 * time.Second

// versionCheckFailedMessage 是版本检查失败时下发给用户的固定文案。
//
// 不携带任何底层错误细节（URL、响应体、凭据），仅供前端提示。
const versionCheckFailedMessage = "检查更新失败，请稍后重试"

// versionCheckBusyMessage 是已有检查在途时的固定提示。
//
// 单飞（single-flight）拒绝并发检查，文案不含内部细节，仅提示用户稍候。
const versionCheckBusyMessage = "正在检查更新，请稍候"

// versionCheckFunc 是版本检查的抽象，便于测试注入固定结果或错误。
//
// 默认实现为 remote.CheckLatest；参数与返回值语义与其一致。
type versionCheckFunc func(ctx context.Context, client *http.Client, current string) (remote.VersionInfo, error)

// RegisterSystemHandlers 注册 system/ 命名空间中的版本检查处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - version：当前构建版本，用于填充 VersionInfo.Current 与更新判断；
//   - mgr：管理面代理来源，可为 nil（表示直连），用于构造出站客户端；
//   - logf：可选日志回调（格式同 fmt.Printf）；nil 时静默。检查失败仅在
//     服务端日志记录脱敏细节，不回传给客户端。
//
// 仅注册 system/version_check；system/version 由处理器作为同 id 响应下发。
// 类型重复注册或注册表为 nil 时返回错误。
func RegisterSystemHandlers(reg *Registry, version string, mgr proxyResolver, logf func(string, ...any), stores ...*config.Store) error {
	return registerSystemHandlers(reg, version, mgr, logf, remote.CheckLatest, stores...)
}

// registerSystemHandlers 是 RegisterSystemHandlers 的内部实现，允许注入
// versionCheckFunc 以便测试在不起真实网络的情况下覆盖成功/失败分支。
func registerSystemHandlers(
	reg *Registry,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
	check versionCheckFunc,
	stores ...*config.Store,
) error {
	if reg == nil {
		return errors.New("system 处理器注册表不能为 nil")
	}
	// 统一为可调用日志函数，避免处理器内部反复判空。
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if check == nil {
		check = remote.CheckLatest
	}
	var store *config.Store
	if len(stores) > 0 {
		store = stores[0]
	}
	// 实例级单飞标记：随注册生命周期存在，避免同一服务实例内并发检查更新。
	// 不放在包级，避免多个 Server/测试实例互相影响。忙时立即回固定文案，
	// 防止单连接灌入大量请求导致无限 goroutine 与并发出站到 GitHub。
	var checking atomic.Bool
	handler := func(ctx context.Context, c *Client, env Envelope) error {
		if !checking.CompareAndSwap(false, true) {
			sendEnvelopeLogged(ctx, c, NewSystemError(env.ID, versionCheckBusyMessage, CodeHandlerFailed), logf)
			return nil
		}
		go func() {
			// defer 顺序（LIFO）：先注册 Store(false)，最后执行，确保成功/失败/panic
			// 都复位单飞标记；recover 在其之前执行以兜底 panic。
			defer checking.Store(false)
			defer recoverVersionCheck(ctx, c, env.ID, logf)
			runVersionCheck(ctx, c, env.ID, version, mgr, logf, check, store)
		}()
		return nil
	}
	if err := reg.Register(TypeSystemVersionCheck, handler); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeSystemVersionCheck, err)
	}
	return nil
}

// runVersionCheck 执行一次版本检查并发送结果，供异步 goroutine 调用。
//
// 使用管理面代理构造带超时的客户端；检查失败或序列化失败时下发 system/error
// 固定文案（回显 id），成功时下发 system/version。发送失败由 sendEnvelopeLogged
// 记录并吞掉，调用方无需处理。
func runVersionCheck(
	ctx context.Context,
	c *Client,
	id string,
	version string,
	mgr proxyResolver,
	logf func(string, ...any),
	check versionCheckFunc,
	store *config.Store,
) {
	// 派生独立超时：即使连接仍然存活，也不会让检查超过 versionCheckTimeout。
	reqCtx, cancel := context.WithTimeout(ctx, versionCheckTimeout)
	defer cancel()

	var resolvers []*netx.Resolver
	if resolver := resolverFromStore(store); resolver != nil {
		resolvers = append(resolvers, resolver)
	}
	client := managementHTTPClient(mgr, versionCheckTimeout, logf, resolvers...)
	defer client.CloseIdleConnections()

	info, err := check(reqCtx, client, version)
	if err != nil {
		logHandlerError(logf, TypeSystemVersionCheck, id, err)
		sendEnvelopeLogged(ctx, c, NewSystemError(id, versionCheckFailedMessage, CodeHandlerFailed), logf)
		return
	}
	raw, err := json.Marshal(info)
	if err != nil {
		logHandlerError(logf, TypeSystemVersionCheck, id, err)
		sendEnvelopeLogged(ctx, c, NewSystemError(id, versionCheckFailedMessage, CodeHandlerFailed), logf)
		return
	}
	sendEnvelopeLogged(ctx, c, Envelope{
		V:    ProtocolVersion,
		Type: TypeSystemVersion,
		ID:   id,
		Data: raw,
	}, logf)
}

// recoverVersionCheck 在版本检查 goroutine panic 时记录脱敏日志并回固定错误。
//
// 必须直接 defer 调用才能捕获同 goroutine 的 panic；原始 panic 文本经
// sanitizeLogField 只写服务端日志，客户端只收到面向用户的固定文案。无 panic 时
// 为空操作。
func recoverVersionCheck(ctx context.Context, c *Client, id string, logf func(string, ...any)) {
	rec := recover()
	if rec == nil {
		return
	}
	logf("WS %s panic id=%s: %s",
		TypeSystemVersionCheck, sanitizeLogField(id), sanitizeLogField(fmt.Sprint(rec)))
	sendEnvelopeLogged(ctx, c, NewSystemError(id, versionCheckFailedMessage, CodeHandlerFailed), logf)
}
