package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// config/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeConfigGet 是客户端主动拉取配置的上行请求。
	TypeConfigGet = "config/get"
	// TypeConfigData 是 config/get 的下行响应，负载为 {config}。
	TypeConfigData = "config/data"
	// TypeConfigSave 是客户端保存配置的上行请求，负载为 {config}。
	TypeConfigSave = "config/save"
	// TypeConfigSaved 是 config/save 的下行回执，负载为 {success,message?,persisted}。
	TypeConfigSaved = "config/saved"
	// TypeConfigReset 是客户端重置配置的上行请求。
	TypeConfigReset = "config/reset"
	// TypeConfigResetResult 是 config/reset 的下行回执，负载为 ResetConfigResult。
	TypeConfigResetResult = "config/reset_result"
	// TypeConfigInit 是连接建立后服务端主动下发的配置快照，id 为空。
	TypeConfigInit = "config/init"
)

// 配置处理器下发给用户的固定文案。
//
// 设计原则：失败回执只给可操作的概括信息，绝不携带文件绝对路径、令牌等内部
// 细节；具体错误只写入日志。成功重置文案需明确 token 与备份被保留。
const (
	configSaveInvalidMessage  = "配置保存失败：配置数据无效"
	configSaveFailedMessage   = "配置保存失败：配置校验未通过或写入失败"
	configResetSuccessMessage = "已重置为默认配置，GitHub token 与备份已保留"
	configResetFailedMessage  = "配置重置失败：写入默认配置失败，请检查配置文件权限后重试"
	// configSavePersistFailedMessage 用于“内存已应用、落盘失败”的部分成功回执。
	configSavePersistFailedMessage = "配置已应用，但未能写入配置文件（路径不可写），重启后将恢复为磁盘上的旧配置或默认配置"
	// configResetPersistFailedMessage 用于“内存已重置、落盘失败”的部分成功回执。
	configResetPersistFailedMessage = "已重置并应用，但未能写入配置文件（路径不可写），重启后将恢复为磁盘上的旧配置或默认配置"
)

// configDataPayload 是 config/data 与 config/init 的 data 负载。
type configDataPayload struct {
	// Config 是当前配置快照，字段与 internal/config 的 File 一致。
	Config config.File `json:"config"`
	// DebugLogPath 是调试日志文件的实际绝对路径（非敏感运行信息）。为空时
	// 省略，用于兼容不提供该字段的调用方；前端设置页据此展示日志位置。
	DebugLogPath string `json:"debugLogPath,omitempty"`
}

// ConfigHandlerOptions 是 config 处理器的可选装配参数。
//
// 依赖全部经结构体注入，避免全局状态：Logf 用于脱敏内部日志；DebugLogPath 是
// 下发给客户端的日志文件路径；OnRuntimeDebugChange 在配置成功应用（含落盘失败
// 但内存生效）后收到最新的 canonical runtime.debug，用于即时重新接线调试日志。
// 零值即保持既有行为（静默日志、不下发路径、不回调）。
type ConfigHandlerOptions struct {
	// Logf 是内部错误日志回调；nil 时静默。失败细节不进入下发文案。
	Logf func(string, ...any)
	// DebugLogPath 是调试日志文件实际路径，写入 config/data 与 config/init；
	// 为空时 JSON 中省略该字段。
	DebugLogPath string
	// OnRuntimeDebugChange 在 config/save 或 config/reset 使配置在内存生效后
	// 调用，参数为 Store 中最新（已规范化）的 runtime.debug；可为 nil。同一注册
	// 处理器实例内，Save/Reset、Store.Get 与该回调由共享互斥量串行化，保证并发
	// 请求下回调顺序与 Store 最终状态一致；回调实现仍需自身并发安全以兼容多个
	// 注册实例或直接调用（如 debuglog.Manager.Reconfigure）。
	OnRuntimeDebugChange func(setting string)
}

// configSavedPayload 是 config/saved 的 data 负载。
//
// Success 表示请求是否被接受并应用；Persisted 表示是否同时写入磁盘。两者在
// “内存已应用但落盘失败”时为 success=true、persisted=false。Message 在失败或
// 部分成功时给出面向用户的说明，完全成功时为空并被省略。
type configSavedPayload struct {
	// Success 表示配置是否已在内存中生效。
	Success bool `json:"success"`
	// Message 是失败或部分成功时面向用户的提示，完全成功时为空并被省略。
	Message string `json:"message,omitempty"`
	// Persisted 表示配置是否已成功写入磁盘。success=true 且 persisted=false 表示
	// 已在内存生效但未落盘；success=false 时亦为 false（未应用）。
	Persisted bool `json:"persisted"`
}

// configSavePayload 仅用于从 config/save 的 data 中提取 config 原始 JSON，
// 以便区分“缺少字段”“非法 JSON”“结构不匹配”等失败原因。
type configSavePayload struct {
	// Config 是用户提交的配置原文，保留原始字节供二次解析。
	Config json.RawMessage `json:"config"`
}

// RegisterConfigHandlers 注册 config/ 命名空间的全部处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - store：实例级配置存储，必须非 nil，处理器通过它读写配置；
//   - logf：可选日志回调（格式同 fmt.Printf）；nil 时静默。失败细节只写日志，
//     不进入下发文案。
//
// 注册 config/get、config/save、config/reset 三个请求处理器；config/init 由
// ConfigInitSender 在连接建立时主动下发。任一类型重复注册或参数非法时返回错误，
// 此时已注册的处理器不会回滚（调用方通常在装配期一次性完成注册）。
// 注册表本身并发安全，但建议在服务启动前完成注册。
func RegisterConfigHandlers(reg *Registry, store *config.Store, logf func(string, ...any)) error {
	return RegisterConfigHandlersWithOptions(reg, store, ConfigHandlerOptions{Logf: logf})
}

// RegisterConfigHandlersWithOptions 是 RegisterConfigHandlers 的可配置版本。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - store：实例级配置存储，必须非 nil；
//   - opts：日志回调、调试日志路径与运行期调试重配回调（见 ConfigHandlerOptions）。
//
// 行为与 RegisterConfigHandlers 相同，额外在 config/data 负载携带
// opts.DebugLogPath，并在 config/save、config/reset 使配置在内存生效后调用
// opts.OnRuntimeDebugChange（含落盘失败但已应用的分支）；校验失败不回调。
func RegisterConfigHandlersWithOptions(reg *Registry, store *config.Store, opts ConfigHandlerOptions) error {
	if reg == nil {
		return errors.New("配置处理器注册表不能为 nil")
	}
	if store == nil {
		return errors.New("配置存储不能为 nil")
	}
	// 同一注册实例共享一个处理器：mu 串行化 Save/Reset + Get + 调试重配回调，
	// 避免并发保存时 Store 最终状态与调试日志接线顺序反转。
	h := newConfigHandler(store, opts)
	handlers := []struct {
		typ     string
		handler Handler
	}{
		{TypeConfigGet, h.get},
		{TypeConfigSave, h.save},
		{TypeConfigReset, h.reset},
	}
	for _, h := range handlers {
		if err := reg.Register(h.typ, h.handler); err != nil {
			return fmt.Errorf("注册 %s 处理器失败: %w", h.typ, err)
		}
	}
	return nil
}

// ConfigInitSender 返回可直接用于 ws.Options.OnConnect 的回调。
//
// 返回的回调在每条新连接登记后调用 sendConfigInit，向客户端主动下发
// config/init（id 为空）。该回调只读取 store 快照，不修改任何状态，因此可被
// 多个连接并发调用；store 或 client 为 nil 时安全跳过。
//
// logf 用于记录发送失败：nil 时静默。装配层应传入与 Server 一致的日志函数
// （如 log.Printf），避免使用包级全局 logger。本函数不携带 debugLogPath，需要
// 下发路径时请使用 ConfigInitSenderWithOptions。
func ConfigInitSender(store *config.Store, logf func(string, ...any)) func(*Client) {
	return ConfigInitSenderWithOptions(store, ConfigHandlerOptions{Logf: logf})
}

// ConfigInitSenderWithOptions 是 ConfigInitSender 的可配置版本。
//
// 返回的回调向新连接下发 config/init（id 为空），负载携带 opts.DebugLogPath；
// 只读取 store 快照，不修改状态，可被多个连接并发调用。opts.OnRuntimeDebugChange
// 不在此路径触发（仅 config 保存/重置触发）。
func ConfigInitSenderWithOptions(store *config.Store, opts ConfigHandlerOptions) func(*Client) {
	return func(c *Client) {
		sendConfigInit(c, store, opts.DebugLogPath, opts.Logf)
	}
}

// sendConfigInit 向单个连接下发一条 config/init 信封（id 为空）。
//
// 发送失败（如连接已关闭）统一交给 sendEnvelopeLogged 处理：仅通过注入的
// logf 记录脱敏日志，不返回错误，也不影响连接读循环；logf 为 nil 时静默。
// c 或 store 为 nil 时直接返回。debugLogPath 为空时负载省略该字段。
func sendConfigInit(c *Client, store *config.Store, debugLogPath string, logf func(string, ...any)) {
	if c == nil || store == nil {
		return
	}
	sendEnvelopeLogged(c.Context(), c, newConfigDataEnvelope(TypeConfigInit, "", store.Get(), debugLogPath), logf)
}

// configHandler 封装一组共享 Store/Options 的 config 请求处理器。
//
// mu 把 Save/Reset、随后读取 Store 快照与调用 OnRuntimeDebugChange 串行化到同一
// 临界区：并发连接交替保存不同 runtime.debug 时，不会出现 B 的配置先写入但 A 的
// 回调后完成导致最终日志接线与 Store 不一致。解码、日志与回执发送在锁外执行，
// 缩短临界区且避免持锁写网络。
type configHandler struct {
	store *config.Store
	opts  ConfigHandlerOptions
	logf  func(string, ...any)
	mu    sync.Mutex
}

// newConfigHandler 统一日志回调（nil 时静默）并构造共享处理器。
func newConfigHandler(store *config.Store, opts ConfigHandlerOptions) *configHandler {
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &configHandler{store: store, opts: opts, logf: logf}
}

// get 处理 config/get：读取 Store 快照并回 config/data，发送失败仅写日志。
func (h *configHandler) get(ctx context.Context, c *Client, env Envelope) error {
	sendEnvelopeLogged(ctx, c, newConfigDataEnvelope(TypeConfigData, env.ID, h.store.Get(), h.opts.DebugLogPath), h.logf)
	return nil
}

// save 处理 config/save：解码→锁内 Save+Get+回调→锁外记录日志并回执。
//
// 锁内仅在 Save 成功或返回 ErrPersistFailed（内存已生效）时读取 runtime.debug
// 并通知重配，校验失败不回调；回执语义见 handleConfigSave 注释。
func (h *configHandler) save(ctx context.Context, c *Client, env Envelope) error {
	f, err := decodeConfigSave(env.Data)
	if err != nil {
		logConfigError(h.logf, TypeConfigSave, env.ID, err)
		sendConfigSaved(ctx, c, env.ID, false, false, configSaveInvalidMessage, h.logf)
		return nil
	}
	h.mu.Lock()
	saveErr := h.store.Save(f)
	if saveErr == nil || errors.Is(saveErr, config.ErrPersistFailed) {
		notifyRuntimeDebugChange(h.opts, h.store.Get().Runtime.Debug)
	}
	h.mu.Unlock()

	if saveErr != nil {
		logConfigError(h.logf, TypeConfigSave, env.ID, saveErr)
		if errors.Is(saveErr, config.ErrPersistFailed) {
			sendConfigSaved(ctx, c, env.ID, true, false, configSavePersistFailedMessage, h.logf)
			return nil
		}
		sendConfigSaved(ctx, c, env.ID, false, false, configSaveFailedMessage, h.logf)
		return nil
	}
	sendConfigSaved(ctx, c, env.ID, true, true, "", h.logf)
	return nil
}

// reset 处理 config/reset：锁内 Reset+Get+回调，锁外记录日志并回执。
//
// 落盘失败但内存已重置时同样按最新 runtime.debug 重配；其它防御性错误不回调。
func (h *configHandler) reset(ctx context.Context, c *Client, env Envelope) error {
	h.mu.Lock()
	_, resetErr := h.store.Reset()
	if resetErr == nil || errors.Is(resetErr, config.ErrPersistFailed) {
		notifyRuntimeDebugChange(h.opts, h.store.Get().Runtime.Debug)
	}
	h.mu.Unlock()

	if resetErr != nil {
		logConfigError(h.logf, TypeConfigReset, env.ID, resetErr)
		if errors.Is(resetErr, config.ErrPersistFailed) {
			sendConfigResetResult(ctx, c, env.ID, newResetResult(true, false, configResetPersistFailedMessage), h.logf)
			return nil
		}
		// 当前 Store.Reset 仅会返回 ErrPersistFailed，此分支为防御性保留（暂不可达）；
		// 若未来 Reset 增加其它错误来源，仍需在此区分“未应用”的失败回执。
		sendConfigResetResult(ctx, c, env.ID, newResetResult(false, false, configResetFailedMessage), h.logf)
		return nil
	}
	sendConfigResetResult(ctx, c, env.ID, newResetResult(true, true, configResetSuccessMessage), h.logf)
	return nil
}

// handleConfigGet 是直接调用入口：构造独立处理器读取 Store 并回 config/data。
// 发送失败由 sendEnvelopeLogged 记录日志并吞掉错误，因此处理器始终返回 nil。
func handleConfigGet(ctx context.Context, c *Client, env Envelope, store *config.Store, opts ConfigHandlerOptions, logf func(string, ...any)) error {
	opts.Logf = logf
	return newConfigHandler(store, opts).get(ctx, c, env)
}

// handleConfigSave 解析并保存配置，然后回 config/saved 回执。
//
// 失败（负载缺失/非法、校验失败、落盘失败）时**不返回原始错误**，而是下发面向
// 用户的回执，避免 Server 把路径/系统错误等内部细节通过 system/error 回写给客户端；
// 详细错误经脱敏后仅写日志。落盘失败（ErrPersistFailed）时配置已在内存生效，回
// success=true、persisted=false 与提示文案；其它错误回 success=false、persisted=false。
// 直接调用构造独立处理器；生产路径请使用 RegisterConfigHandlersWithOptions 共享锁。
func handleConfigSave(ctx context.Context, c *Client, env Envelope, store *config.Store, opts ConfigHandlerOptions, logf func(string, ...any)) error {
	opts.Logf = logf
	return newConfigHandler(store, opts).save(ctx, c, env)
}

// notifyRuntimeDebugChange 在配置内存生效后通知运行期调试接线器重新应用。
//
// 仅在 opts.OnRuntimeDebugChange 非 nil 时调用；调用方（configHandler.mu）已保证
// 同一处理器实例内串行，回调实现自身仍需并发安全。
func notifyRuntimeDebugChange(opts ConfigHandlerOptions, setting string) {
	if opts.OnRuntimeDebugChange != nil {
		opts.OnRuntimeDebugChange(setting)
	}
}

// handleConfigReset 重置配置并回 config/reset_result。
//
// 成功时 deleted/missing/failed 恒为空数组（非 null），persisted=true，reminder
// 明确提示 token 与备份已保留；落盘失败（ErrPersistFailed）时重置已在内存生效，
// 回 success=true、persisted=false 与“已应用、未持久化”提示；其它错误回
// success=false、persisted=false。失败细节仅写日志。直接调用构造独立处理器；
// 生产路径请使用 RegisterConfigHandlersWithOptions 共享锁。
func handleConfigReset(ctx context.Context, c *Client, env Envelope, store *config.Store, opts ConfigHandlerOptions, logf func(string, ...any)) error {
	opts.Logf = logf
	return newConfigHandler(store, opts).reset(ctx, c, env)
}

// newResetResult 构造重置结果：三个文件列表为**空数组**而非 null；persisted 表示
// 是否已写入磁盘（成功且落盘成功才为 true）。
func newResetResult(success, persisted bool, reminder string) model.ResetConfigResult {
	return model.ResetConfigResult{
		Success:   success,
		Persisted: persisted,
		Deleted:   []string{},
		Missing:   []string{},
		Failed:    []string{},
		Reminder:  reminder,
	}
}

// decodeConfigSave 从 config/save 的 data 中解出配置。
//
// 依次处理：负载缺失、负载非对象、缺少/null config 字段、config 结构非法。
// 返回的错误只用于日志，调用方对外统一回“配置数据无效”。
func decodeConfigSave(raw json.RawMessage) (config.File, error) {
	if len(raw) == 0 {
		return config.File{}, errors.New("缺少请求负载")
	}
	var payload configSavePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return config.File{}, fmt.Errorf("解析请求负载失败: %w", err)
	}
	if len(payload.Config) == 0 || bytes.Equal(bytes.TrimSpace(payload.Config), []byte("null")) {
		return config.File{}, errors.New("缺少 config 字段")
	}
	var f config.File
	if err := json.Unmarshal(payload.Config, &f); err != nil {
		return config.File{}, fmt.Errorf("解析配置失败: %w", err)
	}
	return f, nil
}

// sendConfigSaved 下发 config/saved 回执并回显请求 id。
//
// success 表示配置是否已在内存生效，persisted 表示是否同时写入磁盘。发送失败由
// sendEnvelopeLogged 记录并吞掉，调用方无需处理。
func sendConfigSaved(ctx context.Context, c *Client, id string, success, persisted bool, message string, logf func(string, ...any)) {
	// configSavedPayload 仅含 bool/string，序列化不会失败，故忽略错误。
	raw, _ := json.Marshal(configSavedPayload{Success: success, Message: message, Persisted: persisted})
	sendEnvelopeLogged(ctx, c, Envelope{V: ProtocolVersion, Type: TypeConfigSaved, ID: id, Data: raw}, logf)
}

// sendConfigResetResult 下发 config/reset_result 回执并回显请求 id。
//
// 发送失败由 sendEnvelopeLogged 记录并吞掉，调用方无需处理。
func sendConfigResetResult(ctx context.Context, c *Client, id string, result model.ResetConfigResult, logf func(string, ...any)) {
	// ResetConfigResult 仅含 bool/string/[]string，序列化不会失败，故忽略错误。
	raw, _ := json.Marshal(result)
	sendEnvelopeLogged(ctx, c, Envelope{V: ProtocolVersion, Type: TypeConfigResetResult, ID: id, Data: raw}, logf)
}

// newConfigDataEnvelope 构造携带配置快照的下行信封。
//
// config.File 全部字段为可序列化的基础类型，json.Marshal 不会失败，因此不保留
// 不可达的错误分支。
func newConfigDataEnvelope(typ, id string, f config.File, debugLogPath string) Envelope {
	raw, _ := json.Marshal(configDataPayload{Config: f, DebugLogPath: debugLogPath})
	return Envelope{V: ProtocolVersion, Type: typ, ID: id, Data: raw}
}

// logConfigError 记录配置处理器的内部失败细节。
//
// 仅用于日志：对 id 与错误文本统一转义换行并截断，防止日志注入。错误文本可能
// 含绝对路径，但不会下发给客户端。typ 由调用方传入内部常量，不含用户输入。
// logf 为 nil 时直接返回，与 sendEnvelopeLogged 的静默语义保持一致。
func logConfigError(logf func(string, ...any), typ, id string, err error) {
	if logf == nil {
		return
	}
	logf("WS %s 失败 id=%s: %s", typ, sanitizeLogField(id), sanitizeLogField(err.Error()))
}
