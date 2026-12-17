package ws

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
)

// system/log_download 相关消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeSystemLogDownload 是客户端下载服务端调试日志前的预检请求，无业务负载。
	TypeSystemLogDownload = "system/log_download"
	// TypeSystemLogDownloadResult 是预检响应，回显请求 id，仅告知可用性与大小。
	TypeSystemLogDownloadResult = "system/log_download_result"
)

// 日志下载下发给用户的固定文案与日志来源标签。
//
// 文案均不携带底层错误细节（路径、权限、errno），避免经 WS/HTTP 泄露服务端文件
// 系统信息；具体原因只经 logf 脱敏记录。
const (
	// logDownloadDisabledMessage 表示调试日志未开启或日志文件不存在。
	logDownloadDisabledMessage = "调试日志未开启，请在设置中开启后重试"
	// logDownloadBusyMessage 表示已有预检在途时的单飞提示。
	logDownloadBusyMessage = "正在下载服务端日志，请稍候"
	// logDownloadReadFailedMessage 表示读取日志失败（非普通文件/打开/stat 错误等）。
	logDownloadReadFailedMessage = "读取服务端日志失败，请稍后重试"
	// logDownloadSourceWS 是 WS 预检读取失败的日志来源标签。
	logDownloadSourceWS = "WS system/log_download"
	// logDownloadSourceHTTP 是 HTTP 下载读取失败的日志来源标签。
	logDownloadSourceHTTP = "HTTP /logs/debug"
)

// LogDownloadResultPayload 是 system/log_download_result 的下行负载。
//
// 只用于预检：WS 不传输文件内容，实际字节由受认证的 HTTP 端点
// `GET /logs/debug` 流式下载。Available 为 true 时 Size 是当前日志文件字节数，
// 供前端提示/判断；调试日志轮转可能使该值与实际下载大小存在轻微差异。
type LogDownloadResultPayload struct {
	// Available 表示服务端当前存在可下载的调试日志文件。
	Available bool `json:"available"`
	// Size 是预检时调试日志文件的字节数。
	Size int64 `json:"size"`
}

// RegisterLogDownloadHandler 注册 system/log_download 预检处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - path：调试日志文件路径；空字符串回退 debuglog.DefaultPath()；
//   - active：调试日志启用状态查询函数；nil 视为未启用（fail-closed），回 disabled 文案；
//   - logf：可选日志回调（格式同 fmt.Printf），nil 时静默；只记录 basename 与脱敏
//     错误原因，不泄露完整路径。
//
// 处理器在独立 goroutine 内完成 stat 预检并发送结果，不阻塞 WS 读循环；实例级
// atomic.Bool 保证同一服务实例内单飞，忙时立即回固定文案。预检只 stat 不读取
// 文件内容，成功时回 system/log_download_result{available:true,size}（同 id）。
// 类型重复注册或注册表为 nil 时返回错误。
func RegisterLogDownloadHandler(
	reg *Registry,
	path string,
	active func() bool,
	logf func(string, ...any),
) error {
	if reg == nil {
		return errors.New("日志下载处理器注册表不能为 nil")
	}
	if path == "" {
		path = debuglog.DefaultPath()
	}
	// 统一为可调用日志函数，避免处理器内部反复判空。
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// 实例级单飞标记：随注册生命周期存在，不放在包级，避免多个 Server/测试实例
	// 互相影响。忙时立即回固定文案，避免单连接灌入大量预检请求堆积 goroutine。
	var inFlight atomic.Bool
	handler := func(ctx context.Context, c *Client, env Envelope) error {
		if !inFlight.CompareAndSwap(false, true) {
			sendEnvelopeLogged(ctx, c, NewSystemError(env.ID, logDownloadBusyMessage, CodeHandlerFailed), logf)
			return nil
		}
		go func() {
			// defer 顺序（LIFO）：先注册 Store(false)，最后执行，确保成功/失败/panic
			// 都复位单飞标记；recover 在其之前执行以兜底 panic。
			defer inFlight.Store(false)
			defer recoverLogDownloadPrecheck(ctx, c, env.ID, logf)
			runLogDownloadPrecheck(ctx, c, env.ID, path, active, logf)
		}()
		return nil
	}
	if err := reg.Register(TypeSystemLogDownload, handler); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeSystemLogDownload, err)
	}
	return nil
}

// runLogDownloadPrecheck 执行一次调试日志预检并发送结果，供异步 goroutine 调用。
//
// 判定顺序：启用状态 → stat。未启用或文件不存在回 disabled 固定文案；非普通文件
// 或其它 stat 错误回 readFailed；成功只回 available/size，不读取文件内容。发送
// 失败由 sendEnvelopeLogged 记录并吞掉，调用方无需处理。
func runLogDownloadPrecheck(
	ctx context.Context,
	c *Client,
	id string,
	path string,
	active func() bool,
	logf func(string, ...any),
) {
	// fail-closed：未注入 active（防御/装配缺失）时按未启用处理，避免误开放日志。
	if active == nil || !active() {
		sendEnvelopeLogged(ctx, c, NewSystemError(id, logDownloadDisabledMessage, CodeHandlerFailed), logf)
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			sendEnvelopeLogged(ctx, c, NewSystemError(id, logDownloadDisabledMessage, CodeHandlerFailed), logf)
			return
		}
		logLogDownloadReadFailure(logf, logDownloadSourceWS, path, err)
		sendEnvelopeLogged(ctx, c, NewSystemError(id, logDownloadReadFailedMessage, CodeHandlerFailed), logf)
		return
	}
	// 只接受普通文件：目录/FIFO/设备等特殊文件不进入 HTTP 下载流程。
	if !info.Mode().IsRegular() {
		sendEnvelopeLogged(ctx, c, NewSystemError(id, logDownloadReadFailedMessage, CodeHandlerFailed), logf)
		return
	}
	out, err := NewEnvelope(TypeSystemLogDownloadResult, id, LogDownloadResultPayload{
		Available: true,
		Size:      info.Size(),
	})
	if err != nil {
		logHandlerError(logf, TypeSystemLogDownload, id, err)
		sendEnvelopeLogged(ctx, c, NewSystemError(id, logDownloadReadFailedMessage, CodeHandlerFailed), logf)
		return
	}
	sendEnvelopeLogged(ctx, c, out, logf)
}

// recoverLogDownloadPrecheck 在预检 goroutine panic 时记录脱敏日志并回固定错误。
//
// 必须直接 defer 调用才能捕获同 goroutine 的 panic；原始 panic 文本经
// sanitizeLogField 只写服务端日志，客户端只收到面向用户的固定文案。无 panic 时
// 为空操作。
func recoverLogDownloadPrecheck(ctx context.Context, c *Client, id string, logf func(string, ...any)) {
	rec := recover()
	if rec == nil {
		return
	}
	logf("WS %s panic id=%s: %s",
		TypeSystemLogDownload, sanitizeLogField(id), sanitizeLogField(fmt.Sprint(rec)))
	sendEnvelopeLogged(ctx, c, NewSystemError(id, logDownloadReadFailedMessage, CodeHandlerFailed), logf)
}

// NewLogDownloadHTTPHandler 构造受认证的调试日志流式下载处理器。
//
// 参数：
//   - path：调试日志文件路径；空字符串回退 debuglog.DefaultPath()；
//   - active：调试日志启用状态查询函数；nil 视为未启用（fail-closed），回 409 disabled；
//   - logf：可选日志回调，nil 时静默；只记录 basename 与脱敏错误原因。
//
// 仅接受 GET/HEAD（其它方法 405）；未启用或文件不存在回 409 disabled 文案；非普通
// 文件/打开或 stat 失败回 409 readFailed 文案。成功时用 openRegularReadonlyFile
// （Unix O_NONBLOCK）打开并在 fstat 复核普通文件后，交 http.ServeContent 流式输出：
// 支持 Range、由服务端按块读取，不把整文件读入内存。响应固定 attachment 文件名、
// text/plain 与 no-store，避免缓存或浏览器内联渲染日志。
func NewLogDownloadHTTPHandler(
	path string,
	active func() bool,
	logf func(string, ...any),
) http.Handler {
	if path == "" {
		path = debuglog.DefaultPath()
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		// fail-closed：未注入 active（防御/装配缺失）时按未启用处理，避免误开放日志。
		if active == nil || !active() {
			http.Error(w, logDownloadDisabledMessage, http.StatusConflict)
			return
		}
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				http.Error(w, logDownloadDisabledMessage, http.StatusConflict)
				return
			}
			logLogDownloadReadFailure(logf, logDownloadSourceHTTP, path, err)
			http.Error(w, logDownloadReadFailedMessage, http.StatusConflict)
			return
		}
		if !info.Mode().IsRegular() {
			http.Error(w, logDownloadReadFailedMessage, http.StatusConflict)
			return
		}
		file, err := openRegularReadonlyFile(path)
		if err != nil {
			logLogDownloadReadFailure(logf, logDownloadSourceHTTP, path, err)
			http.Error(w, logDownloadReadFailedMessage, http.StatusConflict)
			return
		}
		defer func() { _ = file.Close() }()
		opened, err := file.Stat()
		if err != nil {
			logLogDownloadReadFailure(logf, logDownloadSourceHTTP, path, err)
			http.Error(w, logDownloadReadFailedMessage, http.StatusConflict)
			return
		}
		// Open 后复核，缩小 Stat→Open 窗口：拦截目录/设备等 Open 可成功的替换；
		// FIFO 由前置普通文件校验与 Unix O_NONBLOCK 兜底。
		if !opened.Mode().IsRegular() {
			http.Error(w, logDownloadReadFailedMessage, http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+debuglog.FileName+`"`)
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, debuglog.FileName, opened.ModTime(), file)
	})
}

// logLogDownloadReadFailure 经注入日志回调记录日志下载失败，不泄露完整路径。
//
// source 区分 WS 预检与 HTTP 下载（如 `WS system/log_download`、
// `HTTP /logs/debug`），避免复用同一文案造成来源歧义。日志只包含 basename 与路径
// 错误的底层原因（*os.PathError.Err），不输出 PathError.Path；其它错误保留脱敏后
// 的错误文本。
func logLogDownloadReadFailure(logf func(string, ...any), source, path string, err error) {
	if logf == nil {
		return
	}
	detail := err.Error()
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		detail = pathErr.Err.Error()
	}
	logf("%s 读取日志失败 file=%s: %s",
		source, sanitizeLogField(filepath.Base(path)), sanitizeLogField(detail))
}
