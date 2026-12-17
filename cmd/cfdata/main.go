package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/auth"
	"github.com/PoemMisty/CFData-WEB/internal/banner"
	"github.com/PoemMisty/CFData-WEB/internal/cli"
	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
	"github.com/PoemMisty/CFData-WEB/internal/task"
	"github.com/PoemMisty/CFData-WEB/internal/transport/ws"
	"github.com/PoemMisty/CFData-WEB/internal/webui"
)

// shutdownTimeout 是优雅关闭时等待 HTTP/WS 连接退出的上限。
const shutdownTimeout = 10 * time.Second

// defaultAddr 是 Web 服务默认监听地址，仅绑定回环地址。
//
// 若显式改为非回环地址且未启用认证，run 会打印安全告警但继续运行；这是 v2 新增的
// 安全能力（v1 无此告警）。
const defaultAddr = "127.0.0.1:13335"

// defaultSessionMinutes 是登录会话默认有效期（分钟），与 -session 默认值一致。
const defaultSessionMinutes = 720

// version 表示当前构建版本号，默认为 dev。
// 为便于发布构建通过 -ldflags -X 注入版本号，这里必须使用 var 而非 const
// （-X 只能修改字符串变量，无法修改常量）。
var version = "dev"

// cliOptions 保存命令行解析得到的启动参数。
type cliOptions struct {
	// addr 是 Web 服务监听地址，默认仅绑定回环地址。
	addr string
	// configPath 是配置文件路径。
	configPath string
	// user 是 Web 认证用户名；为空表示不启用认证。
	user string
	// password 是 Web 认证密码明文；与 user 同时非空才启用认证。
	password string
	// sessionMinutes 是登录会话有效期（分钟）；<=0 时回退默认 720 分钟。
	sessionMinutes int
}

// dependencies 聚合装配期构造的共享依赖。
//
// configStore 是运行期唯一的配置读写入口（已注册到 WS config 处理器），
// 启动日志也通过它读取当前 schema/mode。字段以结构体持有，避免在 main 中
// 散落未使用的局部变量。
type dependencies struct {
	// configCreated 表示配置是否由本次启动创建。
	configCreated bool
	// configStore 是实例级并发安全配置存储，供 WS config 处理器与启动日志使用。
	configStore *config.Store
	// proxy 是管理面代理的运行期持有器，供 WS proxy 处理器读写。
	proxy *proxycfg.Manager
	// tasks 是 ws 层全局单任务控制器，供 task/stop、task/query 处理器与启动日志使用。
	tasks *ws.TaskController
	// ws 是 WebSocket 接入层服务。
	ws *ws.Server
	// auth 是 Web 认证器，保护静态站点与 /ws；未启用认证时放行全部请求。
	auth *auth.Authenticator
	// debugLogPath 是运行期调试日志文件的实际路径，供启动横幅与配置快照展示。
	debugLogPath string
	// debugActive 报告调试日志当前是否启用，供日志下载预检判断可用性。
	debugActive func() bool
}

// main 是程序入口，解析参数并启动 Web 服务或 CLI 子命令；出错时以非零码退出。
func main() {
	args := os.Args[1:]
	// CLI 子命令与顶层 --help/--version 交由 internal/cli 处理。
	if isCLIInvocation(args) {
		if err := cli.Run(args, version); err != nil {
			log.Fatalf("CFData-WEB %s 执行失败: %v", version, err)
		}
		return
	}
	// 支持 `cfdata web ...`：剥离 web 后沿用现有 Web 启动参数。
	if len(args) > 0 && args[0] == "web" {
		args = args[1:]
	}
	opts, err := parseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		log.Fatalf("CFData-WEB %s 参数解析失败: %v", version, err)
	}
	if err := run(opts); err != nil {
		log.Fatalf("CFData-WEB %s (%s/%s) 启动失败: %v", version, runtime.GOOS, runtime.GOARCH, err)
	}
}

// isCLIInvocation 判断是否应交给 internal/cli 处理。
//
// 规则：
//   - 无参数或首参为 `web`：Web 启动（由本函数负责，剥离 web 后沿用现有参数）；
//   - 首参为 `--help/-h/--version/-version`：交 CLI（帮助/版本）；
//   - 首参不以 `-` 开头（如 `official`、`bogus`）：一律交 CLI，未知子命令由
//     parseInvocation 报“未知子命令”，避免拼错子命令却静默启动 Web；
//   - 其余以 `-` 开头（如 `--addr`）：沿用 Web 启动参数。
func isCLIInvocation(args []string) bool {
	if len(args) == 0 || args[0] == "web" {
		return false
	}
	switch args[0] {
	case "--help", "-h", "--version", "-version":
		return true
	}
	return !strings.HasPrefix(args[0], "-")
}

// parseFlags 解析 Web 启动参数并返回启动选项。
//
// Go 的 flag 包同时接受单横线（-user）与双横线（--user）形式。认证仅在
// -user 与 -password 同时非空时启用；-session 单位为分钟，默认 720，
// <=0 时由 auth.New 回退默认值。
func parseFlags(args []string) (cliOptions, error) {
	fs := flag.NewFlagSet("cfdata", flag.ContinueOnError)
	addr := fs.String("addr", defaultAddr, "Web 监听地址（默认仅回环；非回环且未启用认证时打印安全告警）")
	configPath := fs.String("config", config.DefaultPath(), "配置文件路径")
	user := fs.String("user", "", "Web 认证用户名（与 -password 同时非空才启用认证）")
	password := fs.String("password", "", "Web 认证密码（需与 -user 同时设置）")
	sessionMinutes := fs.Int("session", defaultSessionMinutes, "登录会话有效期（分钟，<=0 回退 720）")
	if err := fs.Parse(args); err != nil {
		return cliOptions{}, err
	}
	// Web 启动不接受位置参数；显式报错而非静默忽略，避免用户误传子命令。
	if fs.NArg() > 0 {
		return cliOptions{}, fmt.Errorf("web 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	return cliOptions{
		addr:           *addr,
		configPath:     *configPath,
		user:           *user,
		password:       *password,
		sessionMinutes: *sessionMinutes,
	}, nil
}

// buildDependencies 加载配置并构造任务控制器、WS 服务等共享依赖。
//
// 配置缺失时使用 config.LoadOrCreate 创建默认配置；若创建失败（ErrCreateFailed，
// 通常是路径不可写），仅打印告警并降级为内存默认配置（不会持久化）后继续启动，
// 避免移动端等不可写路径导致进程直接退出。其它加载错误仍原样返回。随后用其返回值构造实例级
// config.Store，并初始化运行期代理（config.network.proxy 优先、环境代理兜底，
// 非法配置脱敏回退）。在 WS 服务启动前先直接注册 config/、proxy/ 处理器，再构造
// Server，并以 Server 作为 Broadcaster 构造日志总线与任务控制器，最后调用
// registerWSHandlers 注册其余处理器（具体清单与顺序详见该函数注释）。注册 NSB
// 处理器时一并取得其持有的最近非标结果内存态，并注入 reallink/start 以复用目标。
// 连接建立时的 config/init 下发保持不变。错误原样返回给调用方。
func buildDependencies(opts cliOptions) (*dependencies, error) {
	cfg, created, err := loadConfigWithFallback(opts.configPath)
	if err != nil {
		return nil, err
	}
	// 调试日志接线器持有实际路径与并发安全的重配能力：启动时立即按配置应用
	// （启用即创建日志文件），运行期 config/save|reset 改变 runtime.debug 时
	// 经同一管理器即时重新接线，关闭后恢复为仅 stderr。
	debugManager := debuglog.NewManager("", os.Stderr, log.SetOutput)
	debugManager.Reconfigure(cfg.Runtime.Debug)
	store := config.NewStore(opts.configPath, cfg)
	// 运行期代理初始值：config.network.proxy 优先，为空/非法时回退环境代理；
	// 非法配置只记脱敏日志，不阻断启动。启动后仅由 proxy/set 改变。
	proxyManager := proxycfg.ResolveInitial(cfg.Network.Proxy, netx.ProxyFromEnv, log.Printf)

	configOptions := ws.ConfigHandlerOptions{
		Logf:                 log.Printf,
		DebugLogPath:         debugManager.Path(),
		OnRuntimeDebugChange: debugManager.Reconfigure,
	}
	registry := ws.NewRegistry()
	if err := ws.RegisterConfigHandlersWithOptions(registry, store, configOptions); err != nil {
		return nil, fmt.Errorf("注册 config 处理器失败: %w", err)
	}
	if err := ws.RegisterProxyHandlers(registry, proxyManager, log.Printf); err != nil {
		return nil, fmt.Errorf("注册 proxy 处理器失败: %w", err)
	}
	// 测速地址选择器：连接后下发可用性快照与 speed/start|batch 自动选源共享同一实例。
	speedSelector := ws.NewSpeedSelector(proxyManager.Get, log.Printf, store)
	server := ws.NewServer(ws.Options{
		Registry: registry,
		Logf:     log.Printf,
		// 连接建立后先同步下发 config/init，再异步探测地区/代理并主动下发一次，
		// 避免检测耗时（最多 7s）阻塞配置快照。
		OnConnect: func(c *ws.Client) {
			ws.ConfigInitSenderWithOptions(store, configOptions)(c)
			ws.ProxyCountryInitSender(store, version, proxyManager, log.Printf)(c)
			// 在 config/init 之后同步下发测速地址可用性快照（可能 ready=false），
			// 随后异步探测并重发 ready 快照（见 SpeedURLStatusSender）。
			ws.SpeedURLStatusSender(store, speedSelector, log.Printf)(c)
		},
	})
	// 日志总线以 Server 作为广播目标；任务控制器在 Observer 回调中经它广播
	// task/snapshot、task/ended，并经 logs 输出停止/序列化失败等 system/log。
	logHub := ws.NewLogHub(server, nil)
	taskCtrl := ws.NewTaskController(task.NewManager(), server, logHub, log.Printf)
	if err := registerWSHandlers(wsHandlerOptions{
		registry:      registry,
		taskCtrl:      taskCtrl,
		store:         store,
		proxyManager:  proxyManager,
		logHub:        logHub,
		speedSelector: speedSelector,
		debugLogPath:  debugManager.Path(),
		debugActive:   debugManager.Active,
	}); err != nil {
		return nil, err
	}
	return &dependencies{
		configCreated: created,
		configStore:   store,
		proxy:         proxyManager,
		tasks:         taskCtrl,
		ws:            server,
		debugLogPath:  debugManager.Path(),
		debugActive:   debugManager.Active,
		auth: auth.New(auth.Config{
			Username:   opts.user,
			Password:   opts.password,
			SessionTTL: time.Duration(opts.sessionMinutes) * time.Minute,
		}),
	}, nil
}

// wsHandlerOptions 汇总调用 registerWSHandlers 所需的已构造依赖。
//
// 使用 Options 结构体避免超长位置参数链；字段均为装配期一次性注入，注册完成后
// 不再修改，因此无需额外并发保护。
type wsHandlerOptions struct {
	// registry 是 WS 消息处理器注册表。
	registry *ws.Registry
	// taskCtrl 是任务控制器，供 task/官方/非标等处理器共享。
	taskCtrl *ws.TaskController
	// store 是并发安全配置存储。
	store *config.Store
	// proxyManager 是管理面代理运行期持有器。
	proxyManager *proxycfg.Manager
	// logHub 是面向连接的日志广播总线。
	logHub *ws.LogHub
	// speedSelector 是测速地址自动选源选择器。
	speedSelector *speed.Selector
	// debugLogPath 是调试日志文件实际路径，供日志下载预检与展示使用。
	debugLogPath string
	// debugActive 报告调试日志是否启用；nil 时下载处理器 fail-closed。
	debugActive func() bool
}

// registerWSHandlers 注册任务相关 WS 处理器。
//
// 覆盖 task、official、speed、nsb、result、reallink、compact、remote、system、
// system/log_download 与地区/代理处理器。依赖通过 wsHandlerOptions 注入，仅做注册
// 与错误包装：任一注册失败即返回包装错误，由调用方终止启动。日志下载处理器只注册
// 预检，实际字节由 buildHandler 挂载的 /logs/debug 流式下载。NSB 处理器持有并返回的
// 最近非标结果内存态会注入 reallink/start，以便复验复用同一目标；该状态不向调用方
// 暴露。
func registerWSHandlers(opts wsHandlerOptions) error {
	if err := ws.RegisterTaskHandlers(opts.registry, opts.taskCtrl, log.Printf); err != nil {
		return fmt.Errorf("注册 task 处理器失败: %w", err)
	}
	if err := ws.RegisterOfficialHandlers(opts.registry, opts.taskCtrl, opts.store, opts.proxyManager, opts.logHub, log.Printf); err != nil {
		return fmt.Errorf("注册 official 处理器失败: %w", err)
	}
	if err := ws.RegisterSpeedHandlersWithSelector(opts.registry, opts.taskCtrl, opts.store, opts.logHub, log.Printf, opts.speedSelector); err != nil {
		return fmt.Errorf("注册 speed 处理器失败: %w", err)
	}
	nsbState, err := ws.RegisterNSBHandlers(opts.registry, opts.taskCtrl, opts.store, opts.proxyManager, opts.logHub, log.Printf)
	if err != nil {
		return fmt.Errorf("注册 nsb 处理器失败: %w", err)
	}
	// result/last_query 查询官方/非标上次结果：内存优先，内存为空时按配置
	// output.export.file 的落盘命名读取磁盘 CSV 回退。
	if err := ws.RegisterLastResultHandlers(opts.registry, opts.taskCtrl, opts.store, log.Printf); err != nil {
		return fmt.Errorf("注册 result 处理器失败: %w", err)
	}
	// reallink/start 复用 NSB 处理器持有的最近非标结果内存态作为复验目标。
	if err := ws.RegisterReallinkHandlers(opts.registry, opts.taskCtrl, opts.store, opts.logHub, log.Printf, nsbState); err != nil {
		return fmt.Errorf("注册 reallink 处理器失败: %w", err)
	}
	if err := ws.RegisterCompactHandlers(opts.registry, opts.taskCtrl, opts.store, opts.proxyManager, opts.logHub, log.Printf); err != nil {
		return fmt.Errorf("注册 compact 处理器失败: %w", err)
	}
	if err := ws.RegisterRemoteHandlers(opts.registry, opts.taskCtrl, opts.store, opts.proxyManager, opts.logHub, log.Printf); err != nil {
		return fmt.Errorf("注册 remote 处理器失败: %w", err)
	}
	// cache/clear：清理运行基准目录缓存（与 config/reset 重置配置相互独立）。
	if err := ws.RegisterCacheHandlers(opts.registry, opts.taskCtrl, log.Printf); err != nil {
		return fmt.Errorf("注册 cache 处理器失败: %w", err)
	}
	if err := ws.RegisterSystemHandlers(opts.registry, remote.FormatVersion(version), opts.proxyManager, log.Printf, opts.store); err != nil {
		return fmt.Errorf("注册 system 处理器失败: %w", err)
	}
	// system/log_download 仅做预检（可用性与大小），实际字节由 /logs/debug 流式下载。
	if err := ws.RegisterLogDownloadHandler(opts.registry, opts.debugLogPath, opts.debugActive, log.Printf); err != nil {
		return fmt.Errorf("注册日志下载处理器失败: %w", err)
	}
	if err := ws.RegisterProxyCountryHandlers(opts.registry, opts.store, version, opts.proxyManager, log.Printf); err != nil {
		return fmt.Errorf("注册地区/代理处理器失败: %w", err)
	}
	return nil
}

// loadConfigWithFallback 加载配置，并在“缺失且路径不可写”时降级为内存默认配置。
//
// 仅当 config.LoadOrCreate 返回包装 config.ErrCreateFailed 的错误（配置不可用且
// 无法创建，含父路径非目录、父目录无遍历权限等）时，打印告警并返回
// Default() + created=false，使进程继续以内存默认配置启动（前端仍可通过
// WS config/save 在内存生效，仅持久化不可用）。其它错误（已有配置读取/解析/
// 迁移失败等）原样返回，仍作为致命错误由调用方处理，绝不静默降级。
//
// 返回值：加载或降级后的配置、配置是否由本次启动创建，以及需向上传播的错误。
func loadConfigWithFallback(path string) (config.File, bool, error) {
	cfg, created, err := config.LoadOrCreate(path)
	if err == nil {
		return cfg, created, nil
	}
	if errors.Is(err, config.ErrCreateFailed) {
		// 配置缺失且路径不可写：降级为内存默认配置继续启动，前端仍可通过
		// WS config/save 在内存中生效；仅持久化不可用。
		log.Printf("告警: 配置文件缺失且路径不可写，使用内存默认配置，不会持久化: path=%s err=%v", path, err)
		return config.Default(), false, nil
	}
	return config.File{}, false, fmt.Errorf("加载配置失败: %w", err)
}

// buildHandler 构造 Web 接入路由。
//
// 路由与保护范围：
//   - /auth/login、/auth/logout 与 /favicon.svg、/favicon.ico、/apple-touch-icon.png
//     不经过认证中间件，保证未登录用户能打开登录页与图标；
//   - /ws、/logs/debug 与 / 由认证中间件包裹：未登录页面请求 302 /auth/login，
//     WS 升级请求 401，认证未启用时中间件无条件放行；/logs/debug 路径比 / 具体，
//     ServeMux 优先匹配它，因此日志下载同样受认证保护。
//
// deps.auth 为 nil 时回退到“未启用认证”的认证器，避免测试用最小依赖缺省时 panic。
func buildHandler(deps *dependencies) http.Handler {
	authenticator := deps.auth
	if authenticator == nil {
		authenticator = auth.New(auth.Config{})
	}
	webUI := webui.HandlerWithVersion(remote.FormatVersion(version))
	protected := authenticator.Middleware

	mux := http.NewServeMux()
	mux.Handle("/auth/login", authenticator.LoginHandler())
	mux.Handle("/auth/logout", authenticator.LogoutHandler())
	// 图标为登录页所需静态资源，豁免认证；.ico 与 apple-touch-icon 一并放行以兼容
	// 浏览器/iOS 的默认图标请求。
	mux.Handle("/favicon.svg", webUI)
	mux.Handle("/favicon.ico", webUI)
	mux.Handle("/apple-touch-icon.png", webUI)
	mux.Handle("/ws", protected(deps.ws.Handler()))
	// 调试日志流式下载：受认证保护，成功时支持 Range，不进内存整读。
	mux.Handle("/logs/debug", protected(ws.NewLogDownloadHTTPHandler(deps.debugLogPath, deps.debugActive, log.Printf)))
	mux.Handle("/", protected(webUI))
	return mux
}

// newHTTPServer 构造挂载了认证、/ws 与静态站点路由的 HTTP 服务。
func newHTTPServer(addr string, deps *dependencies) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           buildHandler(deps),
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// isLoopbackHost 判断监听地址是否仅绑定回环。
//
// 空 host（如 ":13335"、":port"）表示监听全部网卡，视为非回环；localhost 与
// 127.0.0.0/8、::1 视为回环。无法解析为主机名的地址按非回环处理（更保守，
// 宁可多告警，避免漏报公网暴露风险）。
func isLoopbackHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// shouldWarnInsecureExposure 判断是否需要打印“非回环且未认证”安全告警。
//
// 纯函数便于表驱动测试：未启用认证且监听地址非回环时返回 true；已启用认证
// 或仅绑定回环时返回 false。不读取全局状态、不写日志。
func shouldWarnInsecureExposure(addr string, authEnabled bool) bool {
	return !authEnabled && !isLoopbackHost(addr)
}

// warnInsecureExposure 在“监听非回环地址但未启用认证”时打印安全告警。
//
// 仅记录监听地址与布尔状态，不打印任何凭据。该告警是 v2 新增的安全能力（v1 无
// 此告警），按设计只提示不阻断启动，由运维自行决定是否加 -user/-password；判定
// 逻辑见 shouldWarnInsecureExposure。
func warnInsecureExposure(addr string, authenticator *auth.Authenticator) {
	if !shouldWarnInsecureExposure(addr, authenticator.Enabled()) {
		return
	}
	log.Printf("安全告警: 监听地址 %s 为非回环地址且未启用认证，管理面可能暴露到网络；建议设置 -user 与 -password", addr)
}

// halfAuthConfigWarning 返回半配置（仅设置 user 或仅设置 password）的提示文案。
//
// 认证仅在用户名与密码同时非空时启用；仅设置其一容易被误认为已受保护，因此在
// 未启用认证时提示。两项都为空或都非空时 ok=false（后者本就已启用认证），
// 此时返回空文案，调用方无需打印。
func halfAuthConfigWarning(user, password string) (string, bool) {
	if (user == "") == (password == "") {
		return "", false
	}
	return "警告：需要同时设置 -user 和 -password 才会启用认证", true
}

// run 启动 HTTP 与 WebSocket 服务，并在收到 SIGINT/SIGTERM 时优雅关闭。
func run(opts cliOptions) error {
	deps, err := buildDependencies(opts)
	if err != nil {
		return err
	}
	current := deps.configStore.Get()
	log.Printf("配置已加载: path=%s created=%t schema=%d mode=%s", opts.configPath, deps.configCreated, current.Schema, current.Mode)
	if deps.auth.Enabled() {
		log.Printf("Web 认证已启用")
	} else {
		log.Printf("Web 认证未启用")
		// 仅设置 -user 或 -password 之一不会启用认证；显式提示，避免误以为已受保护。
		if warning, ok := halfAuthConfigWarning(opts.user, opts.password); ok {
			log.Printf("%s", warning)
		}
	}
	warnInsecureExposure(opts.addr, deps.auth)
	log.Printf("任务控制器已就绪（运行中=%t），config/proxy/task/official/speed/nsb/compact/reallink 处理器已注册（连接后下发 config/init）", deps.tasks.AnyRunning())
	// 仅记录“已配置/未配置”，绝不打印代理 URL/userinfo。
	if deps.proxy.Get() != "" {
		log.Printf("管理面代理运行期状态: 已配置")
	} else {
		log.Printf("管理面代理运行期状态: 未配置")
	}
	// 兜底：任何提前返回都确保 WS 连接被关闭。
	defer shutdownWSOnly(deps.ws)

	httpServer := newHTTPServer(opts.addr, deps)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listener, err := net.Listen("tcp", opts.addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", opts.addr, err)
	}
	// 绑定成功后再输出启动横幅与访问地址，避免端口占用/权限不足时误导用户。
	printStartupBanner(os.Stdout, bannerOptions{
		version:         version,
		cfg:             current,
		cliOpts:         opts,
		authEnabled:     deps.auth.Enabled(),
		proxyConfigured: deps.proxy.Get() != "",
		addr:            opts.addr,
		debugLogPath:    deps.debugLogPath,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- httpServer.Serve(listener) }()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("HTTP 服务异常退出: %w", err)
	case <-ctx.Done():
		log.Printf("收到退出信号，开始优雅关闭")
	}

	return shutdownServers(deps.ws, httpServer)
}

// displayWebAddr 把监听地址转换为浏览器可访问的主机端口文本。
//
// 空 host、0.0.0.0、:: 表示监听全部网卡，统一展示为 localhost；IPv6 地址经
// net.JoinHostPort 正确加方括号；无法解析时原样返回，避免误改用户输入。
func displayWebAddr(addr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "localhost"
	}
	return net.JoinHostPort(host, port)
}

// authSummaryText 返回不含密码/凭据的认证摘要文本。
func authSummaryText(enabled bool, user string, sessionMinutes int) string {
	if !enabled {
		return "未启用"
	}
	if sessionMinutes <= 0 {
		sessionMinutes = defaultSessionMinutes
	}
	name := strings.TrimSpace(user)
	if name == "" {
		name = "(未记录)"
	}
	return fmt.Sprintf("已启用（用户名: %s，会话有效期: %d 分钟）", name, sessionMinutes)
}

// bannerOptions 汇总启动横幅所需的非敏感展示信息。
//
// 使用结构体传参，避免 printStartupBanner 出现超长位置参数链；所有字段只包含可
// 安全打印的内容（用户名/会话、网址、DNS、调试状态、配置路径、代理是否配置），
// 不含密码、token 或代理 URL userinfo。
type bannerOptions struct {
	// version 是构建注入的版本号。
	version string
	// cfg 是当前生效配置；仅读取非敏感字段。
	cfg config.File
	// cliOpts 提供认证用户名、会话有效期与配置路径。
	cliOpts cliOptions
	// authEnabled 表示是否启用登录认证。
	authEnabled bool
	// proxyConfigured 表示管理面代理是否已配置（不展示地址细节）。
	proxyConfigured bool
	// addr 是实际监听地址。
	addr string
	// debugLogPath 是调试日志文件实际路径；为空时回退 debuglog.DefaultPath()，
	// 保证与运行期接线器使用的路径一致。
	debugLogPath string
}

// printStartupBanner 输出 v1 风格启动横幅、版本、配置摘要与服务地址。
//
// 不包含时间戳；标题使用 internal/banner 的 Unicode 块字 `CFData-WEB`，按 w
// 的终端宽度自适应（非 TTY/宽度未知按宽屏显示块字，窄终端回退单行标题）；默认
// 绿色加粗 ANSI，cfg.Runtime.NoColor 为 true 时不输出 ANSI 颜色。配置摘要只展示
// 非敏感状态（认证用户名/会话、测速网址、地区验证、当前 DNS、调试模式/等级/日志
// 路径、配置路径/schema/mode、代理是否配置），不含密码、token、代理 URL userinfo。
func printStartupBanner(w io.Writer, opts bannerOptions) {
	if w == nil {
		w = io.Discard
	}
	cfg := opts.cfg
	color := "\x1b[1;32m"
	reset := "\x1b[0m"
	titleLines := banner.Render(banner.TerminalWidth(w))
	author := "by:GitHub/PoemMisty"
	debugPath := opts.debugLogPath
	if debugPath == "" {
		debugPath = debuglog.DefaultPath()
	}
	servers := netx.NormalizeDNSServers(cfg.Network.DNS)
	if len(servers) == 0 {
		servers = netx.NormalizeDNSServers(config.DefaultDNS)
	}
	debugOn, debugLevel := debuglog.Normalize(cfg.Runtime.Debug)
	debugState := "关闭"
	if debugOn {
		debugState = "开启"
	}
	geoState := "启用"
	if cfg.Runtime.SkipGeo {
		geoState = "跳过（skip-geo）"
	}
	proxyState := "未配置"
	if opts.proxyConfigured {
		proxyState = "已配置"
	}
	webAddr := "http://" + displayWebAddr(opts.addr)
	fmt.Fprintln(w)
	for _, line := range titleLines {
		if cfg.Runtime.NoColor {
			fmt.Fprintln(w, line)
			continue
		}
		fmt.Fprintln(w, color+line+reset)
	}
	if cfg.Runtime.NoColor {
		fmt.Fprintln(w, author)
	} else {
		fmt.Fprintln(w, color+author+reset)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "CFData-WEB 版本: %s\n", opts.version)
	fmt.Fprintf(w, "认证: %s\n", authSummaryText(opts.authEnabled, opts.cliOpts.user, opts.cliOpts.sessionMinutes))
	fmt.Fprintf(w, "测速网址: 官方=%s | 非标=%s\n", cfg.Official.Speed.URL, cfg.NSB.Speed.URL)
	fmt.Fprintf(w, "地区验证: %s\n", geoState)
	fmt.Fprintf(w, "当前 DNS: %s\n", strings.Join(servers, ", "))
	fmt.Fprintf(w, "调试模式: %s（等级: %s，日志: %s）\n", debugState, debugLevel, debugPath)
	fmt.Fprintf(w, "配置路径: %s（schema=%d，mode=%s）\n", runtimepath.Resolve(opts.cliOpts.configPath), cfg.Schema, cfg.Mode)
	fmt.Fprintf(w, "管理面代理: %s\n", proxyState)
	fmt.Fprintf(w, "服务启动于 %s\n", webAddr)
	fmt.Fprintf(w, "服务启动成功，复制 %s 到浏览器打开\n", webAddr)
}

// shutdownServers 先停止 HTTP 接入，再关闭在途 WebSocket 连接。
//
// HTTP 与 WebSocket 各自使用独立的超时预算：先完成 HTTP Shutdown（停止接受
// 新请求），再用新的预算关闭 WS。这样即使 HTTP 阶段耗尽超时，WS 仍能执行
// 自己的优雅关闭窗口，而不是直接跳过。任一阶段超时返回 context 错误，最终
// 以 errors.Join 合并。
func shutdownServers(wsServer *ws.Server, httpServer *http.Server) error {
	httpCtx, httpCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	httpErr := httpServer.Shutdown(httpCtx)
	httpCancel()

	wsCtx, wsCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	wsErr := wsServer.Shutdown(wsCtx)
	wsCancel()

	if err := errors.Join(httpErr, wsErr); err != nil {
		return fmt.Errorf("优雅关闭未完全成功: %w", err)
	}
	return nil
}

// shutdownWSOnly 在提前退出路径上关闭 WS 服务，错误仅记录日志。
func shutdownWSOnly(wsServer *ws.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := wsServer.Shutdown(ctx); err != nil {
		log.Printf("关闭 WebSocket 服务失败: %v", err)
	}
}
