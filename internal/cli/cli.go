package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
)

// app 是 CLI 的实例级运行时依赖与输出端点。
//
// 所有字段均属于单次调用，无包级可变状态；测试可直接构造 app 并替换 deps 中的
// 函数 seam，从而在不联网、不写工作区的前提下验证管线。
type app struct {
	// out 是普通输出（进度、结果提示），默认 os.Stdout。
	out io.Writer
	// errOut 是错误与参数帮助输出，默认 os.Stderr。
	errOut io.Writer
	// in 是标准输入，用于交互菜单。
	in io.Reader
	// stdin 是 in 的带缓冲包装，供交互菜单与地区确认共享，避免多处 bufio 读预取
	// 造成输入丢失；首次使用时惰性创建。
	stdin *bufio.Reader
	// isTerminal 报告标准输入是否为终端；默认检测 os.Stdin 的字符设备标志。
	isTerminal func() bool
	// termWidth 返回终端列数，0 表示未知；默认 terminalWidth。仅用于菜单横幅宽度
	// 自适应，nil 时按宽度未知（宽屏）处理。
	termWidth func() int
	// logf 是内部诊断日志回调，默认 log.Printf。
	logf func(string, ...any)
	// baseLogf 是首次启用调试日志前的原始 logf；关闭调试或重配时以它为基底恢复，
	// 避免闭包捕获旧 logger 导致 error↔all 切换不生效或重复包装。
	baseLogf func(string, ...any)
	// debugBaseSaved 标记 baseLogf 已捕获（原始 logf 可能为 nil，不能靠空值判断）。
	debugBaseSaved bool
	// debugMu 串行化 enableDebug 的状态切换（logger 重建与 logf 包装替换）。
	debugMu sync.Mutex
	// debugLogger 是当前接入的调试日志写入器；nil 表示未启用。
	debugLogger *debuglog.Logger
	// version 是构建版本号，用于 User-Agent 与错误文案；Run 入口会写入。
	version string
	// deps 是业务能力与基础设施 seam。
	deps *deps
}

// Run 解析命令行参数并执行对应子命令，是 internal/cli 对外唯一入口。
//
// 参数：
//   - args 是去除程序名后的原始参数（即 os.Args[1:]），首元素决定子命令或被视为
//     全局参数；空参数等价于顶层帮助。
//   - version 是构建版本号，用于 --version 输出与错误文案，可为空。
//
// 返回：成功返回 nil；参数解析错误、配置加载失败、子命令执行失败或上下文取消时
// 返回可读错误，由 main 决定退出码与日志前缀。返回的错误可能包裹底层错误，调用方
// 可用 errors.Is/As 判别；含 userinfo 的 URL 在返回前已脱敏。
//
// 并发与信号：内部通过 signal.NotifyContext 监听 SIGINT/SIGTERM 构造根上下文，收到
// 信号后各阶段经 context 取消并尽快返回，defer stop() 释放信号监听。Run 不保证可
// 重入，进程内应只调用一次；测试需并发执行时请改用内部 runContext 并自行传入
// 上下文。
func Run(args []string, version string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newApp().runContext(ctx, args, version)
}

// newApp 构造使用真实依赖与标准输出的 app。
func newApp() *app {
	return &app{
		out:        os.Stdout,
		errOut:     os.Stderr,
		in:         os.Stdin,
		isTerminal: defaultIsTerminal,
		termWidth:  terminalWidth,
		logf:       log.Printf,
		deps:       defaultDeps(),
	}
}

// input 返回基于 a.in 的共享带缓冲读取器。
//
// 交互菜单与地区/代理确认必须复用同一 bufio.Reader：bufio 会预读超过当前行的
// 字节，若各自新建读取器会导致另一侧读取时丢失已预读的输入。首次调用时惰性
// 创建；a.in 在 app 生命周期内不应替换，否则缓存会失效。
func (a *app) input() *bufio.Reader {
	if a.stdin == nil {
		a.stdin = bufio.NewReader(a.in)
	}
	return a.stdin
}

// defaultIsTerminal 判断标准输入是否为交互终端。
func defaultIsTerminal() bool {
	return isTerminalFile(os.Stdin)
}

// runContext 按顶层解析结果分派子命令。ctx 由调用方提供，便于测试取消。
func (a *app) runContext(ctx context.Context, args []string, version string) error {
	a.version = version
	inv, err := parseInvocation(args)
	if err != nil {
		return err
	}
	if inv.help || inv.command == cmdHelp {
		a.printTopHelp(version)
		return nil
	}
	if inv.version || inv.command == cmdVersion {
		a.printf("%s\n", version)
		return nil
	}
	switch inv.command {
	case cmdOfficial:
		return a.runOfficialCommand(ctx, inv.args, version)
	case cmdNSB:
		return a.runNSBCommand(ctx, inv.args, version)
	case cmdCompact:
		return a.runCompactCommand(ctx, inv.args, version)
	case cmdRemote:
		return a.runRemoteCommand(ctx, inv.args, version)
	case cmdCache:
		return a.runCacheCommand(ctx, inv.args, version)
	case cmdUpdate:
		return a.runUpdateCommand(ctx, inv.args, version)
	case cmdCLI:
		return a.runCLICommand(ctx, inv.args, version)
	case cmdWeb:
		return errors.New("web 子命令由 cmd/cfdata 负责启动，请使用 cfdata web ...")
	default:
		return fmt.Errorf("未知子命令 %q", inv.command)
	}
}

// printf 输出格式化文本，忽略写入错误（输出端点不可用时无处上报）。
func (a *app) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(a.out, format, args...)
}

// newFlagSet 构造统一输出到 errOut 的 FlagSet。
func (a *app) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	return fs
}
