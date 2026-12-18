package cli

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/config"
)

// 子命令常量。web 由 cmd/cfdata 负责启动，本包仅识别以便给出明确提示。
const (
	// cmdWeb 是 Web 服务子命令（由 cmd/cfdata 处理）。
	cmdWeb = "web"
	// cmdCLI 是交互菜单/按保存配置执行的子命令。
	cmdCLI = "cli"
	// cmdOfficial 是官方优选子命令。
	cmdOfficial = "official"
	// cmdNSB 是非标优选子命令。
	cmdNSB = "nsb"
	// cmdCompact 是 IPv4 地址库精简子命令。
	cmdCompact = "compact"
	// cmdRemote 是上传子命令。
	cmdRemote = "remote"
	// cmdCache 是本地缓存清理子命令（cache clear）。
	cmdCache = "cache"
	// cmdUpdate 是 Linux 自动更新子命令（二进制 + 数据）；非 Linux 不暴露。
	cmdUpdate = "update"
	// cmdHelp 是顶层帮助子命令。
	cmdHelp = "help"
	// cmdVersion 表示顶层 --version 请求。
	cmdVersion = "__version__"
)

// invocation 是一次顶层解析结果。
type invocation struct {
	// command 是子命令名；空参数时默认 web。
	command string
	// args 是子命令后的参数（不含子命令本身）。
	args []string
	// help 表示顶层 --help/-h/help。
	help bool
	// version 表示顶层 --version。
	version bool
}

// parseInvocation 解析顶层子命令，不处理子命令内部参数。
//
// 规则：
//   - 无参数默认 web（由 main 启动 Web 服务）；
//   - 首个参数为 --help/-h/help 时返回帮助请求；
//   - 首个参数为 --version/-version 时返回版本请求；
//   - 首个参数以 "-" 开头且不是已知顶层请求时报错，提示把全局参数放在子命令之后；
//   - 其余按已知子命令匹配，未知子命令返回可读错误。
func parseInvocation(args []string) (invocation, error) {
	if len(args) == 0 {
		return invocation{command: cmdWeb}, nil
	}
	switch args[0] {
	case "--help", "-h", cmdHelp:
		return invocation{command: cmdHelp, help: true}, nil
	case "--version", "-version":
		return invocation{command: cmdVersion, version: true}, nil
	}
	if strings.HasPrefix(args[0], "-") {
		return invocation{}, fmt.Errorf("未知的顶层参数 %q：全局参数请放在子命令之后，例如 cfdata official --config x", args[0])
	}
	switch args[0] {
	case cmdWeb, cmdCLI, cmdOfficial, cmdNSB, cmdCompact, cmdRemote, cmdCache:
		return invocation{command: args[0], args: args[1:]}, nil
	case cmdUpdate:
		// 自动更新仅 Linux 支持；其它平台按未知子命令处理，不出现在可用列表中。
		if updateSupported() {
			return invocation{command: cmdUpdate, args: args[1:]}, nil
		}
	}
	return invocation{}, fmt.Errorf("未知子命令 %q（可用: %s）", args[0], availableCommandList())
}

// availableCommandList 返回当前平台可用子命令的展示文本（以顿号分隔）。
func availableCommandList() string {
	commands := []string{cmdWeb, cmdCLI, cmdOfficial, cmdNSB, cmdCompact, cmdRemote, cmdCache}
	if updateSupported() {
		commands = append(commands, cmdUpdate)
	}
	return strings.Join(commands, "、")
}

// globalFlags 汇聚所有子命令共享的全局参数值。
//
// 字段默认值仅用于帮助展示；是否覆盖配置由 FlagSet.Visit 判定，未显式传入的
// 参数不会改动配置。
type globalFlags struct {
	// configPath 是配置文件路径。
	configPath string
	// dns 是自定义 DNS 服务器列表。
	dns string
	// proxy 是管理面代理地址。
	proxy string
	// skipGeo 表示跳过地区/代理环境验证。
	skipGeo bool
	// debug 表示输出调试日志。
	debug bool
	// progress 表示输出进度。
	progress bool
	// noColor 表示禁用 ANSI 颜色。
	noColor bool
	// version 表示打印版本并退出。
	version bool
	// help 表示打印帮助并退出。
	help bool
}

// registerGlobalFlags 把所有子命令共享的全局参数注册到 fs。
func registerGlobalFlags(fs *flag.FlagSet, g *globalFlags) {
	fs.StringVar(&g.configPath, "config", config.DefaultPath(), "配置文件路径")
	fs.StringVar(&g.dns, "dns", "", "自定义 DNS 服务器列表（覆盖配置并强制使用）")
	fs.StringVar(&g.proxy, "proxy", "", "管理面代理地址（覆盖配置；扫描/测速不受影响）")
	fs.BoolVar(&g.skipGeo, "skip-geo", false, "跳过地区/代理环境验证")
	fs.BoolVar(&g.debug, "debug", false, "输出调试日志到 cfdata-debug.log（等级随 runtime.debug）")
	fs.BoolVar(&g.progress, "progress", true, "输出进度")
	fs.BoolVar(&g.noColor, "no-color", false, "禁用 ANSI 颜色（覆盖 runtime.noColor；作用于 CLI 主菜单横幅）")
	fs.BoolVar(&g.version, "version", false, "打印版本并退出")
	fs.BoolVar(&g.help, "help", false, "打印帮助并退出")
}

// flagVisitor 记录 FlagSet 中被显式设置的参数名。
type flagVisitor map[string]bool

// newFlagVisitor 通过 FlagSet.Visit 收集显式参数名。
func newFlagVisitor(fs *flag.FlagSet) flagVisitor {
	v := make(flagVisitor)
	fs.Visit(func(f *flag.Flag) { v[f.Name] = true })
	return v
}

// has 报告参数是否被显式设置。
func (v flagVisitor) has(name string) bool { return v[name] }

// parseCommandFlags 解析子命令参数并处理 --help/--version。
//
// 返回 done=true 表示调用方应直接返回 err（帮助/版本已处理或解析失败）。
// flag.ErrHelp 视为已打印帮助，返回 (true, nil)。
func (a *app) parseCommandFlags(fs *flag.FlagSet, args []string, g *globalFlags, version string) (done bool, err error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return true, err
	}
	if g.help {
		fs.Usage()
		return true, nil
	}
	if g.version {
		a.printf("%s\n", version)
		return true, nil
	}
	return false, nil
}

// printTopHelp 打印顶层帮助。
func (a *app) printTopHelp(version string) {
	a.printf("CFData-WEB %s\n\n", version)
	a.printf("用法:\n")
	a.printf("  cfdata [web] [--addr 地址] [--config 路径]   启动 Web 服务\n")
	a.printf("               [--user 用户 --password 密码]  启用 Web 登录认证\n")
	a.printf("               [--session 分钟]               登录会话有效期（默认 720）\n")
	a.printf("  cfdata cli [全局参数]                        交互菜单（stdin 非 TTY 时按保存配置执行）\n")
	a.printf("  cfdata cli run [全局参数]                    按保存配置执行（run 须紧跟 cli）\n")
	a.printf("  cfdata official [参数] [全局参数]            官方优选扫描、测速、导出与上传\n")
	a.printf("  cfdata nsb [参数] [全局参数]                 非标优选扫描、测速、导出与上传\n")
	a.printf("  cfdata compact [全局参数]                    精简本地 IPv4 地址库\n")
	a.printf("  cfdata remote [参数] [全局参数]              上传指定文件\n")
	a.printf("  cfdata cache clear                          清理运行基准目录本地缓存（忽略全局参数，不影响配置）\n")
	if updateSupported() {
		a.printf("  cfdata update [全局参数]                    更新二进制与数据（仅 Linux；校验 SHA-256 后原子替换）\n")
	}
	a.printf("  cfdata help | --help | --version             显示帮助或版本\n\n")
	a.printf("全局参数（可放在子命令之后）:\n")
	a.printf("  --config 路径      配置文件路径（默认 %s）\n", config.DefaultPath())
	a.printf("  --dns 列表         自定义 DNS，并强制使用\n")
	a.printf("  --proxy 地址       管理面代理（socks5/http/https）\n")
	a.printf("  --skip-geo         跳过地区/代理环境验证\n")
	a.printf("  --debug            输出调试日志到 cfdata-debug.log（等级随 runtime.debug）\n")
	a.printf("  --progress         输出进度（默认 true）\n")
	a.printf("  --no-color         禁用 ANSI 颜色（覆盖 runtime.noColor；作用于 CLI 主菜单横幅）\n")
	a.printf("  --version          打印版本\n")
	a.printf("  --help             打印帮助\n")
}
