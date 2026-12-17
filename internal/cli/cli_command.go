package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/config"
)

// runCLICommand 分派 `cli` 子命令的三种形态。
//
//   - `cfdata cli run`：非交互，按保存配置的 mode 执行；
//   - `cfdata cli` 且 stdin 为 TTY：进入交互菜单；
//   - `cfdata cli` 且 stdin 非 TTY：自动等同于 `cli run`。
//
// `run` 必须紧跟在 `cli` 之后；全局参数可置于其后。非交互路径保留
// config.Validate。交互菜单内的执行错误由菜单层打印并回到菜单，不在此处退出。
func (a *app) runCLICommand(ctx context.Context, args []string, version string) error {
	runMode := len(args) > 0 && args[0] == cmdRun
	if runMode {
		args = args[1:]
	}
	fs := a.newFlagSet("cli")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "用法: cfdata cli [--config 路径] [全局参数]      进入交互菜单（TTY）")
		fmt.Fprintln(a.errOut, "      cfdata cli run [--config 路径] [全局参数]  按保存配置执行（run 须紧跟 cli）")
		fs.PrintDefaults()
	}
	if done, err := a.parseCommandFlags(fs, args, &g, version); done {
		return err
	}
	if err := rejectCLIExtraArgs(fs); err != nil {
		return err
	}
	// TTY 且未显式 run：进入菜单，并把已解析的全局参数一并传入，供执行时应用。
	if !runMode && a.isTerminal() {
		return a.runMenu(ctx, fs, &g, version)
	}
	cfg, err := a.loadConfig(fs, &g)
	if err != nil {
		return err
	}
	if err := config.Validate(cfg); err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}
	return a.executeSavedMode(ctx, cfg)
}

// rejectCLIExtraArgs 拒绝 cli 的多余位置参数，并对错位的 run 给出明确提示。
func rejectCLIExtraArgs(fs *flag.FlagSet) error {
	if fs.NArg() == 0 {
		return nil
	}
	for _, arg := range fs.Args() {
		if arg == cmdRun {
			return errors.New("run 必须紧跟在 cli 之后，例如 cfdata cli run --config 路径")
		}
	}
	return fmt.Errorf("cli 不接受额外参数: %s", strings.Join(fs.Args(), " "))
}

// executeSavedMode 按保存配置的 mode 执行官方或非标管线。
func (a *app) executeSavedMode(ctx context.Context, cfg config.File) error {
	switch cfg.Mode {
	case config.ModeNSB:
		return a.executeNSB(ctx, cfg)
	case config.ModeOfficial:
		return a.executeOfficial(ctx, cfg)
	default:
		return fmt.Errorf("配置 mode 非法: %q", cfg.Mode)
	}
}
