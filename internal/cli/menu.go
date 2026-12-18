package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// cmdRun 是 `cfdata cli run` 的显式子命令，必须紧随 cli。
const cmdRun = "run"

// errInvalidUploadChoice 表示用户在补问中选择了不支持的上传目标编号。
//
// 仅用于区分「用户输入非法」与「读取被取消/结束」：后者需原样上抛以干净退出。
var errInvalidUploadChoice = errors.New("仅支持 1 或 2")

// 菜单选择常量，便于集中维护文案与分支。
const (
	// menuChoiceStart 启动（使用已保存配置）。
	menuChoiceStart = "1"
	// menuChoiceCustom 启动（自定义参数）。
	menuChoiceCustom = "2"
	// menuChoiceCommon 修改常用参数。
	menuChoiceCommon = "3"
	// menuChoiceAdvanced 修改高级参数。
	menuChoiceAdvanced = "4"
	// menuChoiceCustomCommon 是「启动(自定义参数)」菜单的配置常用参数。
	menuChoiceCustomCommon = "2"
	// menuChoiceCustomAdvanced 是「启动(自定义参数)」菜单的配置高级参数。
	menuChoiceCustomAdvanced = "3"
	// menuChoiceCompact 精简 IPv4 地址库（仅官方）。
	menuChoiceCompact = "5"
	// menuChoiceUpdate 主菜单「检查版本 + 更新数据」。
	menuChoiceUpdate = "4"
	// menuChoiceBack 返回/退出当前菜单。
	menuChoiceBack = "0"
)

// menuState 持有一次交互会话的输入读取器、配置路径与全局参数。
//
// 所有字段仅属于单次会话，无包级状态；reader 基于 app.in 构造，便于测试注入任意
// 输入。ctx 用于让阻塞读可被取消；fs/g 保存已解析的全局参数，仅在执行时套用到
// 内存副本（不含保存路径）。配置读写分别经 app.deps.loadConfig/saveConfig 完成。
type menuState struct {
	// app 是运行时依赖与输出端点。
	app *app
	// ctx 是会话上下文，用于取消阻塞读。
	ctx context.Context
	// reader 是带缓冲的输入读取器。
	reader *bufio.Reader
	// cfgPath 是配置文件的真实路径（来自 --config）。
	cfgPath string
	// fs 是已解析的全局参数集合，供执行时应用显式覆盖。
	fs *flag.FlagSet
	// g 是全局参数值。
	g *globalFlags
	// version 是构建版本号，用于主菜单横幅显示与「更新」版本检查。
	version string
	// width 是终端列数，0 表示未知；用于主菜单横幅宽窄判定。
	width int
}

// runMenu 启动交互菜单，输入结束（EOF）视为正常退出。
//
// version 用于主菜单横幅显示与「更新」版本检查；终端宽度经 app.termWidth 探测，
// nil 时按宽度未知处理（宽屏）。
func (a *app) runMenu(ctx context.Context, fs *flag.FlagSet, g *globalFlags, version string) error {
	s := &menuState{app: a, ctx: ctx, reader: a.input(), cfgPath: g.configPath, fs: fs, g: g, version: version}
	if a.termWidth != nil {
		s.width = a.termWidth()
	}
	if err := s.mainLoop(ctx); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// mainLoop 循环显示主菜单并分发；ctx 取消时返回。
func (s *menuState) mainLoop(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.printMainMenu()
		choice, err := s.readLine("请选择: ")
		if err != nil {
			return err
		}
		switch choice {
		case "1":
			if err := s.pipelineMenu(ctx, config.ModeOfficial, true); err != nil {
				return err
			}
		case "2":
			if err := s.pipelineMenu(ctx, config.ModeNSB, false); err != nil {
				return err
			}
		case "3":
			if err := s.upload(ctx); err != nil {
				return err
			}
		case menuChoiceUpdate:
			if err := s.update(ctx); err != nil {
				return err
			}
		case menuChoiceBack:
			return nil
		default:
			s.app.printf("无效选择，请重试\n")
		}
	}
}

// printMainMenu 打印主菜单（含横幅、作者、版本）。
func (s *menuState) printMainMenu() {
	s.app.printf("\n")
	s.writeMainBanner()
	s.app.printf("== 主菜单 ==\n")
	s.app.printf("  1) 官方优选\n")
	s.app.printf("  2) 非标优选\n")
	s.app.printf("  3) 上传\n")
	s.app.printf("  4) 更新\n")
	s.app.printf("  0) 退出\n")
}

// pipelineMenu 显示某个测试项的 1 级菜单并分发。
//
// withCompact 控制是否显示「精简 IPv4 地址库」（仅官方）。每个操作都在循环内处理，
// 任何执行错误只会打印并回到菜单，不退出。
func (s *menuState) pipelineMenu(ctx context.Context, mode string, withCompact bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.printPipelineMenu(mode, withCompact)
		choice, err := s.readLine("请选择: ")
		if err != nil {
			return err
		}
		switch choice {
		case menuChoiceStart:
			if err := s.startSaved(ctx, mode); err != nil {
				return err
			}
		case menuChoiceCustom:
			if err := s.customParamMenu(ctx, mode); err != nil {
				return err
			}
		case menuChoiceCommon:
			if err := s.editCommonFlow(ctx, mode); err != nil {
				return err
			}
		case menuChoiceAdvanced:
			if err := s.editAdvancedFlow(ctx, mode); err != nil {
				return err
			}
		case menuChoiceCompact:
			if withCompact {
				if err := s.compactFlow(ctx); err != nil {
					return err
				}
			} else {
				s.app.printf("无效选择，请重试\n")
			}
		case menuChoiceBack:
			return nil
		default:
			s.app.printf("无效选择，请重试\n")
		}
	}
}

// printPipelineMenu 打印 1 级测试项菜单。
func (s *menuState) printPipelineMenu(mode string, withCompact bool) {
	title := "官方优选"
	if mode == config.ModeNSB {
		title = "非标优选"
	}
	s.app.printf("\n== %s ==\n", title)
	s.app.printf("  1) 启动\n")
	s.app.printf("  2) 启动(自定义参数)\n")
	s.app.printf("  3) 修改常用参数\n")
	s.app.printf("  4) 修改高级参数\n")
	if withCompact {
		s.app.printf("  5) 精简 IPv4 地址库\n")
	}
	s.app.printf("  0) 返回主菜单\n")
}

// customParamMenu 显示「启动(自定义参数)」2 级菜单。
//
// 在进入时基于当前配置复制一份临时副本，2/3 只改这份副本、不写回；1 启动时可选择
// 是否持久化；0 返回则丢弃全部临时修改。
func (s *menuState) customParamMenu(ctx context.Context, mode string) error {
	cfg, err := s.app.deps.loadConfig(s.cfgPath)
	if err != nil {
		s.app.printf("加载配置失败: %v\n", err)
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.printCustomMenu()
		choice, err := s.readLine("请选择: ")
		if err != nil {
			return err
		}
		switch choice {
		case menuChoiceStart:
			if err := s.customStart(ctx, cfg, mode); err != nil {
				return err
			}
		case menuChoiceCustomCommon:
			if _, err := s.editFields(&cfg, "配置常用参数", "完成返回", "", commonFieldBuilder(mode)); err != nil {
				return err
			}
		case menuChoiceCustomAdvanced:
			if _, err := s.editFields(&cfg, "配置高级参数", "完成返回", advancedNote, advancedFieldBuilder); err != nil {
				return err
			}
		case menuChoiceBack:
			return nil
		default:
			s.app.printf("无效选择，请重试\n")
		}
	}
}

// printCustomMenu 打印「启动(自定义参数)」2 级菜单。
func (s *menuState) printCustomMenu() {
	s.app.printf("\n== 启动(自定义参数) ==\n")
	s.app.printf("  1) 启动\n")
	s.app.printf("  2) 配置常用参数\n")
	s.app.printf("  3) 配置高级参数\n")
	s.app.printf("  0) 返回\n")
}

// customStart 按临时副本参数启动；默认不保存，选「是」才尝试校验并写盘。
//
// 非标模式在询问「是否保存」之前先询问本次输入方式，并把一次性输入只写入执行副本
// execCfg；保存始终使用未注入一次性输入的 cfg，因此即使选择保存也不会把本次 URL/
// 文件/混合内容持久化。即便保存失败也只打印错误，随后仍按 execCfg 启动（需求为
// “无论是否保存都启动”）；startWithConfig 会再次校验，非法参数不会进入执行。
func (s *menuState) customStart(ctx context.Context, cfg config.File, mode string) error {
	execCfg := cfg
	if mode == config.ModeNSB {
		if err := s.promptNSBInputMode(ctx, &execCfg); err != nil {
			return err
		}
	}
	save, err := s.confirm("是否保存到配置文件？[y/N]: ")
	if err != nil {
		return err
	}
	if save {
		// 保存时把运行模式同步为当前测试项，保证后续 cli run 按此内容执行。
		cfg.Mode = mode
		if err := s.persist(cfg); err != nil {
			s.app.printf("%v\n", err)
		}
	}
	return s.startWithConfig(ctx, execCfg, mode)
}

// startSaved 按已保存配置启动指定测试项。
//
// 非标模式启动前先询问本次输入方式，仅修改本地配置副本、不写盘；官方模式不受影响。
func (s *menuState) startSaved(ctx context.Context, mode string) error {
	cfg, err := s.app.deps.loadConfig(s.cfgPath)
	if err != nil {
		s.app.printf("加载配置失败: %v\n", err)
		return nil
	}
	if mode == config.ModeNSB {
		if err := s.promptNSBInputMode(ctx, &cfg); err != nil {
			return err
		}
	}
	return s.startWithConfig(ctx, cfg, mode)
}

// NSB 本次输入方式菜单编号；与通用菜单编号分开命名，避免语义混淆。
const (
	// nsbInputURL 表示本次改用 URL 输入。
	nsbInputURL = "1"
	// nsbInputFile 表示本次改用本地文件输入。
	nsbInputFile = "2"
	// nsbInputMixed 表示本次改用多行混合输入。
	nsbInputMixed = "3"
	// nsbInputFollowConfig 表示沿用配置中的 Mixed/File/SourceURL。
	nsbInputFollowConfig = "4"
)

// promptNSBInputMode 询问本次非标输入方式并写入 cfg 副本。
//
// 仅修改传入副本（调用方保证其为一次性执行副本，不参与保存）：
//   - URL/文件/混合输入分别覆盖对应字段并清空另外两项，避免旧来源继续生效；
//   - 跟随配置不改字段，但要求 Mixed/File/SourceURL 去空白后至少一项非空，否则
//     打印提示并回到输入方式选择，防止无输入直接启动；
//   - 空输入视为无效并回到选择；读取经 readLine/readBlock，支持测试注入 stdin 与
//     ctx 取消，EOF 按现有菜单约定向上返回。
func (s *menuState) promptNSBInputMode(ctx context.Context, cfg *config.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.app.printf("\n== 非标输入方式 ==\n")
		s.app.printf("  1) URL\n")
		s.app.printf("  2) 文件\n")
		s.app.printf("  3) 混合输入\n")
		s.app.printf("  4) 跟随配置\n")
		choice, err := s.readLine("请选择: ")
		if err != nil {
			return err
		}
		switch choice {
		case nsbInputURL:
			value, err := s.readLine("请输入 URL: ")
			if err != nil {
				return err
			}
			if value == "" {
				s.app.printf("输入不能为空，请重新选择输入方式\n")
				continue
			}
			cfg.NSB.SourceURL = value
			cfg.NSB.File = ""
			cfg.NSB.Mixed = ""
			return nil
		case nsbInputFile:
			value, err := s.readLine("请输入文件路径: ")
			if err != nil {
				return err
			}
			if value == "" {
				s.app.printf("输入不能为空，请重新选择输入方式\n")
				continue
			}
			cfg.NSB.File = value
			cfg.NSB.SourceURL = ""
			cfg.NSB.Mixed = ""
			return nil
		case nsbInputMixed:
			value, err := s.readBlock("请输入多行内容，空行结束:")
			if err != nil {
				return err
			}
			if strings.TrimSpace(value) == "" {
				s.app.printf("输入不能为空，请重新选择输入方式\n")
				continue
			}
			cfg.NSB.Mixed = value
			cfg.NSB.File = ""
			cfg.NSB.SourceURL = ""
			return nil
		case nsbInputFollowConfig:
			if nsbConfigHasInput(*cfg) {
				return nil
			}
			s.app.printf("当前配置未设置非标输入（Mixed/File/SourceURL 均为空），请重新选择输入方式\n")
		default:
			s.app.printf("无效选择，请重试\n")
		}
	}
}

// nsbConfigHasInput 报告配置中三种非标输入来源去空白后是否至少有一项非空。
func nsbConfigHasInput(cfg config.File) bool {
	return strings.TrimSpace(cfg.NSB.Mixed) != "" ||
		strings.TrimSpace(cfg.NSB.File) != "" ||
		strings.TrimSpace(cfg.NSB.SourceURL) != ""
}

// startWithConfig 显式设置 mode、套用显式全局参数并执行对应管线。
//
// 全局参数（--dns/--proxy/--debug/--progress 等）只作用于本次执行的内存副本，不写盘。
// 菜单不经 a.loadConfig，故在此按 runtime.debug 重配调试日志（每次调用按当前值
// 启用/更新/关闭，同值不叠加、可关闭后重新启用）。
// 校验失败或执行出错只打印并返回 nil（菜单继续）；若上下文已取消则返回该错误，
// 让上层退出菜单。
func (s *menuState) startWithConfig(ctx context.Context, cfg config.File, mode string) error {
	cfg.Mode = mode
	cfg = s.applyGlobals(cfg)
	if err := config.Validate(cfg); err != nil {
		s.app.printf("配置校验失败: %v\n", err)
		return nil
	}
	// 菜单路径不经过 a.loadConfig，需在此显式按 runtime.debug 重配调试日志，
	// 保证与 official/nsb/cli run 一致（同值不叠加、可关闭后重新启用）。
	s.app.enableDebug(cfg.Runtime.Debug)
	if err := s.runByMode(ctx, cfg, mode); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		s.app.printf("执行失败: %v\n", err)
	}
	return nil
}

// applyGlobals 把显式全局参数套用到配置副本，仅用于执行，不参与保存。
//
// menuState 缺少 fs/g（如部分单测直接构造）时原样返回。
func (s *menuState) applyGlobals(cfg config.File) config.File {
	if s.fs != nil && s.g != nil {
		applyGlobalConfig(&cfg, s.fs, s.g)
	}
	return cfg
}

// runByMode 按 mode 调用官方或非标执行管线。
func (s *menuState) runByMode(ctx context.Context, cfg config.File, mode string) error {
	if mode == config.ModeNSB {
		return s.app.executeNSB(ctx, cfg)
	}
	return s.app.executeOfficial(ctx, cfg)
}

// editCommonFlow 加载配置、编辑常用参数，保存后询问是否立即启动。
func (s *menuState) editCommonFlow(ctx context.Context, mode string) error {
	cfg, err := s.app.deps.loadConfig(s.cfgPath)
	if err != nil {
		s.app.printf("加载配置失败: %v\n", err)
		return nil
	}
	applied, err := s.editFields(&cfg, "修改常用参数", "保存并返回", "", commonFieldBuilder(mode))
	if err != nil {
		return err
	}
	if applied {
		// 保存时把运行模式同步为当前测试项，保证后续 cli run 按此内容执行。
		cfg.Mode = mode
		if s.saveConfig(cfg) {
			return s.askStart(ctx, cfg, mode)
		}
	}
	return nil
}

// editAdvancedFlow 加载配置、编辑高级参数，保存后询问是否立即启动。
func (s *menuState) editAdvancedFlow(ctx context.Context, mode string) error {
	cfg, err := s.app.deps.loadConfig(s.cfgPath)
	if err != nil {
		s.app.printf("加载配置失败: %v\n", err)
		return nil
	}
	applied, err := s.editFields(&cfg, "修改高级参数", "保存并返回", advancedNote, advancedFieldBuilder)
	if err != nil {
		return err
	}
	if applied {
		// 保存时把运行模式同步为当前测试项，保证后续 cli run 按此内容执行。
		cfg.Mode = mode
		if s.saveConfig(cfg) {
			return s.askStart(ctx, cfg, mode)
		}
	}
	return nil
}

// askStart 在保存成功后询问是否立即启动，默认否。
func (s *menuState) askStart(ctx context.Context, cfg config.File, mode string) error {
	start, err := s.confirm("现在启动？[y/N]: ")
	if err != nil {
		return err
	}
	if start {
		return s.startWithConfig(ctx, cfg, mode)
	}
	return nil
}

// compactFlow 确认后执行 IPv4 地址库精简，完成后回到 1 级菜单。
func (s *menuState) compactFlow(ctx context.Context) error {
	cfg, err := s.app.deps.loadConfig(s.cfgPath)
	if err != nil {
		s.app.printf("加载配置失败: %v\n", err)
		return nil
	}
	ok, err := s.confirm("确认精简 IPv4 地址库？[y/N]: ")
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	cfg = s.applyGlobals(cfg)
	// 菜单精简路径同样按 runtime.debug 接入调试日志，保持与扫描一致。
	s.app.enableDebug(cfg.Runtime.Debug)
	reporter := newProgressReporter(s.app.out, cfg.Runtime.Progress)
	if err := s.app.executeCompact(ctx, cfg, reporter); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		s.app.printf("精简失败: %v\n", err)
	}
	return nil
}

// upload 读取当前导出文件并上传；目标由配置推断，歧义时补充询问。
func (s *menuState) upload(ctx context.Context) error {
	cfg, err := s.app.deps.loadConfig(s.cfgPath)
	if err != nil {
		s.app.printf("加载配置失败: %v\n", err)
		return nil
	}
	ok, err := s.confirm("确认上传当前导出文件？[y/N]: ")
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	target, err := s.chooseUploadTarget(cfg)
	if err != nil {
		// 仅“非法编号”回到菜单；读取取消/EOF/IO 错误原样上抛以干净退出。
		if errors.Is(err, errInvalidUploadChoice) {
			s.app.printf("上传目标无效: %v\n", err)
			return nil
		}
		return err
	}
	cfg = s.applyGlobals(cfg)
	// 菜单上传路径同样按 runtime.debug 接入调试日志，保持与扫描一致。
	s.app.enableDebug(cfg.Runtime.Debug)
	if err := s.app.executeRemote(ctx, cfg, remoteFlags{target: target}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		s.app.printf("上传失败: %v\n", err)
	}
	return nil
}

// chooseUploadTarget 先按配置推断上传目标；无法唯一确定时提示用户选择。
func (s *menuState) chooseUploadTarget(cfg config.File) (string, error) {
	if target, err := remoteTarget(cfg, ""); err == nil {
		return target, nil
	}
	s.app.printf("请选择上传目标: 1) GitHub  2) EdgeTunnel\n")
	choice, err := s.readLine("请选择: ")
	if err != nil {
		return "", err
	}
	switch choice {
	case "1":
		return "github", nil
	case "2":
		return "edgetunnel", nil
	default:
		return "", errInvalidUploadChoice
	}
}

// editFields 通用字段编辑循环，返回是否通过「保存/完成」退出。
//
// build 每次循环重新生成字段列表，保证展示值与最新副本同步。multiline 字段读取
// 多行（空行结束）。readOnly 字段选中时仅打印 hint 说明、不读取新值也不改配置。
// 非法输入打印提示后原地重试。
func (s *menuState) editFields(cfg *config.File, title, applyLabel, note string, build func() []fieldDef) (bool, error) {
	for {
		s.app.printf("\n== %s ==\n", title)
		if note != "" {
			s.app.printf("说明: %s\n", note)
		}
		fields := build()
		for i, field := range fields {
			s.app.printf("  %d) %s = %s\n", i+1, field.name, field.get(*cfg))
		}
		s.app.printf("  s) %s\n  0) 返回（不写盘）\n", applyLabel)
		choice, err := s.readLine("请选择: ")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(choice) {
		case "s":
			return true, nil
		case menuChoiceBack:
			return false, nil
		}
		idx, err := strconv.Atoi(choice)
		if err != nil || idx < 1 || idx > len(fields) {
			s.app.printf("无效编号，请重试\n")
			continue
		}
		field := fields[idx-1]
		if field.readOnly {
			if field.hint != "" {
				s.app.printf("%s\n", field.hint)
			}
			continue
		}
		value, err := s.editValue(field)
		if err != nil {
			return false, err
		}
		if err := field.set(cfg, value); err != nil {
			s.app.printf("输入无效: %v，请重试\n", err)
			continue
		}
		s.app.printf("已更新 %s（未保存）\n", field.name)
	}
}

// editValue 读取单个字段的新值；multiline 字段以空行结束。
func (s *menuState) editValue(field fieldDef) (string, error) {
	if !field.multiline {
		return s.readLine("新值: ")
	}
	return s.readBlock("请输入多行内容，空行结束:")
}

// persist 校验并原子保存配置；返回可读错误而不写盘。
func (s *menuState) persist(cfg config.File) error {
	if err := config.Validate(cfg); err != nil {
		return fmt.Errorf("配置校验失败，未保存: %w", err)
	}
	if err := s.app.deps.saveConfig(s.cfgPath, cfg); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}
	s.app.printf("已保存配置到 %s\n", s.cfgPath)
	return nil
}

// saveConfig 包装 persist，失败时打印错误并返回 false。
func (s *menuState) saveConfig(cfg config.File) bool {
	if err := s.persist(cfg); err != nil {
		s.app.printf("%v\n", err)
		return false
	}
	return true
}

// readLine 输出提示并读取一行，去除首尾空白；输入结束返回 io.EOF。
//
// 读取经 readString 在独立 goroutine 中执行并受 s.ctx 取消控制。
func (s *menuState) readLine(prompt string) (string, error) {
	s.app.printf("%s", prompt)
	line, err := s.readString(s.sessionContext())
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimSpace(line)
	if errors.Is(err, io.EOF) && line == "" {
		return "", io.EOF
	}
	return line, nil
}

// readBlock 读取多行直到空行或 EOF，返回以换行连接的内容。
//
// 每行都经 readString 读取，因此同样可被 s.ctx 取消。
func (s *menuState) readBlock(prompt string) (string, error) {
	s.app.printf("%s\n", prompt)
	ctx := s.sessionContext()
	var lines []string
	for {
		line, err := s.readString(ctx)
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			break
		}
		lines = append(lines, line)
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return strings.Join(lines, "\n"), nil
}

// sessionContext 返回会话上下文，未设置时回退 Background。
func (s *menuState) sessionContext() context.Context {
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

// readString 在独立 goroutine 中读取一行，并支持 ctx 取消。
//
// 读取 goroutine 在取消后可能仍阻塞于 stdin：此时进程即将退出，接受该短暂泄漏；
// 结果通道带缓冲，若取消先返回，迟到的结果也不会阻塞该 goroutine 发送。
func (s *menuState) readString(ctx context.Context) (string, error) {
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := s.reader.ReadString('\n')
		ch <- result{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-ch:
		return r.line, r.err
	}
}

// confirm 读取 y/N 确认，默认否（空输入或无法识别均视为否）。
func (s *menuState) confirm(prompt string) (bool, error) {
	line, err := s.readLine(prompt)
	if err != nil {
		return false, err
	}
	switch strings.ToLower(line) {
	case "y", "yes", "是":
		return true, nil
	default:
		return false, nil
	}
}

// advancedNote 是高级参数编辑页的安全提示，避免内联密钥被回显或保存。
const advancedNote = "GitHub Token 与 EdgeTunnel 密码请通过配置文件或命令行参数设置，菜单不读取、不回显。"

// fieldDef 描述一个可在菜单中编辑的配置字段。
type fieldDef struct {
	// name 是显示名称。
	name string
	// get 返回当前展示值。
	get func(config.File) string
	// set 解析输入并写回配置；非法时返回错误。
	set func(*config.File, string) error
	// multiline 表示该字段读取多行（空行结束）。
	multiline bool
	// readOnly 表示该字段只读：选中时仅展示 hint 说明，不读取新值也不修改配置。
	readOnly bool
	// hint 是只读字段选中时展示的说明文本。
	hint string
}

// commonFieldBuilder 返回按测试项构造常用字段列表的闭包。
func commonFieldBuilder(mode string) func() []fieldDef {
	return func() []fieldDef {
		fields := []fieldDef{scanModeField()}
		if mode == config.ModeNSB {
			fields = append(fields, nsbSpecificFields()...)
		} else {
			fields = append(fields, officialSpecificFields()...)
		}
		return append(fields, exportBasicFields()...)
	}
}

// advancedFieldBuilder 返回高级字段列表。
func advancedFieldBuilder() []fieldDef { return advancedFields() }

// scanModeField 是两种测试项共享的扫描方式字段。
func scanModeField() fieldDef {
	return enumField("扫描方式 (tcping/httping)", func(c *config.File) *string { return &c.Scan.Mode }, "tcping", "httping")
}

// officialSpecificFields 返回官方模式专属的常用字段。
func officialSpecificFields() []fieldDef {
	return []fieldDef{
		{
			name: "IP 类型 (4/6)",
			get:  func(c config.File) string { return strconv.Itoa(c.Official.IPType) },
			set:  setOfficialIPType,
		},
		intField("扫描并发", func(c *config.File) *int { return &c.Official.Threads }, 1, -1),
		officialPortField(),
		intField("延迟阈值(ms)", func(c *config.File) *int { return &c.Official.Delay }, 0, -1),
		stringField("指定 DC", func(c *config.File) *string { return &c.Official.DC }),
		redactedStringField("官方测速 URL", func(c *config.File) *string { return &c.Official.Speed.URL }),
		intField("官方测速并发", func(c *config.File) *int { return &c.Official.Speed.Threads }, 0, -1),
		floatField("官方测速下限(MB/s)", func(c *config.File) *float64 { return &c.Official.Speed.MinMB }, 0),
		intField("官方测速上限", func(c *config.File) *int { return &c.Official.Speed.Limit }, 0, -1),
	}
}

// officialPortField 返回官方测试端口字段，仅允许 v1 的 13 个官方端口。
//
// 复用 fieldDef 的“读取新值 + 校验写回”机制：get 展示当前端口，set 拒绝集合
// 外的取值并给出允许端口列表；与 config.Validate 保持同一来源，避免两处漂移。
func officialPortField() fieldDef {
	return fieldDef{
		name: fmt.Sprintf("测试端口（%s）", config.OfficialPortsText()),
		get:  func(c config.File) string { return strconv.Itoa(c.Official.Port) },
		set: func(c *config.File, v string) error {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return errors.New("请输入整数")
			}
			if !config.IsOfficialPort(n) {
				return fmt.Errorf("仅支持 %s", config.OfficialPortsText())
			}
			c.Official.Port = n
			return nil
		},
	}
}

// nsbSpecificFields 返回非标模式专属的常用字段。
func nsbSpecificFields() []fieldDef {
	return []fieldDef{
		stringField("输入文件", func(c *config.File) *string { return &c.NSB.File }),
		redactedStringField("输入 URL", func(c *config.File) *string { return &c.NSB.SourceURL }),
		{
			name:      "混合输入(空行结束)",
			get:       func(c config.File) string { return summarizeMixed(c.NSB.Mixed) },
			set:       setString(func(c *config.File) *string { return &c.NSB.Mixed }),
			multiline: true,
		},
		intField("缺省端口", func(c *config.File) *int { return &c.NSB.FallbackPort }, 0, 65535),
		intField("扫描并发", func(c *config.File) *int { return &c.NSB.Threads }, 1, -1),
		intField("延迟阈值(ms)", func(c *config.File) *int { return &c.NSB.Delay }, 0, -1),
		intField("结果上限", func(c *config.File) *int { return &c.NSB.ResultLimit }, 1, -1),
		stringField("指定 DC", func(c *config.File) *string { return &c.NSB.DC }),
		boolField("TLS", func(c *config.File) *bool { return &c.NSB.TLS }),
		redactedStringField("非标测速 URL", func(c *config.File) *string { return &c.NSB.Speed.URL }),
		intField("非标测速并发", func(c *config.File) *int { return &c.NSB.Speed.Threads }, 0, -1),
		floatField("非标测速下限(MB/s)", func(c *config.File) *float64 { return &c.NSB.Speed.MinMB }, 0),
		intField("非标测速上限", func(c *config.File) *int { return &c.NSB.Speed.Limit }, 0, -1),
	}
}

// exportBasicFields 返回两种测试项共享的导出基础字段。
func exportBasicFields() []fieldDef {
	return []fieldDef{
		stringField("导出文件名", func(c *config.File) *string { return &c.Output.Export.File }),
		enumField("导出格式 (csv/txt)", func(c *config.File) *string { return &c.Output.Export.Format }, "csv", "txt"),
		stringField("导出字段", func(c *config.File) *string { return &c.Output.Export.Fields }),
		enumField("导出 IP 类型", func(c *config.File) *string { return &c.Output.Export.IPType }, "all", "ipv4", "ipv6"),
		enumField("合格筛选", func(c *config.File) *string { return &c.Output.Export.Qualified }, "all", "qualified", "unqualified"),
		intField("开始行", func(c *config.File) *int { return &c.Output.Export.StartRow }, 1, -1),
		intField("结束行(0=末尾)", func(c *config.File) *int { return &c.Output.Export.EndRow }, 0, -1),
	}
}

// advancedFields 返回高级参数（网络、导出高级、上传非敏感项、运行时开关）。
func advancedFields() []fieldDef {
	return []fieldDef{
		stringField("DNS", func(c *config.File) *string { return &c.Network.DNS }),
		readOnlyBoolField(
			"强制 DNS（v2 恒强制配置 DNS，兼容项）",
			"v2 全平台始终强制使用配置 DNS（默认内置 223.5.5.5,8.8.8.8）；本项仅为旧配置兼容，修改不改变解析行为。",
			func(c *config.File) *bool { return &c.Network.DNSForced },
		),
		redactedStringField("管理面代理", func(c *config.File) *string { return &c.Network.Proxy }),
		stringField("自定义导出字段", func(c *config.File) *string { return &c.Output.Export.Custom }),
		stringField("TXT 分隔符(空格写「空格」)", func(c *config.File) *string { return &c.Output.Export.Separator }),
		boolField("IPv6 括号", func(c *config.File) *bool { return &c.Output.Export.V6Bracket }),
		boolField("GitHub 启用", func(c *config.File) *bool { return &c.Output.GitHub.Enabled }),
		stringField("GitHub repo", func(c *config.File) *string { return &c.Output.GitHub.Repo }),
		stringField("GitHub branch", func(c *config.File) *string { return &c.Output.GitHub.Branch }),
		stringField("GitHub path", func(c *config.File) *string { return &c.Output.GitHub.Path }),
		stringField("GitHub message", func(c *config.File) *string { return &c.Output.GitHub.Message }),
		stringField("GitHub token-file", func(c *config.File) *string { return &c.Output.GitHub.TokenFile }),
		boolField("EdgeTunnel 启用", func(c *config.File) *bool { return &c.Output.EdgeTunnel.Enabled }),
		stringField("EdgeTunnel host", func(c *config.File) *string { return &c.Output.EdgeTunnel.Host }),
		enumField("EdgeTunnel mode", func(c *config.File) *string { return &c.Output.EdgeTunnel.Mode }, "overwrite", "append"),
		enumField("debug", func(c *config.File) *string { return &c.Runtime.Debug }, "false", "error", "all", "true"),
		boolField("progress", func(c *config.File) *bool { return &c.Runtime.Progress }),
		boolField("no-color", func(c *config.File) *bool { return &c.Runtime.NoColor }),
		boolField("skip-geo", func(c *config.File) *bool { return &c.Runtime.SkipGeo }),
		boolField("精简启用(compact.enabled)", func(c *config.File) *bool { return &c.Compact.Enabled }),
		boolField("非标精简(nsb.compact)", func(c *config.File) *bool { return &c.NSB.Compact }),
		boolField("非标复验(nsb.relink)", func(c *config.File) *bool { return &c.NSB.Relink }),
	}
}

// stringField 构造字符串字段。
func stringField(name string, ptr func(*config.File) *string) fieldDef {
	return fieldDef{
		name: name,
		get:  func(c config.File) string { return *ptr(&c) },
		set:  setString(ptr),
	}
}

// redactedStringField 构造展示时脱敏 URL userinfo 的字符串字段。
//
// 用于管理面代理等可能含 user:pass@ 的地址：列表只显示脱敏值，编辑仍写入原值，
// 避免把凭据回显到终端或日志。非 URL 文本不受影响。
func redactedStringField(name string, ptr func(*config.File) *string) fieldDef {
	return fieldDef{
		name: name,
		get:  func(c config.File) string { return netx.RedactURLUserinfo(*ptr(&c)) },
		set:  setString(ptr),
	}
}

// intField 构造整数字段，max<0 表示无上限。
func intField(name string, ptr func(*config.File) *int, min, max int) fieldDef {
	return fieldDef{
		name: name,
		get:  func(c config.File) string { return strconv.Itoa(*ptr(&c)) },
		set:  setInt(ptr, min, max),
	}
}

// floatField 构造浮点字段。
func floatField(name string, ptr func(*config.File) *float64, min float64) fieldDef {
	return fieldDef{
		name: name,
		get:  func(c config.File) string { return strconv.FormatFloat(*ptr(&c), 'g', -1, 64) },
		set:  setFloat(ptr, min),
	}
}

// boolField 构造布尔字段，接受 y/n 等取值。
func boolField(name string, ptr func(*config.File) *bool) fieldDef {
	return fieldDef{
		name: name,
		get:  func(c config.File) string { return boolText(*ptr(&c)) },
		set:  setBool(ptr),
	}
}

// readOnlyBoolField 构造只读布尔字段：展示当前值，但选中时仅打印 hint，不修改配置。
//
// 用于已无行为效果、仅为旧配置兼容保留的开关，避免菜单暗示可改变运行时行为。
func readOnlyBoolField(name, hint string, ptr func(*config.File) *bool) fieldDef {
	return fieldDef{
		name:     name,
		get:      func(c config.File) string { return boolText(*ptr(&c)) },
		set:      func(*config.File, string) error { return nil },
		readOnly: true,
		hint:     hint,
	}
}

// enumField 构造枚举字段，取值小写比较。
func enumField(name string, ptr func(*config.File) *string, allowed ...string) fieldDef {
	return fieldDef{
		name: name,
		get:  func(c config.File) string { return *ptr(&c) },
		set:  setEnum(ptr, allowed...),
	}
}

// setString 返回去除首尾空白后写回字符串字段的 setter。
func setString(ptr func(*config.File) *string) func(*config.File, string) error {
	return func(cfg *config.File, v string) error {
		*ptr(cfg) = strings.TrimSpace(v)
		return nil
	}
}

// setInt 返回带范围校验的整数 setter；max<0 表示仅校验下界。
func setInt(ptr func(*config.File) *int, min, max int) func(*config.File, string) error {
	return func(cfg *config.File, v string) error {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return errors.New("请输入整数")
		}
		if n < min || (max >= 0 && n > max) {
			if max >= 0 {
				return fmt.Errorf("取值范围 %d..%d", min, max)
			}
			return fmt.Errorf("不能小于 %d", min)
		}
		*ptr(cfg) = n
		return nil
	}
}

// setFloat 返回带下界校验的浮点 setter。
func setFloat(ptr func(*config.File) *float64, min float64) func(*config.File, string) error {
	return func(cfg *config.File, v string) error {
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return errors.New("请输入数字")
		}
		if f < min {
			return fmt.Errorf("不能小于 %v", min)
		}
		*ptr(cfg) = f
		return nil
	}
}

// setBool 返回布尔 setter，接受 y/n/true/false/1/0。
func setBool(ptr func(*config.File) *bool) func(*config.File, string) error {
	return func(cfg *config.File, v string) error {
		b, ok := parseMenuBool(v)
		if !ok {
			return errors.New("请输入 y 或 n")
		}
		*ptr(cfg) = b
		return nil
	}
}

// setEnum 返回枚举 setter，取值不区分大小写。
func setEnum(ptr func(*config.File) *string, allowed ...string) func(*config.File, string) error {
	return func(cfg *config.File, v string) error {
		val := strings.ToLower(strings.TrimSpace(v))
		for _, a := range allowed {
			if val == a {
				*ptr(cfg) = val
				return nil
			}
		}
		return fmt.Errorf("可选值: %s", strings.Join(allowed, "/"))
	}
}

// setOfficialIPType 校验并写回官方 IP 类型（仅 4/6）。
func setOfficialIPType(cfg *config.File, v string) error {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || (n != 4 && n != 6) {
		return errors.New("IP 类型仅支持 4 或 6")
	}
	cfg.Official.IPType = n
	return nil
}

// parseMenuBool 解析常见布尔写法。
func parseMenuBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "y", "yes", "true", "1", "on", "是":
		return true, true
	case "n", "no", "false", "0", "off", "否":
		return false, true
	default:
		return false, false
	}
}

// boolText 把布尔值展示为 true/false。
func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// summarizeMixed 用行数摘要代替完整混合输入，避免菜单刷屏泄露大段文本。
func summarizeMixed(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(空)"
	}
	return fmt.Sprintf("%d 行", strings.Count(s, "\n")+1)
}
