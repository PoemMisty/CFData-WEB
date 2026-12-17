package cli

import (
	"flag"
	"fmt"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
)

// loadConfig 加载配置并仅应用显式传入的全局参数。
//
// 配置缺失时 config.Load 返回 Default() 且不写盘；代理/DNS 等覆盖只在对应 flag
// 被显式设置（FlagSet.Visit）时生效，避免默认值意外覆盖配置文件。
func (a *app) loadConfig(fs *flag.FlagSet, g *globalFlags) (config.File, error) {
	cfg, err := a.deps.loadConfig(g.configPath)
	if err != nil {
		return config.File{}, err
	}
	applyGlobalConfig(&cfg, fs, g)
	a.enableDebug(cfg.Runtime.Debug)
	return cfg, nil
}

// applyGlobalConfig 把显式全局参数写入配置副本。
//
// --dns 同时置 DNSForced=true，语义与 legacy「显式指定 DNS 即强制使用」一致。
// --debug 为 bool 参数：开启时若配置已启用 all 等级则保留 all，否则写 "true"
// （error 级）；显式关闭写 "false"（详见 debugValue）。
func applyGlobalConfig(cfg *config.File, fs *flag.FlagSet, g *globalFlags) {
	v := newFlagVisitor(fs)
	if v.has("dns") {
		cfg.Network.DNS = strings.TrimSpace(g.dns)
		cfg.Network.DNSForced = true
	}
	if v.has("proxy") {
		cfg.Network.Proxy = strings.TrimSpace(g.proxy)
	}
	if v.has("skip-geo") {
		cfg.Runtime.SkipGeo = g.skipGeo
	}
	if v.has("debug") {
		cfg.Runtime.Debug = debugValue(g.debug, cfg.Runtime.Debug)
	}
	if v.has("progress") {
		cfg.Runtime.Progress = g.progress
	}
	if v.has("no-color") {
		cfg.Runtime.NoColor = g.noColor
	}
}

// debugValue 把 --debug 布尔开关按当前配置值转换为配置接受的字符串取值。
//
// 启用（enabled=true）时：若当前配置已是启用且为 all 等级（含 legacy full/全部），
// 返回 canonical "all" 以保留全量日志级别，避免把配置里的 all 降级为 error；
// 其余情况返回 "true"（debuglog.Normalize 视为 error 级）。显式关闭返回 "false"。
func debugValue(enabled bool, current string) string {
	if !enabled {
		return "false"
	}
	if on, level := debuglog.Normalize(current); on && level == debuglog.LevelAll {
		return "all"
	}
	return "true"
}

// enableDebug 按 `runtime.debug` 接入、更新或关闭调试日志文件。
//
// 可重配置语义（菜单会话内修改 debug 取值后再次调用即可生效）：
//   - 关闭（false/0/no/off 等）：恢复原始 logf 并清空 debugLogger，不再写文件；
//     注意：底层 debuglog.Normalize 按 v1 将原始空串视为启用 error，但正常经
//     config.Load 归一化不会传入空串。
//   - 启用：以首次保存的 baseLogf 为基底包一层，把日志按新级别（error/all）
//     写入 cfdata-debug.log，同时保留原始输出（默认 stderr）；
//   - error↔all 切换立即生效；每次启用都从 baseLogf 重新包装，不会重复叠加。
//
// 并发约束：状态切换由 debugMu 串行化；调用方（启动/菜单路径）应单线程顺序调用，
// 与既有直接读写 a.logf 的用法保持一致，避免与执行中的日志回调并发替换字段。
func (a *app) enableDebug(setting string) {
	a.debugMu.Lock()
	defer a.debugMu.Unlock()
	if !a.debugBaseSaved {
		a.baseLogf = a.logf
		a.debugBaseSaved = true
	}
	logger := debuglog.New(setting, "")
	if !logger.Active() {
		a.debugLogger = nil
		a.logf = a.baseLogf
		return
	}
	a.debugLogger = logger
	base := a.baseLogf
	a.logf = func(format string, args ...any) {
		logger.LogText("cli", fmt.Sprintf(format, args...))
		if base != nil {
			base(format, args...)
		}
	}
}
