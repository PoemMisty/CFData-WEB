package cli

import (
	"github.com/PoemMisty/CFData-WEB/internal/banner"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// writeMainBanner 打印主菜单顶部的横幅、作者与版本信息。
//
// 与 Web 启动横幅共用 internal/banner 的 Unicode 块字标题与宽度判定：
// width<=0 表示终端宽度未知，按宽屏处理；width>=banner.Width() 时逐行打印块字
// 横幅；否则回退为单行标题 `CFData-WEB`，避免在窄终端折行破坏排版。
//
// 标题（块字每行或窄终端单行）默认使用绿色加粗 ANSI，作者与版本行保持默认色，
// 与 Web 启动横幅/V1 观感一致；当 bannerNoColor 判定禁用颜色时标题不输出 ANSI。
// 作者与版本均为短行，任何宽度下都输出，空行后紧接菜单项。
//
// 仅在主菜单调用；1 级/2 级菜单不打印横幅，避免重复刷屏。
func (s *menuState) writeMainBanner() {
	noColor := s.bannerNoColor()
	for _, line := range banner.Render(s.width) {
		if noColor {
			s.app.printf("%s\n", line)
			continue
		}
		s.app.printf("\x1b[1;32m%s\x1b[0m\n", line)
	}
	s.app.printf("作者：PoemMisty\n")
	s.app.printf("版本: %s\n\n", remote.FormatVersion(s.version))
}

// bannerNoColor 判定主菜单横幅是否应禁用 ANSI 颜色。
//
// 优先级与全局参数语义一致：显式 `--no-color`（含 `--no-color=false`）经
// flagVisitor 判定后覆盖配置；未显式传入时读取 cfgPath 当前配置的
// runtime.noColor。每次打印横幅前重新解析，因此菜单内保存配置后返回主菜单即可
// 反映最新值。配置加载失败时回退为「未禁用颜色」（显式 --no-color=true 已在
// 上面的显式分支优先返回），且本函数只读配置，不写盘、不触发调试日志重配等副作用。
func (s *menuState) bannerNoColor() bool {
	if s.fs != nil && s.g != nil && newFlagVisitor(s.fs).has("no-color") {
		return s.g.noColor
	}
	if s.app != nil && s.app.deps != nil && s.app.deps.loadConfig != nil {
		if cfg, err := s.app.deps.loadConfig(s.cfgPath); err == nil {
			return cfg.Runtime.NoColor
		}
	}
	return false
}
