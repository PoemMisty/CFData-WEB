package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/proxycheck"
)

// proxyCountryTimeout 是一次地区/代理检测的整体超时，与 v1 的 7s 一致。
//
// 该超时覆盖最多 3 次 Cloudflare trace 请求；到时即取消剩余重试并按检测失败处理。
const proxyCountryTimeout = 7 * time.Second

// ensureProxyCountry 在会执行任务/网络操作前检测网络地区标签并按需确认。
//
// 行为对齐 v1：
//   - cfg.Runtime.SkipGeo 为 true 时打印跳过提示并直接放行；
//   - 否则经管理面代理（cfg.Network.Proxy）构造 7s 超时客户端，调用 Cloudflare
//     trace 检测；标签属于 {CN, XX, T1} 时静默放行；
//   - 命中告警或检测失败时打印警告并读取 y/n，仅显式 y 放行；
//   - 取消时返回“已取消：当前网络环境标签为 ...”错误，由 main 以非零码退出。
//
// 检测失败原因已由 proxycheck 脱敏，不在此拼接底层错误，避免凭据进入文案。
func (a *app) ensureProxyCountry(ctx context.Context, cfg config.File) error {
	if cfg.Runtime.SkipGeo {
		a.printf("[proxy-check] 已通过 --skip-geo 跳过地区/代理环境验证\n")
		return nil
	}
	client := a.deps.newHTTPClient(cfg, proxyCountryTimeout, a.logf)
	defer client.CloseIdleConnections()
	reqCtx, cancel := context.WithTimeout(ctx, proxyCountryTimeout)
	defer cancel()
	det := a.deps.detectProxyCountry(reqCtx, client, proxycheck.UserAgent(a.version))
	if det.OK && !proxycheck.ShouldWarnProxyCountry(det.Country) {
		return nil
	}
	if !a.confirmCLIProxyCountry(det.Country, det.OK) {
		return fmt.Errorf("已取消：当前网络环境标签为 %s", displayProxyCountry(det.Country))
	}
	return nil
}

// displayProxyCountry 返回用于展示的网络标签，空值统一显示“未知”。
func displayProxyCountry(country string) string {
	if c := strings.TrimSpace(country); c != "" {
		return c
	}
	return "未知"
}

// confirmCLIProxyCountry 打印 v1 风格代理警告并读取用户确认。
//
// 返回 true 仅当用户输入 y/Y；空输入、n、EOF 或读取错误均返回 false（默认 n）。
// 非 TTY（含 stdin 为 /dev/null 的 cron 等环境）按 v1 语义处理：先打印“无法交互
// 确认，已中止”提示，再直接返回 false（取消），不尝试读取输入；交互 TTY 下管道/
// 重定向提供的 y 仍可放行。读取阻塞不单独响应 ctx 取消，与 v1 行为一致。
func (a *app) confirmCLIProxyCountry(country string, ok bool) bool {
	a.printf("🚨 代理检测警告\n")
	a.printf("读取到的网络标签：%s\n", displayProxyCountry(country))
	if ok {
		a.printf("检测到您当前很可能处于代理/VPN环境中！\n")
	} else {
		a.printf("地区验证失败，无法确认当前是否处于代理/VPN环境中！\n")
	}
	a.printf("\n")
	a.printf("在代理状态下进行的IP优选测试结果将不准确，可能导致：\n")
	a.printf("- 延迟数据失真，无法反映真实网络状况\n")
	a.printf("- 优选出的IP在直连环境下表现不佳\n")
	a.printf("- 测试结果对实际使用场景参考价值有限\n")
	a.printf("\n")
	a.printf("建议操作：请关闭所有代理软件（VPN、科学上网工具等），确保处于直连网络环境后重新开始。\n")
	// 非交互环境无法确认：按 v1“无输入=取消”语义中止，并给出运维提示。
	if a.isTerminal != nil && !a.isTerminal() {
		a.printf("非交互环境无法确认代理警告，已中止本次任务（定时任务请查看日志或使用 --skip-geo）\n")
		return false
	}
	a.printf("是否强制继续？输入 y 继续，n 取消退出（默认 n）：")
	reader := a.input()
	line, _ := reader.ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "y")
}
