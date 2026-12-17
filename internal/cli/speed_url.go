package cli

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// speedProbeTimeout 是单次测速地址可用性探测的整体超时。
//
// 与 v1 的 5s 一致；探测客户端由调用方按当前管理面代理构造。
const speedProbeTimeout = 5 * time.Second

// speedURLExtras 收集官方/非标分节中非 auto、非空的自定义测速地址。
//
// 这些地址仅用于可用性状态展示（标记未测），不参与自动选源；空值与 auto 忽略。
func speedURLExtras(cfg config.File) []string {
	var extras []string
	for _, raw := range []string{cfg.Official.Speed.URL, cfg.NSB.Speed.URL} {
		value := strings.TrimSpace(raw)
		if value == "" || speed.IsAutoURL(value) {
			continue
		}
		extras = append(extras, value)
	}
	return extras
}

// prepareSpeedURL 在测速阶段前探测内置源可用性并解析本次实际使用的地址。
//
// 显式地址（非 auto/非空）不探测、不打印摘要，去空白后原样返回；仅 auto/空值才
// 探测并按可用性自动选源（Cloudflare 优先，CF 已测不可用则回退内置备用源，未测
// 视为可用，两者都不可用回退 CF）。探测失败只标记为不可用，不中断任务。探测客户端
// 经管理面代理并按 5s 超时构造。自动选源时打印 v1 风格的 `测速地址可用性：...` 摘要。
func (a *app) prepareSpeedURL(ctx context.Context, cfg config.File, sp config.Speed) string {
	value := strings.TrimSpace(sp.URL)
	// 显式地址直接使用，避免无谓探测与摘要噪声。
	if value != "" && !speed.IsAutoURL(value) {
		return value
	}
	selector := speed.NewSelector(func() *http.Client {
		return a.deps.newHTTPClient(cfg, speedProbeTimeout, a.logf)
	})
	extras := speedURLExtras(cfg)
	selector.Prepare(ctx, extras)
	a.printf("测速地址可用性：%s\n", speedStatusSummary(selector.Status(extras)))
	return selector.Resolve(sp.URL, extras)
}

// speedStatusSummary 把可用性快照渲染为 v1 风格摘要。
//
// 每项格式为 `标签(地址)=可用/不可用/未测`，以 ` | ` 连接。
func speedStatusSummary(payload speed.StatusPayload) string {
	parts := make([]string, 0, len(payload.URLs))
	for _, entry := range payload.URLs {
		mark := "未测"
		if entry.Tested {
			if entry.Available {
				mark = "可用"
			} else {
				mark = "不可用"
			}
		}
		parts = append(parts, fmt.Sprintf("%s(%s)=%s", entry.Label, entry.URL, mark))
	}
	return strings.Join(parts, " | ")
}
