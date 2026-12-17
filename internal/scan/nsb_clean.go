package scan

import (
	"net/netip"
	"strings"
)

// CleanNSBText 清洗非标纯文本输入，供 ws 与 CLI 共用。
//
// 规则：去除 UTF-8 BOM，把 CRLF/CR 统一为 LF；剔除行首 `#`/`＃` 注释行（整行丢弃，
// 避免把 “# 1.1.1.1” 里的 IP 误当目标），以及整行（trim 后）为合法 CIDR 的行。
// 空行与行内 `#`/`＃` 保留原样，交由 scan.ParseNSBInputs 处理（它自身会跳过空行，
// 行内 `#` 仍是 host#port 分隔符）。
//
// 返回值 skipped 仅统计被剔除的纯 CIDR 行数，不含注释行与空行。调用方可将该计数
// 计入“跳过无效内容”统计。本函数只读入参、无副作用，可安全并发调用。
func CleanNSBText(content []byte) (text string, skipped int) {
	normalized := normalizeNSBCleanText(content)
	if normalized == "" {
		return "", 0
	}
	lines := strings.Split(normalized, "\n")
	kept := make([]string, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if line != "" && isNSBCleanCommentLine(line) {
			continue
		}
		if line != "" && isNSBCleanCIDR(line) {
			skipped++
			continue
		}
		kept = append(kept, raw)
	}
	return strings.Join(kept, "\n"), skipped
}

// normalizeNSBCleanText 去除 UTF-8 BOM 并把 CRLF/CR 统一为 LF。
func normalizeNSBCleanText(content []byte) string {
	text := strings.TrimPrefix(string(content), "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.ReplaceAll(text, "\r", "\n")
}

// isNSBCleanCommentLine 判断 trim 后的行是否为注释行。
//
// 兼容 ASCII `#` 与全角 `＃` 行首注释；仅行首才算注释，行内符号仍是 host#port
// 分隔符。
func isNSBCleanCommentLine(line string) bool {
	return strings.HasPrefix(line, "#") || strings.HasPrefix(line, "＃")
}

// isNSBCleanCIDR 判断整行是否为 CIDR 网段。
//
// 非标扫描暂不支持 CIDR；显式识别后剔除，避免 IPv6 CIDR 被裸 IPv6 规则误读。
func isNSBCleanCIDR(line string) bool {
	_, err := netip.ParsePrefix(strings.TrimSpace(line))
	return err == nil
}
