package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// NSB 输入解析使用的正则。均为只读的包级编译结果，不在运行期修改。
var (
	// urlCandidateRegex 匹配 http/https/ws/wss URL。
	nsbURLRegex = regexp.MustCompile(`(?i)\b(?:https?|ws|wss)://[^\s|，,]+`)
	// nsbBracketIPv6PortRegex 匹配 "[IPv6]:port"（含全角冒号/井号/中文逗号）。
	nsbBracketIPv6PortRegex = regexp.MustCompile(`\[([0-9A-Fa-f:.]+)\]\s*[:#＃，,]\s*(\d{1,5})`)
	// nsbHostPortSeparatorRegex 匹配 "host:port" 或 "host，port" 等分隔形式。
	nsbHostPortSeparatorRegex = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9.:-])((?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\.?\s*[:：#＃，,]\s*(\d{1,5})`)
	// nsbHostPortWhitespaceRegex 匹配 "host port" 形式。
	nsbHostPortWhitespaceRegex = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9.:-])((?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\.?\s+(\d{1,5})(?:\s|$)`)
	// nsbBareIPv4OrDomainRegex 匹配裸 IPv4 或域名。
	nsbBareIPv4OrDomainRegex = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9.:-])((?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\.?(?:\s|$|[|，,。；;、])`)
	// nsbBareIPv6LineRegex 匹配裸 IPv6。
	nsbBareIPv6LineRegex = regexp.MustCompile(`(?i)([0-9a-f]{1,4}:[0-9a-f:.]+)`)
)

// Endpoint 是 NSB 解析后的目标；OriginalInput 保留原始 host（域名或 IP）。
type Endpoint struct {
	// Host 是规范化后的域名或 IP 字面量。
	Host string
	// Port 是目标端口，取值 1..65535。
	Port int
	// OriginalInput 是解析前的原始 host（已做基本归一化，用于回显/导出）。
	OriginalInput string
}

// nsbEndpoint 是解析过程中的内部端点，pos 用于按出现位置排序。
type nsbEndpoint struct {
	host string
	port int
	pos  int
}

// ParseNSBInputs 解析 NSB 输入文本，返回去重后的端点。
//
// 忠实移植 legacy：先按 CSV 文档（表头识别 host/port）解析，再逐行尝试
// CSV 字段、URL、方括号 IPv6:port、host:port、空格分隔、裸 IPv6、裸 IPv4/域名
// 等格式；host 归一化后按 isValidNSBHost 校验，端口走 1..65535 校验，最后按
// "host port" 去重（保序）。fallbackPort 必须为 1..65535，否则返回错误。
func ParseNSBInputs(content []byte, fallbackPort int) ([]Endpoint, error) {
	if fallbackPort < 1 || fallbackPort > 65535 {
		return nil, fmt.Errorf("scan: NSB fallbackPort 非法: %d", fallbackPort)
	}
	text := string(content)
	var (
		endpoints []nsbEndpoint
		seen      = make(map[string]struct{})
	)
	add := func(ep nsbEndpoint) {
		ep.host = normalizeNSBHost(ep.host)
		if !isValidNSBHost(ep.host) || !isValidPort(ep.port) {
			return
		}
		key := fmt.Sprintf("%s %d", ep.host, ep.port)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		endpoints = append(endpoints, ep)
	}
	for _, ep := range parseNSBCSVDocument(text, fallbackPort) {
		add(ep)
	}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		for _, ep := range parseNSBLine(scanner.Text(), fallbackPort) {
			add(ep)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan: 解析 NSB 输入失败: %w", err)
	}
	out := make([]Endpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		out = append(out, Endpoint{Host: ep.host, Port: ep.port, OriginalInput: ep.host})
	}
	return out, nil
}

// ResolveEndpoints 把域名端点展开为 IP 端点（IP 字面量原样保留）。
//
// 每个 host 至多保留 maxIPs 个 IP（<=0 不限制）；解析失败的 host 跳过且不返回
// 错误；ctx 取消时返回 nil 与 ctx.Err()。OriginalInput 原样携带；不跨端点去重
// （与 legacy 一致）。IP 文本会经 netip 规范化。该函数不带进度回调，供 WS 等
// 不需要逐端点进度的调用方使用；需要进度时改用 ResolveEndpointsWithProgress。
func ResolveEndpoints(ctx context.Context, d *netx.Dialer, eps []Endpoint, maxIPs int) ([]Endpoint, error) {
	return ResolveEndpointsWithProgress(ctx, d, eps, maxIPs, nil)
}

// ResolveEndpointsWithProgress 在 ResolveEndpoints 基础上按端点上报处理进度。
//
// 语义与 ResolveEndpoints 完全一致，仅额外通过 onProgress 报告进度：
//   - total 固定为输入端点数量；IP 字面量端点与解析失败的域名端点同样计入 done，
//     因此正常完成时 done 最终等于 total（解析失败不改变返回值语义，仅跳过该 host）；
//   - onProgress 在解析同一 goroutine 内按端点顺序同步调用（非并发），回调实现应
//     保持短小、避免阻塞；传 nil 表示不报告进度；
//   - ctx 取消时立即返回 nil 与 ctx.Err()，此前已上报的 done 不回退。
//
// 每个 host 至多保留 maxIPs 个 IP（<=0 不限制），失败 host 跳过、OriginalInput 原样
// 携带、不跨端点去重，均与 ResolveEndpoints 保持一致。
func ResolveEndpointsWithProgress(ctx context.Context, d *netx.Dialer, eps []Endpoint, maxIPs int, onProgress func(done, total int)) ([]Endpoint, error) {
	return resolveEndpointsWithProgress(ctx, eps, maxIPs, func(ctx context.Context, host string, max int) ([]string, error) {
		return netx.ResolveHost(ctx, d, host, max)
	}, onProgress)
}

// resolveEndpoints 是 ResolveEndpoints 的可注入实现，便于不依赖外网的确定性测试。
//
// resolve 负责把域名解析为 IP 列表，并按 maxIPs 自行截断（<=0 不限制）；IP 字面量
// 不会调用 resolve。解析失败的 host 跳过且不返回错误；仅 ctx 取消时返回 nil 与
// ctx.Err()。OriginalInput 原样携带；不跨端点去重；IP 文本经 netip 规范化。
func resolveEndpoints(ctx context.Context, eps []Endpoint, maxIPs int, resolve func(ctx context.Context, host string, max int) ([]string, error)) ([]Endpoint, error) {
	return resolveEndpointsWithProgress(ctx, eps, maxIPs, resolve, nil)
}

// resolveEndpointsWithProgress 是带进度回调的实际实现。
//
// 每处理完一个输入端点（无论字面量、解析成功还是失败跳过）都调用一次 onProgress，
// 保证正常完成时 done 递增至 total；ctx 取消在解析前后都检查，取消后不再上报并
// 返回 nil 与 ctx.Err()（解析成功路径在回调前也会复查一次，避免取消后仍上报或
// 在最后一个端点取消时误返回成功）。
func resolveEndpointsWithProgress(ctx context.Context, eps []Endpoint, maxIPs int, resolve func(ctx context.Context, host string, max int) ([]string, error), onProgress func(done, total int)) ([]Endpoint, error) {
	total := len(eps)
	out := make([]Endpoint, 0, total)
	for i, ep := range eps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if addr, err := netip.ParseAddr(ep.Host); err == nil {
			out = append(out, Endpoint{Host: addr.String(), Port: ep.Port, OriginalInput: ep.OriginalInput})
		} else if ips, err := resolve(ctx, ep.Host, maxIPs); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			// 解析失败的 host 跳过，但仍计入 done（见函数注释）。
		} else {
			for _, ip := range ips {
				addr, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				out = append(out, Endpoint{Host: addr.String(), Port: ep.Port, OriginalInput: ep.OriginalInput})
			}
		}
		// 解析成功路径可能在上面的 resolve 内被取消：回调前复查，取消则不回调。
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if onProgress != nil {
			onProgress(i+1, total)
		}
	}
	return out, nil
}

// parseNSBCSVDocument 解析带表头的 CSV 文档；表头必须含 host 列。
func parseNSBCSVDocument(content string, fallbackPort int) []nsbEndpoint {
	reader := csv.NewReader(strings.NewReader(content))
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil || len(records) < 2 {
		return nil
	}
	hostIdx, portIdx := findNSBCSVColumns(records[0])
	if hostIdx < 0 {
		return nil
	}
	var endpoints []nsbEndpoint
	for _, record := range records[1:] {
		if hostIdx >= len(record) {
			continue
		}
		port := fallbackPort
		if portIdx >= 0 && portIdx < len(record) {
			if parsedPort, ok := parsePort(record[portIdx]); ok {
				port = parsedPort
			}
		}
		endpoints = append(endpoints, nsbEndpoint{host: record[hostIdx], port: port})
	}
	return endpoints
}

// findNSBCSVColumns 返回表头中 host/port 列下标，未找到为 -1。
func findNSBCSVColumns(header []string) (int, int) {
	hostIdx, portIdx := -1, -1
	for i, name := range header {
		normalized := normalizeNSBCSVHeader(name)
		if hostIdx < 0 && isNSBHostHeader(normalized) {
			hostIdx = i
		}
		if portIdx < 0 && isNSBPortHeader(normalized) {
			portIdx = i
		}
	}
	return hostIdx, portIdx
}

// normalizeNSBCSVHeader 归一化表头：去 BOM/空白与常见分隔符。
func normalizeNSBCSVHeader(name string) string {
	name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff")))
	replacer := strings.NewReplacer(" ", "", "_", "", "-", "", ".", "", "：", "", ":", "")
	return replacer.Replace(name)
}

// isNSBHostHeader 判断表头是否为 host 列（中英文）。
func isNSBHostHeader(name string) bool {
	switch name {
	case "ip", "ip地址", "host", "hostname", "domain", "address", "addr", "server", "endpoint", "target", "目标", "地址", "域名", "主机", "服务器", "节点":
		return true
	default:
		return false
	}
}

// isNSBPortHeader 判断表头是否为 port 列（中英文）。
func isNSBPortHeader(name string) bool {
	switch name {
	case "port", "端口", "端口号", "serverport", "targetport":
		return true
	default:
		return false
	}
}

// parseNSBLine 解析单行，按 legacy 顺序尝试多种格式并保序返回。
//
// 先统一 Unicode 空白（含全角空格 U+3000、Tab 等）为 ASCII 空格再解析：
// "1.1.1.1　443" 这类全角空格分隔正是通过该归一化命中的，否则会被当成单个
// 无法解析的 token 丢弃。仅处理行内空白，注释/换行清理由上层负责。
func parseNSBLine(line string, fallbackPort int) []nsbEndpoint {
	line = strings.TrimSpace(normalizeNSBWhitespace(strings.TrimPrefix(line, "\ufeff")))
	if line == "" {
		return nil
	}
	var endpoints []nsbEndpoint
	if ep, ok := parseNSBFieldsAsCSV(line, fallbackPort); ok {
		endpoints = append(endpoints, ep)
	}
	endpoints = append(endpoints, parseNSBURLs(line, fallbackPort)...)
	endpoints = append(endpoints, parseNSBRegexAll(line, nsbBracketIPv6PortRegex, 1, 2, 0)...)
	endpoints = append(endpoints, parseNSBRegexAll(line, nsbHostPortSeparatorRegex, 2, 3, 0)...)
	endpoints = append(endpoints, parseNSBRegexAll(line, nsbHostPortWhitespaceRegex, 2, 3, 0)...)
	if len(endpoints) > 0 {
		sortNSBEndpointsByPosition(endpoints)
		return endpoints
	}
	endpoints = append(endpoints, parseBareIPv6WithPort(line)...)
	if len(endpoints) > 0 {
		sortNSBEndpointsByPosition(endpoints)
		return endpoints
	}
	if ep, ok := parseBareIPv6(line, fallbackPort); ok {
		return []nsbEndpoint{ep}
	}
	endpoints = append(endpoints, parseNSBRegexAll(line, nsbBareIPv4OrDomainRegex, 2, 0, fallbackPort)...)
	if len(endpoints) > 0 {
		sortNSBEndpointsByPosition(endpoints)
		return endpoints
	}
	return nil
}

// sortNSBEndpointsByPosition 按出现位置稳定排序。
func sortNSBEndpointsByPosition(endpoints []nsbEndpoint) {
	sort.SliceStable(endpoints, func(i, j int) bool {
		return endpoints[i].pos < endpoints[j].pos
	})
}

// parseNSBFieldsAsCSV 把单行当作 CSV 字段解析出 host 与 port。
func parseNSBFieldsAsCSV(line string, fallbackPort int) (nsbEndpoint, bool) {
	reader := csv.NewReader(strings.NewReader(line))
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1
	fields, err := reader.Read()
	if err != nil || len(fields) < 2 {
		return nsbEndpoint{}, false
	}
	var host string
	port := 0
	for _, field := range fields {
		field = cleanNSBToken(field)
		if host == "" && isValidNSBHost(normalizeNSBHost(field)) {
			host = field
			continue
		}
		if port == 0 {
			if p, ok := parsePort(field); ok {
				port = p
			}
		}
	}
	if host == "" {
		return nsbEndpoint{}, false
	}
	if port == 0 {
		port = fallbackPort
	}
	return nsbEndpoint{host: host, port: port}, true
}

// parseNSBURLs 解析行内所有 http/https/ws/wss URL。
func parseNSBURLs(line string, fallbackPort int) []nsbEndpoint {
	matches := nsbURLRegex.FindAllString(line, -1)
	endpoints := make([]nsbEndpoint, 0, len(matches))
	for _, match := range matches {
		parsed, err := url.Parse(match)
		if err != nil {
			continue
		}
		host := parsed.Hostname()
		port := fallbackPort
		if parsed.Port() != "" {
			parsedPort, ok := parsePort(parsed.Port())
			if !ok {
				continue
			}
			port = parsedPort
		}
		endpoints = append(endpoints, nsbEndpoint{host: host, port: port, pos: strings.Index(line, match)})
	}
	return endpoints
}

// parseNSBRegexAll 用正则匹配并解析所有端点。
func parseNSBRegexAll(line string, re *regexp.Regexp, hostIdx, portIdx, defaultPort int) []nsbEndpoint {
	matches := re.FindAllStringSubmatchIndex(line, -1)
	endpoints := make([]nsbEndpoint, 0, len(matches))
	for _, match := range matches {
		if len(match) <= hostIdx*2+1 {
			continue
		}
		if ep, ok := parseNSBRegexMatch(line, match, hostIdx, portIdx, defaultPort); ok {
			endpoints = append(endpoints, ep)
		}
	}
	return endpoints
}

// parseNSBRegexMatch 从单个正则匹配中提取 host/port。
func parseNSBRegexMatch(line string, match []int, hostIdx, portIdx, defaultPort int) (nsbEndpoint, bool) {
	port := defaultPort
	if portIdx > 0 {
		if len(match) <= portIdx*2+1 || match[portIdx*2] < 0 {
			return nsbEndpoint{}, false
		}
		portEnd := match[portIdx*2+1]
		// 端口紧随数字或点号（如 "out.asources.com,211.72.203.65" 中把首个
		// 八位组 211 误当端口）不是合法 host:port，直接丢弃该匹配。
		if portEnd < len(line) && (line[portEnd] == '.' || (line[portEnd] >= '0' && line[portEnd] <= '9')) {
			return nsbEndpoint{}, false
		}
		parsedPort, ok := parsePort(line[match[portIdx*2]:portEnd])
		if !ok {
			return nsbEndpoint{}, false
		}
		port = parsedPort
	}
	if port == 0 {
		port = defaultPort
	}
	return nsbEndpoint{host: line[match[hostIdx*2]:match[hostIdx*2+1]], port: port, pos: match[0]}, true
}

// parseBareIPv6 解析整行为裸 IPv6（可用 # 注释）。
func parseBareIPv6(line string, fallbackPort int) (nsbEndpoint, bool) {
	line = strings.TrimSpace(strings.SplitN(strings.ReplaceAll(line, "＃", "#"), "#", 2)[0])
	match := nsbBareIPv6LineRegex.FindStringSubmatch(line)
	if len(match) < 2 {
		return nsbEndpoint{}, false
	}
	host := cleanNSBToken(match[1])
	if _, err := netip.ParseAddr(host); err != nil || !strings.Contains(host, ":") {
		return nsbEndpoint{}, false
	}
	return nsbEndpoint{host: host, port: fallbackPort}, true
}

// parseBareIPv6WithPort 解析 "IPv6 port" 形式。
func parseBareIPv6WithPort(line string) []nsbEndpoint {
	fields := strings.FieldsFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '，' || r == '#' || r == '＃' || r == '|' || r == ';' || r == '；'
	})
	var endpoints []nsbEndpoint
	for i := 0; i+1 < len(fields); i++ {
		host := cleanNSBToken(fields[i])
		if _, err := netip.ParseAddr(host); err != nil || !strings.Contains(host, ":") {
			continue
		}
		port, ok := parsePort(fields[i+1])
		if !ok {
			continue
		}
		endpoints = append(endpoints, nsbEndpoint{host: host, port: port, pos: strings.Index(line, fields[i])})
	}
	return endpoints
}

// normalizeNSBHost 归一化 host：去引号/括号/空白，方括号 IPv6 去括号。
//
// IP 字面量经 netip 规范化为标准文本（IPv6 压缩、大小写统一）；域名统一小写并
// 去掉末尾的点。这样跨来源去重不会因大小写或尾点差异漏合并。
func normalizeNSBHost(host string) string {
	host = cleanNSBToken(host)
	if strings.HasPrefix(host, "[") && strings.Contains(host, "]") {
		host = strings.TrimPrefix(strings.SplitN(host, "]", 2)[0], "[")
	}
	host = strings.TrimSpace(strings.Trim(host, "'\"`<>()[]{}"))
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// normalizeNSBWhitespace 把任意 Unicode 空白（U+3000 全角空格、Tab、NBSP 等）
// 统一为 ASCII 空格，使 "host　port" 能被空格分隔规则正确识别。
//
// 使用 unicode.IsSpace 覆盖全角空格；不处理换行/注释语义，调用方按行处理。
func normalizeNSBWhitespace(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, value)
}

// cleanNSBToken 去 BOM、首尾空白与包装符号。
func cleanNSBToken(value string) string {
	value = strings.TrimSpace(strings.TrimPrefix(value, "\ufeff"))
	value = strings.Trim(value, "'\"`<>()[]{}")
	return strings.TrimSpace(value)
}

// isValidNSBHost 校验 host 为合法 IP 或域名。
func isValidNSBHost(host string) bool {
	host = normalizeNSBHost(host)
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsValid()
	}
	if looksLikeIPv4Literal(host) {
		return false
	}
	return isValidDomain(host)
}

// looksLikeIPv4Literal 判断是否形似四段数字 IPv4（用于拒绝非法 IPv4）。
func looksLikeIPv4Literal(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// isValidDomain 按 legacy 规则校验域名。
func isValidDomain(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) < 4 || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	if strings.Trim(host, "0123456789.") == "" {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// parsePort 解析端口并校验 1..65535。
func parsePort(value string) (int, bool) {
	value = cleanNSBToken(value)
	port, err := strconv.Atoi(value)
	if err != nil || !isValidPort(port) {
		return 0, false
	}
	return port, true
}

// isValidPort 判断端口是否在 1..65535。
func isValidPort(port int) bool {
	return port > 0 && port <= 65535
}
