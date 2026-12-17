package ws

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// NSB 输入加载约束。
const (
	// nsbInputMaxBytes 是单个网络 URL、服务端文件内容或内联混合文本的最大字节数。
	//
	// 与 config.NSBMixedMaxBytes 共用同一常量，保证 nsb/start 的内联覆盖与
	// config/save 持久化两条路径的上限一致。服务端文件/URL 读取属于本地信任
	// 模型：读取方默认运行在受控主机上，但仍以大小上限防止异常输入把内存打满。
	// 超限直接返回错误，不做截断解析。
	nsbInputMaxBytes = config.NSBMixedMaxBytes
	// nsbInputTimeout 是加载 NSB 输入（下载 URL、解析域名）的整体超时。
	nsbInputTimeout = 30 * time.Second
)

// loadNSBEndpoints 汇总 NSB 三种输入来源并去重保序。
//
// 加载顺序固定为：cfg.NSB.Mixed 逐行 → cfg.NSB.File → cfg.NSB.SourceURL。每段
// 文本经清洗与 scan.ParseNSBInputs 解析，最后按 host+"\x00"+port 去重并保留首次
// 出现，因此混合输入的手动文本始终排在选中文件内容之前。
//
// 该函数不接收日志回调，供不关心跳过统计的调用方使用；处理器应调用
// loadNSBEndpointsWithLog 以记录被跳过的无效行汇总。
func loadNSBEndpoints(
	ctx context.Context,
	cfg config.File,
	fetch func(context.Context, string) ([]byte, error),
	readFile func(string) ([]byte, error),
) ([]scan.Endpoint, error) {
	return loadNSBEndpointsWithLog(ctx, cfg, fetch, readFile, nil)
}

// loadNSBEndpointsWithLog 是 loadNSBEndpoints 的带日志实现。
//
// Mixed 逐行分类顺序不可乱：先 file://（服务端文件，只允许空主机或 localhost），
// 再 http/https/ws/wss URL（下载），再服务端路径（绝对路径、~/、./、../、Windows
// 盘符、UNC），再排除 CIDR，最后整行交给 scan.ParseNSBInputs。文件/URL 内容与
// 混合文本都会去 BOM、统一 CRLF/CR 为 LF；仅行首 # 视为注释，行内 # 保留给
// host#port。无法解析出端点的行静默跳过并计数，skipped>0 时经 logf 记一条汇总。
//
// 任一显式 URL/文件读取失败、超限或解析失败都返回带上下文的错误，由调用方记
// 日志且不启动任务。fetch/readFile 为可注入 seam，nil 时使用默认实现。
//
// 并发：本函数只读取入参并调用注入函数，不修改共享状态，可安全并发调用；ctx 取消
// 会在逐行处理前返回对应错误。
func loadNSBEndpointsWithLog(
	ctx context.Context,
	cfg config.File,
	fetch func(context.Context, string) ([]byte, error),
	readFile func(string) ([]byte, error),
	logf func(string, ...any),
) ([]scan.Endpoint, error) {
	if fetch == nil {
		fetch = func(ctx context.Context, rawURL string) ([]byte, error) {
			return defaultNSBFetch(ctx, rawURL)
		}
	}
	if readFile == nil {
		readFile = defaultNSBReadFile
	}
	fallback := nsbFallbackPort(cfg.NSB)
	out := make([]scan.Endpoint, 0)
	seen := make(map[string]struct{})
	add := func(endpoints []scan.Endpoint) {
		for _, ep := range endpoints {
			key := ep.Host + "\x00" + fmt.Sprint(ep.Port)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, ep)
		}
	}

	skipped := 0
	mixedSkipped, err := loadNSBMixed(ctx, cfg.NSB.Mixed, fallback, fetch, readFile, add)
	if err != nil {
		return nil, err
	}
	skipped += mixedSkipped
	if path := strings.TrimSpace(cfg.NSB.File); path != "" {
		endpoints, count, err := loadNSBContent(ctx, "文件", path, fallback, func() ([]byte, error) {
			return readFile(path)
		})
		if err != nil {
			return nil, err
		}
		skipped += count
		add(endpoints)
	}
	if rawURL := strings.TrimSpace(cfg.NSB.SourceURL); rawURL != "" {
		endpoints, count, err := loadNSBContent(ctx, "URL", rawURL, fallback, func() ([]byte, error) {
			return fetch(ctx, rawURL)
		})
		if err != nil {
			return nil, err
		}
		skipped += count
		add(endpoints)
	}
	if skipped > 0 && logf != nil {
		logf("WS 非标输入已跳过 %d 条无效内容（注释/空行/CIDR/非法行）", skipped)
	}
	return out, nil
}

// loadNSBMixed 逐行解析混合输入并把端点交给 add，返回被跳过的无效行数。
//
// 每行按固定顺序分类；读取失败立即返回带来源的错误。普通端点行直接交给
// scan.ParseNSBInputs；CIDR 明确不支持，按无效行跳过而不误判为路径。
func loadNSBMixed(
	ctx context.Context,
	text string,
	fallback int,
	fetch func(context.Context, string) ([]byte, error),
	readFile func(string) ([]byte, error),
	add func([]scan.Endpoint),
) (int, error) {
	// 内联混合文本也可能绕过 config.Validate（如直接构造配置调用），这里
	// 做一次防御性上限校验，超限返回带来源错误而非截断解析。
	if len(text) > nsbInputMaxBytes {
		return 0, fmt.Errorf("解析 NSB 混合输入失败: 超过 %d 字节上限", nsbInputMaxBytes)
	}
	skipped := 0
	for _, raw := range strings.Split(normalizeNSBText([]byte(text)), "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if line == "" || isNSBCommentLine(line) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return skipped, err
		}
		var (
			endpoints []scan.Endpoint
			count     int
			err       error
		)
		switch {
		case isNSBFileURLLine(line):
			path, parseErr := parseNSBFileURL(line)
			if parseErr != nil {
				return skipped, parseErr
			}
			endpoints, count, err = loadNSBContent(ctx, "文件", path, fallback, func() ([]byte, error) {
				return readFile(path)
			})
		case isNSBURLLine(line):
			endpoint, download, ok := parseNSBURLLine(line)
			if !ok {
				// 首列为 URL 的多列 CSV/混合行会让 url.Parse 把整行误当主机；
				// 校验失败时回退到 scan.ParseNSBInputs 提取行内合法 host:port。
				// 仍无端点则按无效行跳过，避免单行格式异常中断整次 NSB 启动。
				endpoints, err = scan.ParseNSBInputs([]byte(line), fallback)
				if err != nil || len(endpoints) == 0 {
					skipped++
					continue
				}
			} else if download {
				endpoints, count, err = loadNSBContent(ctx, "URL", line, fallback, func() ([]byte, error) {
					return fetch(ctx, line)
				})
			} else {
				endpoints = []scan.Endpoint{endpoint}
			}
		case looksLikeNSBFilePath(line):
			path := normalizeNSBFilePath(line)
			endpoints, count, err = loadNSBContent(ctx, "文件", path, fallback, func() ([]byte, error) {
				return readFile(path)
			})
		case looksLikeNSBCIDR(line):
			skipped++
			continue
		default:
			endpoints, err = scan.ParseNSBInputs([]byte(line), fallback)
			if err == nil && len(endpoints) == 0 {
				count = 1
			}
		}
		if err != nil {
			// 行内 URL 可能含 userinfo，错误文案统一脱敏后再返回。
			return skipped, fmt.Errorf("解析 NSB 混合输入行 %q 失败: %w", redactNSBUserinfo(line), err)
		}
		skipped += count
		add(endpoints)
	}
	return skipped, nil
}

// loadNSBContent 读取一段输入（URL 或文件）并清洗、解析为端点。
//
// stage 仅用于错误文案（"URL" 或 "文件"）。读取前检查 ctx，读取后统一检查
// nsbInputMaxBytes；随后去除 BOM、统一换行、剔除不支持的 CIDR 行并解析。
//
// 无效行计数口径：CIDR 行在清洗阶段逐行计数；其余非空、非注释行仅当整段内容
// 解析不出任何端点时逐行统计（每行单独交给 scan.ParseNSBInputs 判定），因此
// “整段全无效”的文件会得到精确行数，而含有效行的文件只统计 CIDR。URL 来源的
// 错误文案与底层错误文本都会剥离 userinfo，避免凭据进入进程日志。
func loadNSBContent(
	ctx context.Context,
	stage, source string,
	fallback int,
	read func() ([]byte, error),
) ([]scan.Endpoint, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	displaySource := redactNSBUserinfo(source)
	data, err := read()
	if err != nil {
		return nil, 0, fmt.Errorf("读取 NSB %s失败 %s: %w", stage, displaySource,
			&nsbRedactedError{msg: redactNSBUserinfo(err.Error()), err: err})
	}
	if len(data) > nsbInputMaxBytes {
		return nil, 0, fmt.Errorf("NSB %s超过 %d 字节上限: %s", stage, nsbInputMaxBytes, displaySource)
	}
	text, cidrSkipped := cleanNSBContent(data)
	endpoints, err := scan.ParseNSBInputs([]byte(text), fallback)
	if err != nil {
		return nil, 0, fmt.Errorf("解析 NSB %s失败 %s: %w", stage, displaySource,
			&nsbRedactedError{msg: redactNSBUserinfo(err.Error()), err: err})
	}
	invalid := 0
	if len(endpoints) == 0 {
		invalid = countNSBInvalidLines(text, fallback)
	}
	return endpoints, cidrSkipped + invalid, nil
}

// countNSBInvalidLines 逐行统计无法解析出端点的非空、非注释行数量。
//
// 仅在整段文本未解析出任何端点时调用，避免把 CSV 表头等结构行误计为无效行
// 而影响含有效行的文件统计。text 假定已剔除 CIDR 行。
func countNSBInvalidLines(text string, fallback int) int {
	count := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if line == "" || isNSBCommentLine(line) {
			continue
		}
		endpoints, err := scan.ParseNSBInputs([]byte(line), fallback)
		if err != nil || len(endpoints) == 0 {
			count++
		}
	}
	return count
}

// nsbRedactedError 包装错误并改写 Error() 文本，同时保留 Unwrap 以便 errors.Is。
type nsbRedactedError struct {
	// msg 是脱敏后的展示文本。
	msg string
	// err 是原始错误，供 errors.Is/As 使用。
	err error
}

// Error 返回脱敏文本。
func (e *nsbRedactedError) Error() string { return e.msg }

// Unwrap 返回原始错误。
func (e *nsbRedactedError) Unwrap() error { return e.err }

// redactNSBUserinfo 剥离文本中所有 URL 的 userinfo，只保留 scheme://host。
//
// 委托 netx.RedactURLUserinfo 统一实现，避免 ws 与 CLI 各自维护正则导致脱敏
// 行为漂移；对非 URL 文本无副作用。
func redactNSBUserinfo(text string) string {
	return netx.RedactURLUserinfo(text)
}

// normalizeNSBText 去除 UTF-8 BOM 并把 CRLF/CR 统一为 LF。
func normalizeNSBText(content []byte) string {
	text := strings.TrimPrefix(string(content), "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.ReplaceAll(text, "\r", "\n")
}

// isNSBCommentLine 判断 trim 后的行是否为注释行。
//
// 兼容 ASCII `#` 与全角 `＃` 行首注释。仅当字符位于行首时才算注释；行内
// `#`/`＃` 仍是 host#port 分隔符，不能被误当注释剥离。
func isNSBCommentLine(line string) bool {
	return strings.HasPrefix(line, "#") || strings.HasPrefix(line, "＃")
}

// cleanNSBContent 清洗文件/URL 内容：剔除行首注释行与纯 CIDR 行，返回清洗文本与
// 被剔除的 CIDR 行数。
//
// 委托 scan.CleanNSBText，保证 ws 与 CLI 的非标文本清洗规则完全一致。行首
// `#`/`＃` 注释整行丢弃，避免 scan.ParseNSBInputs 把 “# 1.1.1.1” 里的 IP 误当
// 目标；行内 `#`/`＃` 仍是 host#port 分隔符，不受影响。只剔除整行（trim 后）是
// 合法 CIDR 的行；空行保留原样交给 scan.ParseNSBInputs（它自身会跳过），避免破坏
// CSV 表头等结构化输入。注释行不计入无效行统计。
func cleanNSBContent(content []byte) (string, int) {
	return scan.CleanNSBText(content)
}

// nsbFallbackPort 计算输入缺省端口：0 时按 TLS 规则取 443/80，否则原值。
func nsbFallbackPort(cfg config.NSB) int {
	if cfg.FallbackPort != 0 {
		return cfg.FallbackPort
	}
	if cfg.TLS {
		return 443
	}
	return 80
}

// isNSBFileURLLine 判断一行是否为 file:// 服务端文件 URL。
func isNSBFileURLLine(line string) bool {
	return strings.HasPrefix(strings.ToLower(line), "file://")
}

// parseNSBFileURL 解析 file:// URL，仅允许空主机或 localhost。
//
// url.Parse 的 Path 已完成百分号解码；再用 filepath.FromSlash 适配平台分隔符。
// 非本机主机或缺少路径时返回错误，避免误读远程/歧义路径。
func parseNSBFileURL(line string) (string, error) {
	parsed, err := url.Parse(line)
	if err != nil {
		return "", fmt.Errorf("解析 file:// 路径失败 %q: %w", line, err)
	}
	if parsed.Host != "" && !strings.EqualFold(parsed.Host, "localhost") {
		return "", fmt.Errorf("file:// 仅支持空主机或 localhost: %q", line)
	}
	if parsed.Path == "" {
		return "", fmt.Errorf("file:// 缺少路径: %q", line)
	}
	return filepath.FromSlash(parsed.Path), nil
}

// isNSBURLLine 判断一行是否为 http/https/ws/wss URL。
func isNSBURLLine(line string) bool {
	lower := strings.ToLower(line)
	for _, prefix := range []string{"http://", "https://", "ws://", "wss://"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// parseNSBURLLine 解析 URL 行并区分“扫描目标”与“下载 IP 列表”。
//
// 返回值：
//   - endpoint：path 为空或仅 "/" 时的扫描目标；
//   - download：true 表示 path 非根，应按 URL 下载 IP 列表；
//   - ok：false 表示 URL 非法（空主机、非法端口、非法主机字符等），按无效行跳过。
//
// 端口取显式 u.Port()（1–65535），否则按 scheme 默认：https/wss→443，
// http/ws→80。查询串与锚点不参与根路径判断。
//
// 主机校验分两类：
//   - 根路径目标复用 buildNSBURLEndpoint/scan.ParseNSBInputs，要求完整域名或 IP
//     字面量（与 HEAD 及既有扫描目标语义一致，单标签主机仍被拒）；
//   - 非根路径下载源只要求合法且可解析的主机名（允许 localhost/myserver 等单标签
//     内网主机），但拒绝逗号、空白、控制字符及下划线等非法字符，避免把多列 CSV
//     或伪主机行误判为下载源；失败时上层回退 scan.ParseNSBInputs 提取行内端点。
//
// 注意：URL 的 scheme 只影响缺省端口，不逐条切换 TLS。NSB 扫描沿用全局
// cfg.NSB.TLS，结果的 tls 字段仍由全局开关经 VisitScheme 反映。
func parseNSBURLLine(line string) (scan.Endpoint, bool, bool) {
	parsed, err := url.Parse(line)
	if err != nil {
		return scan.Endpoint{}, false, false
	}
	host := parsed.Hostname()
	if host == "" {
		return scan.Endpoint{}, false, false
	}
	port, ok := nsbURLPort(parsed)
	if !ok {
		return scan.Endpoint{}, false, false
	}
	if parsed.Path != "" && parsed.Path != "/" {
		if !isValidNSBURLDownloadHost(host) {
			return scan.Endpoint{}, false, false
		}
		return scan.Endpoint{}, true, true
	}
	// 根路径目标保持严格主机校验（域名需含点或为合法 IP）；非法主机回退上层处理。
	endpoint, validHost := buildNSBURLEndpoint(host, port, line)
	if !validHost {
		return scan.Endpoint{}, false, false
	}
	return endpoint, false, true
}

// isValidNSBURLDownloadHost 校验下载源 URL 主机是否合法。
//
// 允许 IP 字面量（含非规范 IPv6 与带 zone ID 的 IPv6，经 netip 解析）与 DNS
// 主机名，主机名允许单标签（localhost、myserver 等内网名）；标签仅 ASCII 字母/
// 数字/连字符，长度 1..63，首尾不得为连字符，可带一个结尾点。非 IP 主机含逗号、
// 空白、控制字符、下划线、百分号或空标签均拒绝，防止 CSV 混合行/伪主机进入下载
// 分支。
func isValidNSBURLDownloadHost(host string) bool {
	if host == "" {
		return false
	}
	// 先按 IP 字面量解析：netip.ParseAddr 接受带 zone ID 的 IPv6（如
	// fe80::1%eth0，URL 中写作 %25eth0），随后域名规则再拒绝非 IP 主机中的 %。
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if strings.Contains(host, "%") {
		return false
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' {
				return false
			}
			if c == '-' && (i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	return true
}

// nsbURLPort 返回 URL 的显式端口或 scheme 默认端口；非法端口 ok=false。
func nsbURLPort(parsed *url.URL) (int, bool) {
	if raw := parsed.Port(); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return 0, false
		}
		return port, true
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https", "wss":
		return 443, true
	case "http", "ws":
		return 80, true
	default:
		return 0, false
	}
}

// buildNSBURLEndpoint 用 host:port 构造端点并复用 scan.ParseNSBInputs 做归一化校验。
//
// OriginalInput 改写为原始 URL 行，便于结果回显；host 为 IPv6 时由 net.JoinHostPort
// 自动加方括号。解析失败返回 ok=false。
func buildNSBURLEndpoint(host string, port int, line string) (scan.Endpoint, bool) {
	candidate := net.JoinHostPort(host, strconv.Itoa(port))
	endpoints, err := scan.ParseNSBInputs([]byte(candidate), port)
	if err != nil || len(endpoints) != 1 {
		return scan.Endpoint{}, false
	}
	endpoint := endpoints[0]
	// 只接受恰好解析出且 host 与 URL 主机一致的端点：含逗号/分隔符的伪主机
	// 会被 CSV/正则解析出别的端点，不能据此把整行误判为合法 URL。
	if endpoint.Host != normalizeNSBHostForCompare(host) {
		return scan.Endpoint{}, false
	}
	endpoint.OriginalInput = line
	return endpoint, true
}

// normalizeNSBHostForCompare 把 URL 主机归一化为与 scan 端点一致的比较形式。
//
// IP 字面量（含 IPv6 展开/前导零/大写形式）经 netip.ParseAddr 规范化成压缩
// 小写文本；域名统一小写并去尾点。这样合法非规范 IPv6 URL 不会被误判为非法。
func normalizeNSBHostForCompare(host string) string {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// looksLikeNSBFilePath 判断一行是否为服务端文件路径。
//
// 支持 Unix 绝对路径、~/、相对路径 ./ ../、Windows 盘符（C:\ 或 C:/）与 UNC
// （\\server\share）。这里只做形式判断，真正可读性由读取实现校验。
func looksLikeNSBFilePath(line string) bool {
	if strings.HasPrefix(line, "/") || line == "~" || strings.HasPrefix(line, "~/") {
		return true
	}
	if strings.HasPrefix(line, "./") || strings.HasPrefix(line, "../") || strings.HasPrefix(line, `\\`) {
		return true
	}
	return len(line) >= 3 && isASCIILetter(line[0]) && line[1] == ':' && (line[2] == '\\' || line[2] == '/')
}

// looksLikeNSBCIDR 判断整行是否为 CIDR 网段。
//
// v2 非标扫描暂不支持 CIDR；显式识别后跳过，避免 IPv6 CIDR 被裸 IPv6 规则误读。
func looksLikeNSBCIDR(line string) bool {
	_, err := netip.ParsePrefix(strings.TrimSpace(line))
	return err == nil
}

// normalizeNSBFilePath 展开 ~/ 主目录（file:// 已在 parseNSBFileURL 处理）。
func normalizeNSBFilePath(line string) string {
	if line == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return line
	}
	if strings.HasPrefix(line, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, line[2:])
		}
	}
	return line
}

// isASCIILetter 判断字节是否为 ASCII 字母（用于识别 Windows 盘符）。
func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// defaultNSBFetch 以带超时的 HTTP 客户端下载 URL，并限制响应体大小。
//
// 客户端只注入内嵌根证书池并使用配置 DNS（resolvers 首个非 nil 项，缺省内置
// 默认强制 DNS），保留标准库默认的连接池与环境代理行为。
func defaultNSBFetch(ctx context.Context, rawURL string, resolvers ...*netx.Resolver) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		// 错误文本可能回显含 userinfo 的 URL，统一脱敏后再返回。
		return nil, fmt.Errorf("构造下载请求失败: %s", redactNSBUserinfo(err.Error()))
	}
	client := &http.Client{
		Transport: netx.DefaultTransportWithRootCAs(resolvers...),
		Timeout:   nsbInputTimeout,
	}
	// 新建的 transport 在本次下载结束后关闭空闲连接，避免滞留到 IdleConnTimeout。
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		// 底层 http 错误通常形如 Get "https://user:pass@host": ...，必须剥离凭据。
		return nil, fmt.Errorf("下载失败 %s: %s", redactNSBUserinfo(rawURL), redactNSBUserinfo(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("下载失败: 非 2xx 状态码 %d", resp.StatusCode)
	}
	return readNSBLimited(resp.Body)
}

// defaultNSBReadFile 读取服务端普通文件，拒绝目录/FIFO 等非普通文件并限制大小。
//
// 先 os.Stat 判定普通文件作为快速失败；随后经 openRegularReadonlyFile（Unix 下带
// O_NONBLOCK）打开，避免 Stat→Open 之间路径被替换为 FIFO 时阻塞式 open 永久挂起。
// Open 后再 fstat 复核，缩小 Stat 与 Open 之间被替换的 TOCTOU 窗口；两次都要求
// Mode().IsRegular()。与结果 CSV/日志下载共用同一 seam。
func defaultNSBReadFile(path string) ([]byte, error) {
	path = runtimepath.Resolve(path)
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("不是普通文件: %s", path)
	}
	file, err := openRegularReadonlyFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("不是普通文件: %s", path)
	}
	return readNSBLimited(file)
}

// readNSBLimited 读取最多 nsbInputMaxBytes 字节，多读 1 字节判超限。
func readNSBLimited(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, nsbInputMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取内容失败: %w", err)
	}
	if len(data) > nsbInputMaxBytes {
		return nil, fmt.Errorf("内容超过 %d 字节上限", nsbInputMaxBytes)
	}
	return data, nil
}
