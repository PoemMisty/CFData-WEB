package config

import "strings"

// SchemaVersion 是当前 v2 配置的结构版本号，写入顶层 "schema" 字段。
// 读取规则：
//   - 顶层没有 "schema" 键时，按 v1 自动迁移（写回前备份 `<path>.bak`）；
//   - "schema" 键存在且等于 2 时按 v2 直接解析；
//   - "schema" 键存在但不是整数 2（如 "2"、3、2.0、null）时明确报错，
//     不迁移、不改写、不生成 `.bak`。
const SchemaVersion = 2

// 运行模式常量，对应 v1 的 mode 字段。
const (
	// ModeOfficial 表示官方优选模式。
	ModeOfficial = "official"
	// ModeNSB 表示非标（NSB）优选模式。
	ModeNSB = "nsb"
)

// 默认内置常量。
const (
	// AutoSpeedURL 表示由后端自动选择内置测速源的特殊取值。
	AutoSpeedURL = "auto"
	// AutoRelinkHost 表示由后端解析为内置链路复验探针域名的特殊取值。
	//
	// 配置文件与前端“内置”预设均写入该代号，避免把探针域名原文固化进配置。
	AutoRelinkHost = "auto"
	// DefaultRelinkHost 是链路复验内置探针域名的实际值。
	//
	// 配置写 AutoRelinkHost、空串或旧字面内置域名时，后端解析为该域名；
	// 前端仅用于界面提示/展示，不将其写入默认配置。
	DefaultRelinkHost = "probe.609909.xyz"
	// DefaultDNS 是内置的默认 DNS 服务器列表。
	DefaultDNS = "223.5.5.5,8.8.8.8"
)

// ResolveRelinkHost 把配置中的探针域名解析为实际用于链路复验的域名。
//
// 解析规则（先去首尾空白，比较不区分大小写）：
//   - 空串、AutoRelinkHost 或字面内置域名 DefaultRelinkHost → DefaultRelinkHost；
//   - 其它值视为自定义域名，返回去空白后的原值。
//
// 因此旧配置里的字面内置域名与空串均兼容回退内置，自定义域名不受影响。
func ResolveRelinkHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" ||
		strings.EqualFold(trimmed, AutoRelinkHost) ||
		strings.EqualFold(trimmed, DefaultRelinkHost) {
		return DefaultRelinkHost
	}
	return trimmed
}

// normalizeRelinkHostForStorage 把探针域名归一化为配置中保存的代号或自定义原值。
//
// 空串、auto（大小写不敏感）与字面内置域名归一为 AutoRelinkHost；其它自定义域名
// 原样返回（不做 trim/改写），用于 v1 迁移等写回配置的场景。
func normalizeRelinkHostForStorage(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" ||
		strings.EqualFold(trimmed, AutoRelinkHost) ||
		strings.EqualFold(trimmed, DefaultRelinkHost) {
		return AutoRelinkHost
	}
	return raw
}

// File 是 v2 配置文件的根结构。
//
// 所有字段使用稳定的 JSON 名称；分节设计取代了 v1 的平铺键。
// 字段语义与 v1 `cliFileConfig` 对齐，迁移映射见 `config/migrate.go`。
type File struct {
	// Schema 是配置结构版本，恒为 SchemaVersion。
	Schema int `json:"schema"`
	// Mode 是运行模式，取值为 official 或 nsb。
	Mode string `json:"mode"`
	// CLI 表示是否以命令行（非 Web）模式运行。
	CLI bool `json:"cli"`
	// Scan 是扫描相关配置。
	Scan Scan `json:"scan"`
	// Official 是官方优选模式配置。
	Official Official `json:"official"`
	// NSB 是非标优选模式配置。
	NSB NSB `json:"nsb"`
	// Compact 是本地 IPv4 地址库精简配置。
	Compact Compact `json:"compact"`
	// Runtime 是运行时行为配置。
	Runtime Runtime `json:"runtime"`
	// Output 是导出与上传配置。
	Output Output `json:"output"`
	// Network 是网络相关配置。
	Network Network `json:"network"`
}

// Scan 是扫描配置分节。
type Scan struct {
	// Mode 是扫描方式，取值为 tcping 或 httping。
	Mode string `json:"mode"`
}

// Speed 是可复用的测速配置分节，被官方与非标模式共享。
type Speed struct {
	// URL 是测速下载地址，auto 表示自动选择内置测速源。
	URL string `json:"url"`
	// Threads 是并发测速数量；0 表示不启用并发或由业务层决定。
	Threads int `json:"threads"`
	// MinMB 是测速合格下限，单位为 MB/s。
	MinMB float64 `json:"minMB"`
	// Limit 是测速结果数量上限；0 表示关闭测速。
	Limit int `json:"limit"`
}

// Official 是官方优选模式配置分节。
type Official struct {
	// IPType 是扫描 IP 类型，取值为 4 或 6。
	IPType int `json:"ipType"`
	// Threads 是扫描并发数。
	Threads int `json:"threads"`
	// Port 是测试端口。
	Port int `json:"port"`
	// Delay 是延迟筛选阈值，单位为毫秒。
	Delay int `json:"delay"`
	// DC 是指定数据中心三字码，空值表示自动选择。
	DC string `json:"dc"`
	// Speed 是官方测速配置。
	Speed Speed `json:"speed"`
}

// NSBMixedMaxBytes 是单个非标混合输入文本、网络 URL 或服务端文件内容的最大字节数（8 MiB）。
//
// 该上限同时约束 nsb/start 的内联覆盖与 config/save 的持久化配置，避免把超大
// 文本写入配置或长时间占用请求；WS 单帧读取上限另设为 64 MiB：8 MiB 文本最坏约
// 6 倍 JSON 转义（约 48 MiB），故留到 64 MiB，但业务层仍严格拒绝超过 8 MiB 的
// mixed 文本。
const NSBMixedMaxBytes = 8 << 20

// NSB 是非标优选模式配置分节。
type NSB struct {
	// File 是非标模式输入文件路径。
	File string `json:"file"`
	// SourceURL 是非标模式网络输入 URL。
	SourceURL string `json:"sourceURL"`
	// Mixed 是非标模式逐行混合输入文本（持久化），与 File、SourceURL 合并。
	//
	// 每行支持 IP、IP:port、URL 或服务端文件路径；空行与以 # 开头的注释行忽略。
	// 该字段只承载文本，浏览器选择的文件内容不会写入配置。
	Mixed string `json:"mixed"`
	// FallbackPort 是输入缺省端口；0 表示随 TLS 自动使用 443/80。
	FallbackPort int `json:"fallbackPort"`
	// Threads 是扫描并发数。
	Threads int `json:"threads"`
	// Delay 是延迟筛选阈值，单位为毫秒；0 表示不筛选延迟。
	Delay int `json:"delay"`
	// DC 是指定结果数据中心，空值表示不限制。
	DC string `json:"dc"`
	// TLS 表示是否启用 TLS。
	TLS bool `json:"tls"`
	// Compact 表示本地 CSV 是否默认使用精简字段。
	Compact bool `json:"compact"`
	// Relink 表示是否启用链路复验。
	Relink bool `json:"relink"`
	// RelinkHost 是链路复验探针域名配置值。
	//
	// 默认保存代号 auto（后端解析为内置探针域名），也可填写自定义域名；
	// 兼容旧配置中的字面内置域名与空串，解析均回退内置探针域名。
	RelinkHost string `json:"relinkHost"`
	// ResultLimit 是延迟测试结果上限，必须为正整数。
	ResultLimit int `json:"resultLimit"`
	// Speed 是非标测速配置。
	Speed Speed `json:"speed"`
}

// Compact 是本地 IPv4 地址库精简配置分节。
type Compact struct {
	// Enabled 表示是否启用 IPv4 地址库精简。
	Enabled bool `json:"enabled"`
}

// Runtime 是运行时行为配置分节。
type Runtime struct {
	// Debug 是调试输出等级，兼容 false、error、all、true。
	Debug string `json:"debug"`
	// Progress 表示是否输出进度日志。
	Progress bool `json:"progress"`
	// NoColor 表示是否禁用 ANSI 颜色输出。
	NoColor bool `json:"noColor"`
	// SkipGeo 表示是否跳过地区/代理环境验证。
	SkipGeo bool `json:"skipGeo"`
}

// Output 是导出与上传配置分节。
type Output struct {
	// Export 是本地导出配置。
	Export Export `json:"export"`
	// GitHub 是 GitHub 上传配置。
	GitHub GitHub `json:"github"`
	// EdgeTunnel 是 EdgeTunnel 上传配置。
	EdgeTunnel EdgeTunnel `json:"edgeTunnel"`
}

// Export 是本地导出配置分节。
type Export struct {
	// File 是输出文件名或路径。
	File string `json:"file"`
	// Format 是导出格式，取值为 csv 或 txt。
	Format string `json:"format"`
	// Fields 是导出字段选择（compact、all、ipport 或逗号分隔的字段 key）。
	Fields string `json:"fields"`
	// Custom 是自定义导出字段，格式为 标题:内容，多项用逗号分隔。
	Custom string `json:"custom"`
	// IPType 是导出/上传 IP 类型筛选，取值为 all、ipv4 或 ipv6。
	IPType string `json:"ipType"`
	// Qualified 是导出/上传合格结果筛选，取值为 all、qualified 或 unqualified。
	Qualified string `json:"qualified"`
	// V6Bracket 表示 TXT 导出时是否对 IPv6 地址加方括号。
	V6Bracket bool `json:"v6Bracket"`
	// Separator 是 TXT 导出字段分隔符；写「空格」表示空格。
	Separator string `json:"separator"`
	// StartRow 是导出/上传开始行（从 1 起计）。
	StartRow int `json:"startRow"`
	// EndRow 是导出/上传结束行；0 表示直至末尾。
	EndRow int `json:"endRow"`
	// LatencyMax 是延迟数值过滤上限（毫秒）；nil/0 表示关闭，>0 保留延迟 < X 的行。
	LatencyMax *int `json:"latencyMax"`
	// LossMax 是丢包率数值过滤上限（百分比）；nil 表示关闭，0 表示仅保留 0% 丢包，
	// >0 保留丢包 <= X% 的行。
	LossMax *float64 `json:"lossMax"`
	// SpeedMin 是网速数值过滤下限（MB/s）；nil/0 表示关闭，>0 保留网速 > X 的行。
	SpeedMin *float64 `json:"speedMin"`
}

// GitHub 是 GitHub 上传配置分节。
type GitHub struct {
	// Enabled 表示导出后是否上传到 GitHub。
	Enabled bool `json:"enabled"`
	// Repo 是仓库标识，格式为 owner/repo。
	Repo string `json:"repo"`
	// Branch 是目标分支。
	Branch string `json:"branch"`
	// Path 是仓库内目标路径。
	Path string `json:"path"`
	// Message 是提交信息。
	Message string `json:"message"`
	// Token 是 GitHub token；建议改用 TokenFile，避免明文入库。
	Token string `json:"token"`
	// TokenFile 是存放 GitHub token 的文件路径。
	TokenFile string `json:"tokenFile"`
	// Upload 是需要快速上传的文件路径，设置后不执行测试。
	Upload string `json:"upload"`
}

// EdgeTunnel 是 EdgeTunnel 上传配置分节。
type EdgeTunnel struct {
	// Enabled 表示导出后是否上传到 EdgeTunnel。
	Enabled bool `json:"enabled"`
	// Host 是 EdgeTunnel 主机地址。
	Host string `json:"host"`
	// Password 是 EdgeTunnel 密码。
	Password string `json:"password"`
	// Mode 是上传模式，取值为 overwrite 或 append。
	Mode string `json:"mode"`
}

// Network 是网络配置分节。
type Network struct {
	// DNS 是自定义 DNS 服务器列表，逗号分隔。
	DNS string `json:"dns"`
	// DNSForced 是兼容保留字段；v2 全平台恒为强制配置 DNS，本字段不影响解析行为。
	DNSForced bool `json:"dnsForced"`
	// Proxy 是管理面代理地址；扫描测速不受其影响。
	Proxy string `json:"proxy"`
}
