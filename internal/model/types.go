package model

import "time"

// 扫描方式常量。扫描方式决定延迟测量口径：
//   - ScanModeTCPing 只测量 TCP 握手延迟，作为所有延迟比较的基准；
//   - ScanModeHTTPing 测量 HTTP 首字节（TTFB）全链路延迟，数值天然高于 tcping。
//
// 不同扫描方式的数据不可横向比较，配置与导出层必须保留该标识。
const (
	// ScanModeTCPing 表示 TCP 握手延迟扫描模式，也是默认模式。
	ScanModeTCPing = "tcping"
	// ScanModeHTTPing 表示 HTTP TTFB 延迟扫描模式。
	ScanModeHTTPing = "httping"
)

// 默认网络时间参数，供扫描/测速等基础层复用。
const (
	// DefaultTimeout 是单次探测的默认超时时间。
	DefaultTimeout = 3 * time.Second
	// DefaultMaxDuration 是单次任务或探测允许的最长持续时间上限。
	DefaultMaxDuration = 5 * time.Second
)

// Location 表示 CF 边缘节点（数据中心）的地理位置信息。
// 该类型直接对应 assets/locations.json 中的条目，JSON 字段名沿用 v1，
// 以保证旧资产文件可被原样解析。
type Location struct {
	// Iata 是机场三字码，也是 CF 数据中心的唯一标识（如 HKG、SJC）。
	Iata string `json:"iata"`
	// Lat 是数据中心纬度。
	Lat float64 `json:"lat"`
	// Lon 是数据中心经度。
	Lon float64 `json:"lon"`
	// Cca2 是 ISO 3166-1 alpha-2 两位国家/地区代码。
	Cca2 string `json:"cca2"`
	// Region 是英文地区名。
	Region string `json:"region"`
	// City 是英文城市名。
	City string `json:"city"`
	// RegionZh 是中文地区名。
	RegionZh string `json:"region_zh"`
	// Country 是英文国家名。
	Country string `json:"country"`
	// CityZh 是中文城市名。
	CityZh string `json:"city_zh"`
	// Emoji 是该国家/地区对应的旗帜表情。
	Emoji string `json:"emoji"`
}

// DataCenterInfo 汇总单个数据中心的扫描统计，用于扫描完成后的汇总展示。
type DataCenterInfo struct {
	// DataCenter 是数据中心三字码。
	DataCenter string
	// DCCountry 是数据中心所属国家/地区。
	DCCountry string
	// City 是数据中心所在城市。
	City string
	// IPCount 是该数据中心命中的 IP 数量。
	IPCount int
	// MinLatency 是该数据中心的最小延迟，单位为毫秒。
	MinLatency int
}

// ScanResult 表示一次扫描得到的候选 IP 结果。
type ScanResult struct {
	// IP 是命中的 IP 地址。
	IP string
	// Port 是被探测的端口。
	Port int
	// DataCenter 是命中的数据中心三字码。
	DataCenter string
	// DCCountry 是数据中心所属国家/地区。
	DCCountry string
	// Region 是数据中心的英文地区名。
	Region string
	// City 是数据中心的英文城市名。
	City string
	// LatencyStr 是格式化后的延迟文本（含单位）。
	LatencyStr string
	// TCPDuration 是原始 TCP 握手耗时。
	TCPDuration time.Duration
}

// TestResult 表示对候选 IP 进行多次延迟测试后的统计结果。
type TestResult struct {
	// IP 是被测试的 IP 地址。
	IP string
	// Port 是被测试的端口。
	Port int
	// DataCenter 是命中的数据中心三字码。
	DataCenter string
	// DCCountry 是数据中心所属国家/地区。
	DCCountry string
	// Region 是数据中心的英文地区名。
	Region string
	// City 是数据中心的英文城市名。
	City string
	// MinLatency 是多次测试中的最小延迟。
	MinLatency time.Duration
	// MaxLatency 是多次测试中的最大延迟。
	MaxLatency time.Duration
	// AvgLatency 是多次测试的平均延迟。
	AvgLatency time.Duration
	// LossRate 是丢包率，取值区间为 0 到 1（例如 0.25 表示 25%）。
	LossRate float64
	// Speed 是格式化后的下载速度文本（含单位）。
	Speed string
}

// IPTestResult 表示非标（NSB）模式单个 IP 的完整测试结果。
// 与 v1 的未导出 iptestResult 对应，字段全部导出以便跨包共享；
// LossRate 仍以 0 到 1 的小数表示，转换消息时再格式化为百分比文本。
type IPTestResult struct {
	// IP 是目标 IP 地址。
	IP string
	// OriginalInput 是该行结果对应的原始输入（IP、域名或 IP:端口）。
	OriginalInput string
	// Port 是目标端口。
	Port int
	// DataCenter 是命中的数据中心三字码。
	DataCenter string
	// LocCode 是源站（出口）IP 的位置代码。
	LocCode string
	// Region 是数据中心的英文地区名。
	Region string
	// City 是数据中心的英文城市名。
	City string
	// Latency 是格式化后的延迟文本（含单位）。
	Latency string
	// LossRate 是丢包率，取值区间为 0 到 1。
	LossRate float64
	// TCPDuration 是原始 TCP 握手耗时。
	TCPDuration time.Duration
	// OutboundIP 是探测时观察到的出站 IP。
	OutboundIP string
	// IPType 是 IP 类型（如 IPv4、IPv6）。
	IPType string
	// ASNNumber 是目标 IP 所属自治系统编号。
	ASNNumber string
	// ASNOrg 是目标 IP 所属自治系统组织名。
	ASNOrg string
	// VisitScheme 是实际访问协议（如 http、https），用于推导 TLS 开关。
	VisitScheme string
	// TLSVersion 是协商得到的 TLS 版本。
	TLSVersion string
	// SNI 是 TLS 握手使用的服务器名称指示。
	SNI string
	// HTTPVersion 是协商得到的 HTTP 版本。
	HTTPVersion string
	// Warp 是 CF WARP 状态标记。
	Warp string
	// Gateway 是 CF Gateway 状态标记。
	Gateway string
	// RBI 是 CF RBI 状态标记。
	RBI string
	// Kex 是 TLS 密钥交换算法。
	Kex string
	// Timestamp 是测试完成时间，沿用 v1 的字符串格式。
	Timestamp string
	// DownloadSpeed 是测速得到的下载速度，单位为 MB/s。
	DownloadSpeed float64
	// SpeedText 是格式化后的下载速度文本（含单位）。
	SpeedText string
	// SpeedTested 表示是否已执行过测速。
	SpeedTested bool
	// SpeedQualified 表示测速结果是否达到合格阈值。
	SpeedQualified bool
}

// NSBScanMessage 是非标扫描结果下发给前端的消息负载。
// JSON 字段名沿用 v1 协议，保证旧前端或旧订阅格式兼容。
type NSBScanMessage struct {
	// IP 是目标 IP 地址。
	IP string `json:"ip"`
	// OriginalInput 是该结果对应的原始输入，空值时省略。
	OriginalInput string `json:"originalInput,omitempty"`
	// Port 是目标端口，以字符串形式下发。
	Port string `json:"port"`
	// TLS 是 TLS 开关的字符串形式（"true" 或 "false"）。
	TLS string `json:"tls,omitempty"`
	// DC 是命中的数据中心三字码。
	DC string `json:"dc,omitempty"`
	// Loc 是源站（出口）IP 的位置代码。
	Loc string `json:"loc,omitempty"`
	// Region 是数据中心的英文地区名。
	Region string `json:"region,omitempty"`
	// City 是数据中心的英文城市名。
	City string `json:"city,omitempty"`
	// Latency 是格式化后的延迟文本。
	Latency string `json:"latency,omitempty"`
	// LossRate 是格式化后的丢包率文本（如 "25%"）。
	LossRate string `json:"lossRate,omitempty"`
	// Speed 是格式化后的下载速度文本。
	Speed string `json:"speed,omitempty"`
	// SpeedQualified 表示测速结果是否合格。
	SpeedQualified bool `json:"speedQualified,omitempty"`
	// OutboundIP 是探测时观察到的出站 IP。
	OutboundIP string `json:"outboundIP,omitempty"`
	// IPType 是 IP 类型。
	IPType string `json:"ipType,omitempty"`
	// ASNNumber 是自治系统编号。
	ASNNumber string `json:"asnNumber,omitempty"`
	// ASNOrg 是自治系统组织名。
	ASNOrg string `json:"asnOrg,omitempty"`
	// VisitScheme 是实际访问协议。
	VisitScheme string `json:"visitScheme,omitempty"`
	// TLSVersion 是协商得到的 TLS 版本。
	TLSVersion string `json:"tlsVersion,omitempty"`
	// SNI 是 TLS 握手使用的服务器名称指示。
	SNI string `json:"sni,omitempty"`
	// HTTPVersion 是协商得到的 HTTP 版本。
	HTTPVersion string `json:"httpVersion,omitempty"`
	// Warp 是 CF WARP 状态标记。
	Warp string `json:"warp,omitempty"`
	// Gateway 是 CF Gateway 状态标记。
	Gateway string `json:"gateway,omitempty"`
	// RBI 是 CF RBI 状态标记。
	RBI string `json:"rbi,omitempty"`
	// Kex 是 TLS 密钥交换算法。
	Kex string `json:"kex,omitempty"`
	// Timestamp 是测试完成时间。
	Timestamp string `json:"timestamp,omitempty"`
}

// CSVCompletePayload 是官方/非标通用的最近结果 CSV 完成消息负载。
type CSVCompletePayload struct {
	// Headers 是 CSV 表头。
	Headers []string `json:"headers"`
	// Rows 是 CSV 数据行。
	Rows [][]string `json:"rows"`
	// File 是 CSV 文件名（basename）；写盘失败为空串。
	File string `json:"file"`
	// Status 是任务状态（如 success、failed）。
	Status string `json:"status"`
	// Message 是面向用户的提示信息。
	Message string `json:"message"`
	// QualifiedCount 是合格结果数量。
	QualifiedCount int `json:"qualifiedCount"`
}

// CSVHeaderPayload 是 CSV 表头（含可选数据行）消息的负载。
type CSVHeaderPayload struct {
	// Headers 是 CSV 表头。
	Headers []string `json:"headers"`
	// Rows 是随表头一起下发的数据行。
	Rows [][]string `json:"rows"`
	// File 是 CSV 文件名（basename）；写盘失败为空串。
	File string `json:"file"`
}

// ResetConfigResult 是重置配置操作的结果。
//
// v2 的 config/reset 不删除任何文件；Deleted/Missing/Failed 仅为协议/legacy
// 兼容保留，恒为空数组 []（disabled 语义）。Success 表示重置是否已生效，
// Persisted 表示是否同时写入磁盘，Reminder 是面向用户的重置后提醒。
type ResetConfigResult struct {
	// Success 表示重置是否已在内存生效（可能未持久化）；success=false 时未应用。
	Success bool `json:"success"`
	// Persisted 表示重置后的配置是否已成功写入磁盘；false 表示仅在内存生效，
	// 重启后会回退到磁盘上的旧配置或默认配置。success=false 时 persisted 亦为 false
	// （未应用）。新增可选字段，前端可忽略以保持兼容。
	Persisted bool `json:"persisted"`
	// Deleted 仅为协议/legacy 兼容保留；v2 重置不删除文件，恒为空数组 []。
	Deleted []string `json:"deleted"`
	// Missing 仅为协议/legacy 兼容保留；v2 重置不删除文件，恒为空数组 []。
	Missing []string `json:"missing"`
	// Failed 仅为协议/legacy 兼容保留；v2 重置不删除文件，恒为空数组 []。
	Failed []string `json:"failed"`
	// Reminder 是面向用户的重置后提醒。
	Reminder string `json:"reminder"`
}

// CacheClearResult 是“清理本地缓存”操作的结果（与 config/reset 相互独立）。
//
// Success 表示没有文件删除失败（缺少的文件只记入 Missing，不视为失败）。
// Deleted/Missing/Failed 分别记录成功删除、原本不存在、删除失败的文件名；
// Reminder 是面向用户的清理后提示。任务运行中拒绝清理时 Success=false，
// Failed 携带可读原因。
type CacheClearResult struct {
	// Success 表示清理是否整体成功；存在删除失败或任务运行中被拒绝时为 false。
	Success bool `json:"success"`
	// Deleted 是成功删除的缓存文件名。
	Deleted []string `json:"deleted"`
	// Missing 是原本不存在、无需删除的缓存文件名。
	Missing []string `json:"missing"`
	// Failed 是删除失败的文件名（附错误）或拒绝原因。
	Failed []string `json:"failed"`
	// Reminder 是面向用户的清理后提示。
	Reminder string `json:"reminder"`
}

// BackgroundTaskSnapshot 是后台任务状态快照，用于页面刷新或重连后恢复展示。
type BackgroundTaskSnapshot struct {
	// Label 是任务显示名称。
	Label string `json:"label"`
	// Mode 是任务模式（official、nsb 等）。
	Mode string `json:"mode"`
	// Phase 是当前阶段标识。
	Phase string `json:"phase"`
	// Message 是当前阶段的提示信息。
	Message string `json:"message"`
	// Current 是当前进度值。
	Current int `json:"current"`
	// Total 是进度总量。
	Total int `json:"total"`
	// Percent 是完成百分比（0 到 100）。
	Percent float64 `json:"percent"`
	// ResultCount 是已产生的扫描结果数量。
	ResultCount int `json:"resultCount"`
	// SpeedCount 是已完成的测速数量。
	SpeedCount int `json:"speedCount"`
	// ScanTotal 是待扫描总数。
	ScanTotal int `json:"scanTotal"`
	// ScanSuccess 是扫描成功数。
	ScanSuccess int `json:"scanSuccess"`
	// ScanFailed 是扫描失败数。
	ScanFailed int `json:"scanFailed"`
	// SpeedTotal 是待测速总数。
	SpeedTotal int `json:"speedTotal"`
	// SpeedSuccess 是测速成功数。
	SpeedSuccess int `json:"speedSuccess"`
	// SpeedFailed 是测速失败数。
	SpeedFailed int `json:"speedFailed"`
	// SpeedQualified 是测速合格数。
	SpeedQualified int `json:"speedQualified"`
	// TestCount 是详细延迟测试数量。
	TestCount int `json:"testCount"`
	// DCCount 是命中的数据中心数量。
	DCCount int `json:"dcCount"`
	// DCInfo 是数据中心汇总文本，空值时省略。
	DCInfo string `json:"dcInfo,omitempty"`
	// Running 表示任务当前是否仍在运行。
	Running bool `json:"running"`
	// StartedAt 是任务开始时间。
	StartedAt time.Time `json:"startedAt"`
	// UpdatedAt 是快照最后更新时间。
	UpdatedAt time.Time `json:"updatedAt"`
	// Params 是任务启动参数，空值时省略。
	Params map[string]any `json:"params,omitempty"`
}
