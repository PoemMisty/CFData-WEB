package export

// Field 是导出字段定义，key 为稳定字段键（供 output.fields 与行数据引用），
// label 为 CSV 表头与自定义字段匹配使用的中文标题。
type Field struct {
	// Key 是字段稳定键，CSV/TXT 取值与 output.fields 均以此为标识。
	Key string
	// Label 是字段的中文标题，用作 CSV 表头。
	Label string
}

// allFields 返回 v1 字段注册表的新副本，顺序即 CSV 默认列顺序与 all 选项顺序。
//
// 每次调用都构造新的切片，避免暴露可被调用方修改的包级可变状态。
func allFields() []Field {
	return []Field{
		{Key: "ipport", Label: "ip:port"},
		{Key: "ip", Label: "IP地址"},
		{Key: "port", Label: "端口号"},
		{Key: "tls", Label: "TLS"},
		{Key: "lossRate", Label: "丢包率"},
		{Key: "latency", Label: "网络延迟"},
		{Key: "scanMode", Label: "扫描方式"},
		{Key: "speed", Label: "下载速度"},
		{Key: "outboundIP", Label: "出站IP"},
		{Key: "ipType", Label: "IP类型"},
		{Key: "originalInput", Label: "原始输入"},
		{Key: "dc", Label: "数据中心"},
		{Key: "dcCountry", Label: "落地区域"},
		{Key: "loc", Label: "源IP位置"},
		{Key: "region", Label: "地区"},
		{Key: "city", Label: "城市"},
		{Key: "asnNumber", Label: "ASN号码"},
		{Key: "asnOrg", Label: "ASN组织"},
		{Key: "visitScheme", Label: "访问协议"},
		{Key: "tlsVersion", Label: "TLS版本"},
		{Key: "sni", Label: "SNI"},
		{Key: "httpVersion", Label: "HTTP版本"},
		{Key: "warp", Label: "WARP"},
		{Key: "gateway", Label: "Gateway"},
		{Key: "rbi", Label: "RBI"},
		{Key: "kex", Label: "密钥交换"},
		{Key: "timestamp", Label: "时间戳"},
	}
}

// Fields 返回 v1 字段注册表的副本，顺序为 ipport、ip、port、tls、lossRate、
// latency、scanMode、speed、outboundIP、ipType、originalInput、dc、dcCountry、
// loc、region、city、asnNumber、asnOrg、visitScheme、tlsVersion、sni、
// httpVersion、warp、gateway、rbi、kex、timestamp。
//
// 返回的是新切片，调用方可安全修改而不影响本包后续调用。
func Fields() []Field {
	return allFields()
}

// Row 是导出行，key 取自 Fields（含 ipport），也允许额外自定义 key。
// 值均为已格式化文本；空字符串表示该字段无数据。
type Row map[string]string
