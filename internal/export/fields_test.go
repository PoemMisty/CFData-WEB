package export

import "testing"

// TestFieldsOrderAndCopy 验证字段注册表顺序与“返回副本”语义。
func TestFieldsOrderAndCopy(t *testing.T) {
	want := []Field{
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

	got := Fields()
	if len(got) != len(want) {
		t.Fatalf("字段数 = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("字段[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	// 修改返回值不应影响下一次调用（确认返回的是副本）。
	got[0].Key = "mutated"
	if Fields()[0].Key != "ipport" {
		t.Fatal("Fields 返回的切片被共享，已发生外部修改")
	}
}
