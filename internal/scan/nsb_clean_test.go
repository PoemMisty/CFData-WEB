package scan

import "testing"

// TestCleanNSBText 验证 BOM/CRLF 归一、全角注释与 IPv6 CIDR 剔除及 skipped 计数。
func TestCleanNSBText(t *testing.T) {
	// BOM + CRLF + 全角注释 + IPv4/IPv6 CIDR + 合法目标。
	input := []byte("\uFEFF1.1.1.1\r\n＃全角注释\r\n# 2.2.2.2\r\n" +
		"10.0.0.0/8\r\n2001:db8::/32\r\n3.3.3.3:8443\r\n")
	got, skipped := CleanNSBText(input)
	want := "1.1.1.1\n3.3.3.3:8443\n"
	if got != want {
		t.Fatalf("清洗结果 = %q，期望 %q", got, want)
	}
	// 仅 IPv4 与 IPv6 两条 CIDR 计入 skipped，注释行不计。
	if skipped != 2 {
		t.Fatalf("skipped = %d，期望 2", skipped)
	}
}

// TestCleanNSBTextEmpty 验证空输入返回空串且 skipped 为 0。
func TestCleanNSBTextEmpty(t *testing.T) {
	if text, skipped := CleanNSBText(nil); text != "" || skipped != 0 {
		t.Fatalf("空输入结果异常: text=%q skipped=%d", text, skipped)
	}
}
