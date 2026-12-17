package geo

import "testing"

// TestISPFromASN 验证 ISP 名称仅做去空白处理。
func TestISPFromASN(t *testing.T) {
	tests := []struct {
		name string
		org  string
		want string
	}{
		{name: "去除首尾空白", org: "  Cloudflare, Inc.  ", want: "Cloudflare, Inc."},
		{name: "空字符串", org: "", want: ""},
		{name: "仅空白", org: " \t\n ", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ISPFromASN(tt.org); got != tt.want {
				t.Fatalf("ISPFromASN(%q) = %q, want %q", tt.org, got, tt.want)
			}
		})
	}
}
