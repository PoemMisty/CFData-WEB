package model

import "testing"

// TestIPType 覆盖 IPv4/IPv6/空/非法/带空白输入。
func TestIPType(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want string
	}{
		{name: "IPv4", ip: "1.2.3.4", want: "IPv4"},
		{name: "IPv6", ip: "2001:db8::1", want: "IPv6"},
		{name: "IPv6 压缩", ip: "::1", want: "IPv6"},
		{name: "空串", ip: "", want: "未知"},
		{name: "纯空白", ip: "   ", want: "未知"},
		{name: "非法", ip: "not-an-ip", want: "无效IP"},
		{name: "非法 IPv4", ip: "999.1.1.1", want: "无效IP"},
		{name: "带空白 IPv4", ip: " 1.2.3.4 ", want: "IPv4"},
		{name: "带空白 IPv6", ip: "\t2001:db8::1\n", want: "IPv6"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IPType(tt.ip); got != tt.want {
				t.Fatalf("IPType(%q) = %q, want %q", tt.ip, got, tt.want)
			}
		})
	}
}
