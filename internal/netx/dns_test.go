package netx

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"testing"
)

// TestNormalizeDNSServers 覆盖 IP、主机名、显式端口、IPv6 与混合分隔符。
func TestNormalizeDNSServers(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{name: "空串", input: "", want: []string{}},
		{name: "仅空白", input: " \t\n ", want: []string{}},
		{name: "单个 IPv4", input: "1.1.1.1", want: []string{"1.1.1.1:53"}},
		{name: "主机名", input: "dns.google", want: []string{"dns.google:53"}},
		{name: "主机名带端口", input: "dns.google:5353", want: []string{"dns.google:5353"}},
		{name: "IPv4 带端口", input: "1.1.1.1:5353", want: []string{"1.1.1.1:5353"}},
		{name: "IPv6 裸地址", input: "2001:4860:4860::8888", want: []string{"[2001:4860:4860::8888]:53"}},
		{name: "IPv6 方括号", input: "[2001:4860:4860::8888]", want: []string{"[2001:4860:4860::8888]:53"}},
		{name: "IPv6 带端口", input: "[2001:4860:4860::8888]:5353", want: []string{"[2001:4860:4860::8888]:5353"}},
		{name: "端口为空", input: "1.1.1.1:", want: []string{"1.1.1.1:53"}},
		{
			name:  "混合分隔符",
			input: " 1.1.1.1;8.8.8.8\n9.9.9.9\t208.67.222.222 1.0.0.1 ",
			want:  []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53", "208.67.222.222:53", "1.0.0.1:53"},
		},
		{
			name:  "重复项保留",
			input: "1.1.1.1:53,1.1.1.1:53",
			want:  []string{"1.1.1.1:53", "1.1.1.1:53"},
		},
		{
			// "\r"/"\v"/"\f" 不在 FieldsFunc 的分隔符集合内，会作为独立字段出现，
			// 但会被 strings.TrimSpace 清空并触发 continue 跳过。
			name:  "仅空白控制字符字段跳过",
			input: "1.1.1.1 \r\v\f 8.8.8.8",
			want:  []string{"1.1.1.1:53", "8.8.8.8:53"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeDNSServers(tt.input)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("NormalizeDNSServers(%q) = %#v, want %#v", tt.input, got, tt.want)
			}
		})
	}
}

// TestIsDNSError 覆盖 DNS 错误、普通错误、nil 与包装错误。
func TestIsDNSError(t *testing.T) {
	dnsErr := &net.DNSError{Name: "example.com"}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "普通错误", err: errors.New("boom"), want: false},
		{name: "DNS 错误", err: dnsErr, want: true},
		{name: "包装的 DNS 错误", err: fmt.Errorf("wrap: %w", dnsErr), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDNSError(tt.err); got != tt.want {
				t.Fatalf("IsDNSError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
