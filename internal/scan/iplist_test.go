package scan

import (
	"math/rand"
	"net"
	"testing"
)

// TestParseIPList 覆盖空行/BOM/裸地址/CIDR/非法行/空白处理。
func TestParseIPList(t *testing.T) {
	content := []byte("\xEF\xBB\xBF1.1.1.1\n\n  2.2.2.0/24  \nbad-line\n::1\n300.0.0.0/8\n3.3.3.3\n   \n")
	cidrs, dropped, err := ParseIPList(content)
	if err != nil {
		t.Fatalf("ParseIPList 失败: %v", err)
	}
	want := []string{"1.1.1.1/32", "2.2.2.0/24", "::1/128", "3.3.3.3/32"}
	if len(cidrs) != len(want) {
		t.Fatalf("cidrs = %v, want %v", cidrs, want)
	}
	for i := range want {
		if cidrs[i] != want[i] {
			t.Fatalf("cidrs[%d] = %q, want %q", i, cidrs[i], want[i])
		}
	}
	if dropped != 2 {
		t.Fatalf("dropped = %d, want 2", dropped)
	}
}

// TestParseIPListEmpty 验证纯空白输入返回空结果。
func TestParseIPListEmpty(t *testing.T) {
	cidrs, dropped, err := ParseIPList([]byte(" \n\n\t\n"))
	if err != nil {
		t.Fatalf("ParseIPList 失败: %v", err)
	}
	if len(cidrs) != 0 || dropped != 0 {
		t.Fatalf("cidrs=%v dropped=%d, want 空且 0", cidrs, dropped)
	}
}

// TestSampleIPv4Deterministic 验证固定种子输出稳定。
func TestSampleIPv4Deterministic(t *testing.T) {
	a := SampleIPv4([]string{"1.2.3.0/24"}, rand.New(rand.NewSource(42)))
	b := SampleIPv4([]string{"1.2.3.0/24"}, rand.New(rand.NewSource(42)))
	if len(a) != 1 || len(b) != 1 || a[0] != b[0] {
		t.Fatalf("同样种子结果不一致: %v vs %v", a, b)
	}
	if !ipInCIDR(t, a[0], "1.2.3.0/24") {
		t.Fatalf("%s 不在 1.2.3.0/24 内", a[0])
	}
}

// TestSampleIPv4Prefixes 覆盖 /32、/24、/16、/0 的展开与上限。
func TestSampleIPv4Prefixes(t *testing.T) {
	t.Run("/32 原样", func(t *testing.T) {
		got := SampleIPv4([]string{"9.9.9.9/32"}, rand.New(rand.NewSource(1)))
		if len(got) != 1 || got[0] != "9.9.9.9" {
			t.Fatalf("got %v, want [9.9.9.9]", got)
		}
	})
	t.Run("/24 一个", func(t *testing.T) {
		got := SampleIPv4([]string{"10.0.0.0/24"}, nil)
		if len(got) != 1 || !ipInCIDR(t, got[0], "10.0.0.0/24") {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("/16 256 个", func(t *testing.T) {
		got := SampleIPv4([]string{"10.1.0.0/16"}, rand.New(rand.NewSource(7)))
		if len(got) != 256 {
			t.Fatalf("len = %d, want 256", len(got))
		}
		assertUniqueAndContained(t, got, "10.1.0.0/16")
	})
	t.Run("/0 截断 1<<16", func(t *testing.T) {
		got := SampleIPv4([]string{"0.0.0.0/0"}, rand.New(rand.NewSource(3)))
		if len(got) != maxSubnetExpansion {
			t.Fatalf("len = %d, want %d", len(got), maxSubnetExpansion)
		}
	})
}

// TestSampleIPv6Prefixes 覆盖 /48、/64 与较大前缀展开。
func TestSampleIPv6Prefixes(t *testing.T) {
	t.Run("/48 一个", func(t *testing.T) {
		got := SampleIPv6([]string{"2001:db8::/48"}, rand.New(rand.NewSource(5)))
		if len(got) != 1 || !ipInCIDR(t, got[0], "2001:db8::/48") {
			t.Fatalf("got %v", got)
		}
		if ip := net.ParseIP(got[0]); ip == nil || ip.To4() != nil {
			t.Fatalf("%s 不是 IPv6", got[0])
		}
	})
	t.Run("/64 一个", func(t *testing.T) {
		got := SampleIPv6([]string{"2001:db8:1:2::/64"}, nil)
		if len(got) != 1 || !ipInCIDR(t, got[0], "2001:db8:1:2::/64") {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("/40 展开 256 个", func(t *testing.T) {
		got := SampleIPv6([]string{"2001:db8::/40"}, rand.New(rand.NewSource(9)))
		if len(got) != 256 {
			t.Fatalf("len = %d, want 256", len(got))
		}
		assertUniqueAndContained(t, got, "2001:db8::/40")
	})
}

// TestSampleDedupAndOrder 验证 CIDR 与输出均去重且保序。
func TestSampleDedupAndOrder(t *testing.T) {
	t.Run("IPv4 CIDR 去重", func(t *testing.T) {
		got := SampleIPv4([]string{"1.0.0.0/24", "1.0.0.0/24"}, rand.New(rand.NewSource(1)))
		if len(got) != 1 {
			t.Fatalf("len = %d, want 1（重复 CIDR 应去重）", len(got))
		}
	})
	t.Run("IPv4 输出保序", func(t *testing.T) {
		got := SampleIPv4([]string{"3.3.3.3/32", "1.1.1.1/32"}, nil)
		if len(got) != 2 || got[0] != "3.3.3.3" || got[1] != "1.1.1.1" {
			t.Fatalf("got %v, want [3.3.3.3 1.1.1.1]", got)
		}
	})
	t.Run("IPv6 输出保序", func(t *testing.T) {
		got := SampleIPv6([]string{"2001:db8::2/128", "2001:db8::1/128"}, nil)
		if len(got) != 2 || got[0] != "2001:db8::2" || got[1] != "2001:db8::1" {
			t.Fatalf("got %v", got)
		}
	})
}

// ipInCIDR 判断 ip 是否落在 cidr 内。
func ipInCIDR(t *testing.T, ip, cidr string) bool {
	t.Helper()
	parsed := net.ParseIP(ip)
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("非法 CIDR %q: %v", cidr, err)
	}
	return parsed != nil && network.Contains(parsed)
}

// assertUniqueAndContained 断言结果无重复且全部落在 cidr 内。
func assertUniqueAndContained(t *testing.T, ips []string, cidr string) {
	t.Helper()
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if _, dup := seen[ip]; dup {
			t.Fatalf("出现重复 IP %s", ip)
		}
		seen[ip] = struct{}{}
		if !ipInCIDR(t, ip, cidr) {
			t.Fatalf("%s 不在 %s 内", ip, cidr)
		}
	}
}
