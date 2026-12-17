package speed

import (
	"reflect"
	"testing"
)

// TestResolveURL 验证空/自动值回退默认地址、其余去空白返回原值。
func TestResolveURL(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "空串", raw: "", want: DefaultURL},
		{name: "纯空白", raw: "   ", want: DefaultURL},
		{name: "auto", raw: "auto", want: DefaultURL},
		{name: "AUTO 大写", raw: "AUTO", want: DefaultURL},
		{name: "中文自动选择", raw: "自动选择", want: DefaultURL},
		{name: "自定义去空白", raw: "  custom.example/x  ", want: "custom.example/x"},
		{name: "默认地址原样", raw: DefaultURL, want: DefaultURL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ResolveURL(tt.raw); got != tt.want {
				t.Fatalf("ResolveURL(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

// TestIsAutoURL 验证自动选择的判定边界。
func TestIsAutoURL(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{raw: "", want: true},
		{raw: "  ", want: true},
		{raw: "auto", want: true},
		{raw: " Auto ", want: true},
		{raw: "自动选择", want: true},
		{raw: "auto2", want: false},
		{raw: DefaultURL, want: false},
	}
	for _, tt := range tests {
		if got := IsAutoURL(tt.raw); got != tt.want {
			t.Fatalf("IsAutoURL(%q) = %v, want %v", tt.raw, got, tt.want)
		}
	}
}

// TestCandidateURLs 验证候选顺序且返回副本（修改不影响包内）。
func TestCandidateURLs(t *testing.T) {
	want := []string{DefaultURL, OKLURL}
	got := CandidateURLs()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CandidateURLs() = %v, want %v", got, want)
	}
	got[0] = "mutated"
	if again := CandidateURLs(); again[0] != DefaultURL {
		t.Fatalf("修改返回切片影响了包内状态: %q", again[0])
	}
}

// TestParseURL 覆盖 scheme 补全、大小写、路径补全与非法输入。
func TestParseURL(t *testing.T) {
	tests := []struct {
		name           string
		raw            string
		fallbackScheme string
		wantScheme     string
		wantHost       string
		wantPath       string
		wantErr        bool
	}{
		{name: "无 scheme https 回退", raw: "speed.example/down", fallbackScheme: "https", wantScheme: "https", wantHost: "speed.example", wantPath: "/down"},
		{name: "无 scheme http 回退", raw: "speed.example", fallbackScheme: "http", wantScheme: "http", wantHost: "speed.example", wantPath: "/"},
		{name: "// 前缀", raw: "//speed.example/down", fallbackScheme: "http", wantScheme: "http", wantHost: "speed.example", wantPath: "/down"},
		{name: "显式 https", raw: "https://speed.example/x", fallbackScheme: "http", wantScheme: "https", wantHost: "speed.example", wantPath: "/x"},
		{name: "大写 scheme 小写化", raw: "HTTP://Speed.Example/X", fallbackScheme: "https", wantScheme: "http", wantHost: "Speed.Example", wantPath: "/X"},
		{name: "带端口", raw: "https://speed.example:8443/x", fallbackScheme: "https", wantScheme: "https", wantHost: "speed.example:8443", wantPath: "/x"},
		{name: "空 path 补 /", raw: "https://speed.example", fallbackScheme: "https", wantScheme: "https", wantHost: "speed.example", wantPath: "/"},
		{name: "非法 fallback 归 https", raw: "speed.example/x", fallbackScheme: "ftp", wantScheme: "https", wantHost: "speed.example", wantPath: "/x"},
		{name: "非法 scheme 报错", raw: "ftp://speed.example/x", fallbackScheme: "https", wantErr: true},
		{name: "空地址报错", raw: "   ", fallbackScheme: "https", wantErr: true},
		{name: "缺 host 报错", raw: "https://", fallbackScheme: "https", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := ParseURL(tt.raw, tt.fallbackScheme)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseURL(%q) 期望错误，实际 %v", tt.raw, u)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseURL(%q) 失败: %v", tt.raw, err)
			}
			if u.Scheme != tt.wantScheme {
				t.Fatalf("scheme = %q, want %q", u.Scheme, tt.wantScheme)
			}
			if u.Host != tt.wantHost {
				t.Fatalf("host = %q, want %q", u.Host, tt.wantHost)
			}
			if u.Path != tt.wantPath {
				t.Fatalf("path = %q, want %q", u.Path, tt.wantPath)
			}
		})
	}
}

// TestParseURLReturnsIndependentCopy 验证返回的 URL 可安全修改。
func TestParseURLReturnsIndependentCopy(t *testing.T) {
	u, err := ParseURL("speed.example/x", "https")
	if err != nil {
		t.Fatalf("ParseURL 失败: %v", err)
	}
	u.Path = "/changed"
	u2, err := ParseURL("speed.example/x", "https")
	if err != nil {
		t.Fatalf("ParseURL 再次失败: %v", err)
	}
	if u2.Path != "/x" {
		t.Fatalf("前次修改影响了后续解析: %q", u2.Path)
	}
}
