package scan

import (
	"context"
	"errors"
	"testing"
)

// assertEndpoints 比较端点列表（忽略顺序差异时由调用方先排序）。
func assertEndpoints(t *testing.T, got, want []Endpoint) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("端点数 = %d, want %d: got=%+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("端点[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestParseNSBInputsFormats 覆盖逐行各种格式。
func TestParseNSBInputsFormats(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []Endpoint
	}{
		{name: "裸 IPv4", input: "1.1.1.1", want: []Endpoint{{"1.1.1.1", 80, "1.1.1.1"}}},
		{name: "空格端口", input: "1.1.1.1 443", want: []Endpoint{{"1.1.1.1", 443, "1.1.1.1"}}},
		{name: "冒号端口", input: "1.1.1.1:8443", want: []Endpoint{{"1.1.1.1", 8443, "1.1.1.1"}}},
		{name: "全角冒号", input: "1.1.1.1：8443", want: []Endpoint{{"1.1.1.1", 8443, "1.1.1.1"}}},
		{name: "方括号 IPv6", input: "[2001:db8::1]:443", want: []Endpoint{{"2001:db8::1", 443, "2001:db8::1"}}},
		{name: "裸 IPv6", input: "2001:db8::1", want: []Endpoint{{"2001:db8::1", 80, "2001:db8::1"}}},
		{name: "裸 IPv6 带端口", input: "2001:db8::1 443", want: []Endpoint{{"2001:db8::1", 443, "2001:db8::1"}}},
		{name: "裸域名", input: "example.com", want: []Endpoint{{"example.com", 80, "example.com"}}},
		{name: "域名空格端口", input: "example.com 443", want: []Endpoint{{"example.com", 443, "example.com"}}},
		{name: "http URL", input: "http://example.com/path", want: []Endpoint{{"example.com", 80, "example.com"}}},
		{name: "https URL 带端口", input: "https://example.com:8443/x", want: []Endpoint{{"example.com", 8443, "example.com"}}},
		{name: "ws URL", input: "ws://example.com:8080", want: []Endpoint{{"example.com", 8080, "example.com"}}},
		{name: "wss URL", input: "wss://example.com", want: []Endpoint{{"example.com", 80, "example.com"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseNSBInputs([]byte(tt.input), 80)
			if err != nil {
				t.Fatalf("ParseNSBInputs 失败: %v", err)
			}
			assertEndpoints(t, got, tt.want)
		})
	}
}

// TestParseNSBRegexPortBoundary 直接覆盖端口边界：端口后紧跟 `.` 或数字时
// 不是合法 host:port（例如 "out.asources.com,211.72.203.65" 不能把 IPv4 首段
// 211 误当端口），而合法分隔符/标点后的 host:port 与 IPv6 仍应正常解析。
func TestParseNSBRegexPortBoundary(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []Endpoint
	}{
		{
			name:  "IPv4 首段不被误当端口",
			input: "out.asources.com,211.72.203.65",
			want:  []Endpoint{{"out.asources.com", 80, "out.asources.com"}},
		},
		{
			name:  "合法冒号端口",
			input: "example.com:8443",
			want:  []Endpoint{{"example.com", 8443, "example.com"}},
		},
		{
			name:  "全角逗号端口",
			input: "example.com，8443",
			want:  []Endpoint{{"example.com", 8443, "example.com"}},
		},
		{
			name:  "端口后逗号标点",
			input: "example.com:8443,",
			want:  []Endpoint{{"example.com", 8443, "example.com"}},
		},
		{
			name:  "端口后分号标点",
			input: "example.com:8443；",
			want:  []Endpoint{{"example.com", 8443, "example.com"}},
		},
		{
			name:  "端口后点号拒绝误匹配",
			input: "example.com:443.",
			want:  []Endpoint{},
		},
		{
			name:  "端口后紧跟数字拒绝误匹配",
			input: "example.com:4435.6",
			want:  []Endpoint{},
		},
		{
			name:  "IPv6 带端口不受影响",
			input: "[2001:db8::1]:8443",
			want:  []Endpoint{{"2001:db8::1", 8443, "2001:db8::1"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseNSBInputs([]byte(tt.input), 80)
			if err != nil {
				t.Fatalf("ParseNSBInputs 失败: %v", err)
			}
			assertEndpoints(t, got, tt.want)
		})
	}
}

// TestParseNSBInputsCSVDocument 覆盖中英文表头、BOM 与端口缺省。
func TestParseNSBInputsCSVDocument(t *testing.T) {
	content := "\ufeff域名,端口\nfoo.com,2053\nbar.example,\n"
	got, err := ParseNSBInputs([]byte(content), 443)
	if err != nil {
		t.Fatalf("ParseNSBInputs 失败: %v", err)
	}
	want := []Endpoint{
		{Host: "foo.com", Port: 2053, OriginalInput: "foo.com"},
		{Host: "bar.example", Port: 443, OriginalInput: "bar.example"},
	}
	assertEndpoints(t, got, want)

	english := "host,port\n1.1.1.1,8443\n2.2.2.2,abc\n"
	got, err = ParseNSBInputs([]byte(english), 80)
	if err != nil {
		t.Fatalf("ParseNSBInputs 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{
		{Host: "1.1.1.1", Port: 8443, OriginalInput: "1.1.1.1"},
		{Host: "2.2.2.2", Port: 80, OriginalInput: "2.2.2.2"},
	})
}

// TestParseNSBInputsDedupe 验证多格式重复端点去重且保序。
func TestParseNSBInputsDedupe(t *testing.T) {
	content := "1.1.1.1 443\n1.1.1.1:443\nhttp://1.1.1.1:443/x\n2.2.2.2\n"
	got, err := ParseNSBInputs([]byte(content), 80)
	if err != nil {
		t.Fatalf("ParseNSBInputs 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{
		{Host: "1.1.1.1", Port: 443, OriginalInput: "1.1.1.1"},
		{Host: "2.2.2.2", Port: 80, OriginalInput: "2.2.2.2"},
	})
}

// TestParseNSBInputsInvalid 验证非法行被丢弃、非法 fallbackPort 报错。
func TestParseNSBInputsInvalid(t *testing.T) {
	content := "bad\n999.999.999.999\nexample.com:0\nexample.com:70000\n"
	got, err := ParseNSBInputs([]byte(content), 80)
	if err != nil {
		t.Fatalf("ParseNSBInputs 失败: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("非法输入应全部丢弃，实际 %+v", got)
	}
	for _, port := range []int{0, -1, 65536} {
		if _, err := ParseNSBInputs(nil, port); err == nil {
			t.Fatalf("fallbackPort=%d 应报错", port)
		}
	}
}

// TestResolveEndpointsLiterals 验证 IP 字面量直返、规范化并保留 OriginalInput，
// 解析失败的 host 被跳过。
func TestResolveEndpointsLiterals(t *testing.T) {
	eps := []Endpoint{
		{Host: "1.2.3.4", Port: 80, OriginalInput: "orig-v4"},
		{Host: "2001:0db8::1", Port: 443, OriginalInput: "orig-v6"},
		{Host: "", Port: 80, OriginalInput: "empty"},
		{Host: "5.6.7.8", Port: 8080, OriginalInput: "orig-2"},
	}
	got, err := ResolveEndpoints(context.Background(), nil, eps, 10)
	if err != nil {
		t.Fatalf("ResolveEndpoints 失败: %v", err)
	}
	want := []Endpoint{
		{Host: "1.2.3.4", Port: 80, OriginalInput: "orig-v4"},
		{Host: "2001:db8::1", Port: 443, OriginalInput: "orig-v6"},
		{Host: "5.6.7.8", Port: 8080, OriginalInput: "orig-2"},
	}
	assertEndpoints(t, got, want)
}

// TestResolveEndpointsCancel 验证 ctx 取消返回 context.Canceled。
func TestResolveEndpointsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ResolveEndpoints(ctx, nil, []Endpoint{{Host: "1.2.3.4", Port: 80}}, 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
}

// TestResolveEndpointsDomains 验证域名多 IP 展开、maxIPs 截断、OriginalInput
// 保留，以及 IP 字面量不经过 resolve。
func TestResolveEndpointsDomains(t *testing.T) {
	calls := make(map[string]int)
	resolve := func(_ context.Context, host string, max int) ([]string, error) {
		calls[host]++
		switch host {
		case "one.example":
			return []string{"1.1.1.1", "1.1.1.2"}, nil
		case "many.example":
			ips := []string{"2.2.2.1", "2.2.2.2", "2.2.2.3"}
			if max > 0 && len(ips) > max {
				ips = ips[:max]
			}
			return ips, nil
		default:
			return nil, errors.New("unexpected host")
		}
	}
	eps := []Endpoint{
		{Host: "one.example", Port: 443, OriginalInput: "one.example"},
		{Host: "9.9.9.9", Port: 80, OriginalInput: "literal"},
		{Host: "many.example", Port: 8443, OriginalInput: "many.example"},
	}
	got, err := resolveEndpoints(context.Background(), eps, 2, resolve)
	if err != nil {
		t.Fatalf("resolveEndpoints 失败: %v", err)
	}
	want := []Endpoint{
		{Host: "1.1.1.1", Port: 443, OriginalInput: "one.example"},
		{Host: "1.1.1.2", Port: 443, OriginalInput: "one.example"},
		{Host: "9.9.9.9", Port: 80, OriginalInput: "literal"},
		{Host: "2.2.2.1", Port: 8443, OriginalInput: "many.example"},
		{Host: "2.2.2.2", Port: 8443, OriginalInput: "many.example"},
	}
	assertEndpoints(t, got, want)
	if calls["9.9.9.9"] != 0 {
		t.Fatalf("IP 字面量不应调用 resolve，实际调用 %d 次", calls["9.9.9.9"])
	}
	if calls["one.example"] != 1 || calls["many.example"] != 1 {
		t.Fatalf("域名 resolve 次数异常: %v", calls)
	}
}

// TestResolveEndpointsDomainErrorSkips 验证解析失败的 host 被跳过、其余继续。
func TestResolveEndpointsDomainErrorSkips(t *testing.T) {
	resolve := func(_ context.Context, host string, _ int) ([]string, error) {
		if host == "bad.example" {
			return nil, errors.New("nxdomain")
		}
		return []string{"3.3.3.3"}, nil
	}
	eps := []Endpoint{
		{Host: "bad.example", Port: 80, OriginalInput: "bad.example"},
		{Host: "good.example", Port: 443, OriginalInput: "good.example"},
	}
	got, err := resolveEndpoints(context.Background(), eps, 5, resolve)
	if err != nil {
		t.Fatalf("resolveEndpoints 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{
		{Host: "3.3.3.3", Port: 443, OriginalInput: "good.example"},
	})
}

// TestResolveEndpointsWithProgressCountsAll 验证进度按端点计数：IP 字面量与解析
// 失败的域名都计入 done，正常完成时 done 最终等于 total，且不影响返回结果。
func TestResolveEndpointsWithProgressCountsAll(t *testing.T) {
	resolve := func(_ context.Context, host string, _ int) ([]string, error) {
		if host == "bad.example" {
			return nil, errors.New("nxdomain")
		}
		return []string{"3.3.3.3"}, nil
	}
	eps := []Endpoint{
		{Host: "1.2.3.4", Port: 80, OriginalInput: "literal"},
		{Host: "bad.example", Port: 443, OriginalInput: "bad.example"},
		{Host: "good.example", Port: 8443, OriginalInput: "good.example"},
	}
	var progress [][2]int
	got, err := resolveEndpointsWithProgress(context.Background(), eps, 5, resolve, func(done, total int) {
		progress = append(progress, [2]int{done, total})
	})
	if err != nil {
		t.Fatalf("resolveEndpointsWithProgress 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{
		{Host: "1.2.3.4", Port: 80, OriginalInput: "literal"},
		{Host: "3.3.3.3", Port: 8443, OriginalInput: "good.example"},
	})
	want := [][2]int{{1, 3}, {2, 3}, {3, 3}}
	if len(progress) != len(want) {
		t.Fatalf("进度回调次数 = %d，期望 %d: %v", len(progress), len(want), progress)
	}
	for i := range want {
		if progress[i] != want[i] {
			t.Fatalf("第 %d 次进度 = %v，期望 %v", i+1, progress[i], want[i])
		}
	}
}

// TestResolveEndpointsWithProgressCancel 验证取消时返回 ctx.Err()，且不再上报进度。
func TestResolveEndpointsWithProgressCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	_, err := ResolveEndpointsWithProgress(ctx, nil, []Endpoint{{Host: "1.2.3.4", Port: 80}}, 10, func(int, int) {
		called = true
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if called {
		t.Fatal("已取消时不应上报进度")
	}
}

// TestResolveEndpointsWithProgressCancelDuringResolve 验证解析成功路径中取消时
// 立即返回 ctx.Err()、不触发该端点回调，也不再解析后续端点。
func TestResolveEndpointsWithProgressCancelDuringResolve(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resolveCalls := 0
	resolve := func(_ context.Context, host string, _ int) ([]string, error) {
		resolveCalls++
		if host == "first.example" {
			cancel()
			// 返回成功结果，确保覆盖“解析成功但已取消”的复查分支。
			return []string{"1.2.3.4"}, nil
		}
		return []string{"5.6.7.8"}, nil
	}
	progressCalls := 0
	eps := []Endpoint{
		{Host: "first.example", Port: 443, OriginalInput: "first.example"},
		{Host: "second.example", Port: 443, OriginalInput: "second.example"},
	}
	got, err := resolveEndpointsWithProgress(ctx, eps, 5, resolve, func(int, int) {
		progressCalls++
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if len(got) != 0 {
		t.Fatalf("取消应返回空结果，实际 %+v", got)
	}
	if resolveCalls != 1 {
		t.Fatalf("取消后不应继续解析后续端点，实际 resolve 调用 %d 次", resolveCalls)
	}
	if progressCalls != 0 {
		t.Fatalf("取消后不应上报进度，实际回调 %d 次", progressCalls)
	}
}

// TestResolveEndpointsWithProgressNil 验证 onProgress 为 nil 时行为与无进度版本一致。
func TestResolveEndpointsWithProgressNil(t *testing.T) {
	got, err := ResolveEndpointsWithProgress(context.Background(), nil, []Endpoint{
		{Host: "2001:0db8::1", Port: 443, OriginalInput: "orig-v6"},
	}, 10, nil)
	if err != nil {
		t.Fatalf("ResolveEndpointsWithProgress 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{{Host: "2001:db8::1", Port: 443, OriginalInput: "orig-v6"}})
}

// TestParseNSBInputsFullWidthSeparators 验证全角冒号/逗号/井号与行内 # 分隔。
func TestParseNSBInputsFullWidthSeparators(t *testing.T) {
	content := "1.1.1.1：2053\n2.2.2.2，3080\n3.3.3.3＃443\n4.4.4.4#8443\nhost.example＃9053\n"
	got, err := ParseNSBInputs([]byte(content), 80)
	if err != nil {
		t.Fatalf("ParseNSBInputs 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{
		{Host: "1.1.1.1", Port: 2053, OriginalInput: "1.1.1.1"},
		{Host: "2.2.2.2", Port: 3080, OriginalInput: "2.2.2.2"},
		{Host: "3.3.3.3", Port: 443, OriginalInput: "3.3.3.3"},
		{Host: "4.4.4.4", Port: 8443, OriginalInput: "4.4.4.4"},
		{Host: "host.example", Port: 9053, OriginalInput: "host.example"},
	})
}

// TestParseNSBInputsFullWidthSpace 验证全角空格 U+3000 作为 host/port 分隔符（含多处与首尾）。
func TestParseNSBInputsFullWidthSpace(t *testing.T) {
	content := "1.1.1.1　2053\n　2.2.2.2　3080　\n3.3.3.3\t443\nhost.example　9053\n"
	got, err := ParseNSBInputs([]byte(content), 80)
	if err != nil {
		t.Fatalf("ParseNSBInputs 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{
		{Host: "1.1.1.1", Port: 2053, OriginalInput: "1.1.1.1"},
		{Host: "2.2.2.2", Port: 3080, OriginalInput: "2.2.2.2"},
		{Host: "3.3.3.3", Port: 443, OriginalInput: "3.3.3.3"},
		{Host: "host.example", Port: 9053, OriginalInput: "host.example"},
	})
}

// TestParseNSBInputsDomainNormalization 验证域名小写、去尾点与 IP 规范化。
func TestParseNSBInputsDomainNormalization(t *testing.T) {
	content := "EXAMPLE.com.\n2001:0DB8::1\n"
	got, err := ParseNSBInputs([]byte(content), 443)
	if err != nil {
		t.Fatalf("ParseNSBInputs 失败: %v", err)
	}
	assertEndpoints(t, got, []Endpoint{
		{Host: "example.com", Port: 443, OriginalInput: "example.com"},
		{Host: "2001:db8::1", Port: 443, OriginalInput: "2001:db8::1"},
	})
}

// TestResolveEndpointsCancelDuringResolve 验证解析过程中取消返回 ctx.Err()。
func TestResolveEndpointsCancelDuringResolve(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resolve := func(context.Context, string, int) ([]string, error) {
		cancel()
		return nil, errors.New("boom")
	}
	got, err := resolveEndpoints(ctx, []Endpoint{{Host: "x.example", Port: 80, OriginalInput: "x.example"}}, 5, resolve)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if len(got) != 0 {
		t.Fatalf("取消应返回空结果，实际 %+v", got)
	}
}
