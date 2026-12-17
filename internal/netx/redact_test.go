package netx

import "testing"

// TestRedactURLUserinfo 验证多 URL userinfo 剥离与非 URL 文本保持不变。
func TestRedactURLUserinfo(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// in 是输入文本。
		in string
		// want 是脱敏后的文本。
		want string
	}{
		{
			name: "单个 URL",
			in:   "Get \"https://user:pass@host/x\": boom",
			want: "Get \"https://host/x\": boom",
		},
		{
			name: "多个 URL 全部剥离",
			in:   "a https://u1:p1@h1/a b http://u2:p2@h2/b c",
			want: "a https://h1/a b http://h2/b c",
		},
		{
			name: "仅用户名",
			in:   "socks5://alice@127.0.0.1:1080",
			want: "socks5://127.0.0.1:1080",
		},
		{
			name: "非 URL 文本不变",
			in:   "user:pass@host 不是 URL，mail a@b.com 保持",
			want: "user:pass@host 不是 URL，mail a@b.com 保持",
		},
		{
			name: "空串",
			in:   "",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactURLUserinfo(tc.in); got != tc.want {
				t.Fatalf("RedactURLUserinfo(%q) = %q，期望 %q", tc.in, got, tc.want)
			}
		})
	}
}
