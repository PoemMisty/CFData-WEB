package runtimepath

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestBaseDir 验证基准目录非空、已清理，且在当前平台符合约定来源。
func TestBaseDir(t *testing.T) {
	got := BaseDir()
	if got == "" {
		t.Fatal("BaseDir() 不应返回空字符串")
	}
	if got != filepath.Clean(got) {
		t.Fatalf("BaseDir() = %q 未经 Clean", got)
	}
	if runtime.GOOS == "android" {
		wd, err := os.Getwd()
		if err == nil {
			if want := filepath.Clean(wd); got != want {
				t.Fatalf("Android BaseDir() = %q，期望 cwd %q", got, want)
			}
		}
		return
	}
	exe, err := os.Executable()
	if err == nil {
		if want := filepath.Clean(filepath.Dir(exe)); got != want {
			t.Fatalf("BaseDir() = %q，期望可执行文件目录 %q", got, want)
		}
	}
}

// TestResolve 覆盖空路径、绝对路径、相对路径与清理规则。
func TestResolve(t *testing.T) {
	base := BaseDir()
	cases := []struct {
		name string
		path string
		want string
	}{
		{name: "空串", path: "", want: ""},
		{name: "全空白", path: "   ", want: ""},
		{name: "相对文件名", path: ConfigFilename, want: filepath.Join(base, ConfigFilename)},
		{name: "相对子路径", path: "assets/locations.json", want: filepath.Join(base, "assets", "locations.json")},
		{name: "相对路径清理", path: "./a/../b.txt", want: filepath.Join(base, "b.txt")},
		{name: "绝对路径保留", path: "/tmp/a/../b.txt", want: filepath.Clean("/tmp/a/../b.txt")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Resolve(tc.path); got != tc.want {
				t.Fatalf("Resolve(%q) = %q，期望 %q", tc.path, got, tc.want)
			}
		})
	}
}

// TestPath 验证 Path 的基准目录拼接与无参数行为。
func TestPath(t *testing.T) {
	base := BaseDir()
	if got := Path(); got != base {
		t.Fatalf("Path() = %q，期望 BaseDir %q", got, base)
	}
	if got, want := Path("assets", "GeoLite2-ASN.mmdb"), filepath.Join(base, "assets", "GeoLite2-ASN.mmdb"); got != want {
		t.Fatalf("Path(...) = %q，期望 %q", got, want)
	}
	if got, want := Path(ConfigFilename), filepath.Join(base, ConfigFilename); got != want {
		t.Fatalf("Path(filename) = %q，期望 %q", got, want)
	}
}
