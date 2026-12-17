package scan

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// TestBytesSource 验证内存来源原样返回。
func TestBytesSource(t *testing.T) {
	src := BytesSource([]byte("1.1.1.1\n"))
	got, err := src.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if string(got) != "1.1.1.1\n" {
		t.Fatalf("内容 = %q, want %q", got, "1.1.1.1\n")
	}
}

// TestFileSource 验证本地文件来源读取。
func TestFileSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte("2.2.2.2\n"), 0o600); err != nil {
		t.Fatalf("准备文件失败: %v", err)
	}
	got, err := FileSource(path).Load(context.Background())
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if string(got) != "2.2.2.2\n" {
		t.Fatalf("内容 = %q", got)
	}
}

// TestFileSourceMissing 验证文件缺失时返回错误。
func TestFileSourceMissing(t *testing.T) {
	if _, err := FileSource(filepath.Join(t.TempDir(), "none.txt")).Load(context.Background()); err == nil {
		t.Fatal("缺失文件应返回错误")
	}
}

// TestFileSourceCanceled 验证已取消 context 优先返回取消错误。
func TestFileSourceCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := FileSource("whatever").Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
}

// TestFileOrURLSourceLocalHit 验证本地存在时不发起网络请求。
func TestFileOrURLSourceLocalHit(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("remote\n"))
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte("local\n"), 0o600); err != nil {
		t.Fatalf("准备文件失败: %v", err)
	}
	src := FileOrURLSource{LocalPath: path, URL: srv.URL, Cache: true}
	got, err := src.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if string(got) != "local\n" {
		t.Fatalf("内容 = %q, want local", got)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("本地命中不应请求远端，实际请求 %d 次", n)
	}
}

// TestFileOrURLSourceDownloadAndCache 验证缺失时下载并写回缓存。
func TestFileOrURLSourceDownloadAndCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("1.1.1.0/24\n"))
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "cache.txt")
	src := FileOrURLSource{LocalPath: path, URL: srv.URL, Cache: true}
	got, err := src.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if string(got) != "1.1.1.0/24\n" {
		t.Fatalf("内容 = %q", got)
	}
	cached, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("缓存未写入: %v", err)
	}
	if string(cached) != string(got) {
		t.Fatalf("缓存内容 = %q, want %q", cached, got)
	}
}

// TestBytesSourceCanceled 验证已取消 context 优先返回取消错误。
func TestBytesSourceCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := BytesSource([]byte("data")).Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
}

// TestWriteFileAtomicReplace 验证原子替换既有文件、权限 0644 且不残留临时文件。
func TestWriteFileAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cache.txt")
	if err := os.WriteFile(path, []byte("old-content-that-is-longer\n"), 0o600); err != nil {
		t.Fatalf("准备目标失败: %v", err)
	}
	if err := writeFileAtomic(path, []byte("new-content\n")); err != nil {
		t.Fatalf("writeFileAtomic 失败: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取目标失败: %v", err)
	}
	if string(got) != "new-content\n" {
		t.Fatalf("内容 = %q, want new-content", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("权限 = %o, want 644", perm)
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, ".ips-*.tmp")); len(matches) != 0 {
		t.Fatalf("残留临时文件: %v", matches)
	}
}

// TestFileOrURLSourceCacheWriteError 验证缓存写入失败返回错误且目标不存在。
func TestFileOrURLSourceCacheWriteError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("data"))
	}))
	defer srv.Close()

	// 目标父目录不存在：读取判为“不存在”并下载，随后原子写失败。
	path := filepath.Join(t.TempDir(), "no-such-dir", "cache.txt")
	_, err := (FileOrURLSource{LocalPath: path, URL: srv.URL, Cache: true}).Load(context.Background())
	if err == nil || !strings.Contains(err.Error(), "缓存 IP 列表失败") {
		t.Fatalf("错误 = %v, want 缓存写入失败", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("写入失败后目标不应存在，stat err = %v", statErr)
	}
}

// TestWriteFileAtomicRenameFailureCleansTemp 验证 Rename 失败时清理临时文件。
func TestWriteFileAtomicRenameFailureCleansTemp(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("准备目录失败: %v", err)
	}
	// 目标为目录，rename(普通文件→目录) 必然失败。
	if err := writeFileAtomic(target, []byte("x")); err == nil {
		t.Fatal("Rename 到目录应失败")
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, ".ips-*.tmp")); len(matches) != 0 {
		t.Fatalf("失败后残留临时文件: %v", matches)
	}
}

// TestFileOrURLSourceNoCache 验证 Cache=false 时不写回本地。
func TestFileOrURLSourceNoCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("data"))
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "nocache.txt")
	_, err := (FileOrURLSource{LocalPath: path, URL: srv.URL}).Load(context.Background())
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("未开启缓存不应写文件，stat err = %v", statErr)
	}
}

// TestFileOrURLSourceDownloadAtLimit 验证响应体恰好等于上限时正常下载并缓存。
func TestFileOrURLSourceDownloadAtLimit(t *testing.T) {
	body := strings.Repeat("a", maxIPListBytes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "at-limit.txt")
	got, err := (FileOrURLSource{LocalPath: path, URL: srv.URL, Cache: true}).Load(context.Background())
	if err != nil {
		t.Fatalf("恰好等于上限应成功，err = %v", err)
	}
	if len(got) != maxIPListBytes {
		t.Fatalf("内容长度 = %d, want %d", len(got), maxIPListBytes)
	}
	cached, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("缓存未写入: %v", err)
	}
	if len(cached) != maxIPListBytes {
		t.Fatalf("缓存长度 = %d, want %d", len(cached), maxIPListBytes)
	}
}

// TestFileOrURLSourceDownloadOverLimit 验证响应体超过上限时返回可读错误且不写缓存。
func TestFileOrURLSourceDownloadOverLimit(t *testing.T) {
	body := strings.Repeat("a", maxIPListBytes+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "over-limit.txt")
	_, err := (FileOrURLSource{LocalPath: path, URL: srv.URL, Cache: true}).Load(context.Background())
	if err == nil || !strings.Contains(err.Error(), "超过 8 MiB 上限") {
		t.Fatalf("错误 = %v, want 超过上限", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("超限时不应写缓存，stat err = %v", statErr)
	}
}

// TestFileOrURLSourceErrors 覆盖远端非 2xx、缺少 URL、读取本地失败。
func TestFileOrURLSourceErrors(t *testing.T) {
	t.Run("非 2xx", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()
		path := filepath.Join(t.TempDir(), "missing.txt")
		if _, err := (FileOrURLSource{LocalPath: path, URL: srv.URL}).Load(context.Background()); err == nil ||
			!strings.Contains(err.Error(), "非 2xx") {
			t.Fatalf("错误 = %v, want 非 2xx", err)
		}
	})

	t.Run("缺少 URL", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.txt")
		if _, err := (FileOrURLSource{LocalPath: path}).Load(context.Background()); err == nil {
			t.Fatal("缺少 URL 应返回错误")
		}
	})

	t.Run("读取本地失败", func(t *testing.T) {
		dir := t.TempDir()
		// 以目录冒充文件，触发非 ErrNotExist 的读取错误。
		if _, err := (FileOrURLSource{LocalPath: dir, URL: "http://example.invalid"}).Load(context.Background()); err == nil {
			t.Fatal("读取目录应返回错误")
		}
	})
}
