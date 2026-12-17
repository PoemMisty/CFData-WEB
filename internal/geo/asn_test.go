package geo

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestOpenASNMissing 验证打开不存在的数据库路径返回错误。
func TestOpenASNMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.mmdb")
	if _, err := OpenASN(path); err == nil {
		t.Fatal("OpenASN 缺失文件应返回错误")
	}
}

// TestASNReaderNilAndClosed 验证 nil/空 reader 的查询与幂等 Close。
func TestASNReaderNilAndClosed(t *testing.T) {
	var nilReader *ASNReader
	if _, _, ok := nilReader.Lookup("1.1.1.1"); ok {
		t.Fatal("nil 接收者 Lookup 应返回 false")
	}
	if _, _, ok := nilReader.LookupIP(nil); ok {
		t.Fatal("nil 接收者 LookupIP(nil) 应返回 false")
	}
	if err := nilReader.Close(); err != nil {
		t.Fatalf("nil 接收者 Close 应返回 nil: %v", err)
	}

	empty := &ASNReader{}
	if _, _, ok := empty.Lookup("not-an-ip"); ok {
		t.Fatal("非法 IP 应返回 false")
	}
	if _, _, ok := empty.Lookup("1.1.1.1"); ok {
		t.Fatal("reader 为空时 Lookup 应返回 false")
	}
	if _, _, ok := empty.LookupIP(nil); ok {
		t.Fatal("LookupIP(nil) 应返回 false")
	}
	if err := empty.Close(); err != nil {
		t.Fatalf("空 reader 首次 Close 应返回 nil: %v", err)
	}
	if err := empty.Close(); err != nil {
		t.Fatalf("空 reader 重复 Close 应返回 nil: %v", err)
	}
}

// TestASNReaderAgainstAsset 在本地 ASN 库存在时校验 1.1.1.1 的 ASN 结果。
// 该文件体积较大且不入库，缺失时自动跳过。
func TestASNReaderAgainstAsset(t *testing.T) {
	path := asnAssetPath()
	if _, err := os.Stat(path); err != nil {
		t.Skipf("ASN 资产不存在，跳过: %v", err)
	}
	reader, err := OpenASN(path)
	if err != nil {
		t.Fatalf("OpenASN 失败: %v", err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("Close 失败: %v", err)
		}
	}()

	number, org, ok := reader.Lookup("1.1.1.1")
	if !ok {
		t.Fatal("Lookup(1.1.1.1) 应返回结果")
	}
	if number != "AS13335" {
		t.Fatalf("Lookup(1.1.1.1) number = %q, want AS13335", number)
	}
	if org == "" {
		t.Fatal("Lookup(1.1.1.1) org 不应为空")
	}
}

// asnAssetPath 返回本地 ASN 资产路径。
func asnAssetPath() string {
	path, err := filepath.Abs(filepath.Join("..", "..", "assets", DefaultASNFilename))
	if err != nil {
		return filepath.Join("..", "..", "assets", DefaultASNFilename)
	}
	return path
}

// readASNAsset 读取本地 ASN 资产字节；资产缺失时跳过当前测试。
// 说明：GeoLite2-ASN.mmdb 体积大且不入库，CI 无该资产时用例会 t.Skip。
func readASNAsset(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(asnAssetPath())
	if err != nil {
		t.Skipf("ASN 资产不存在，跳过: %v", err)
	}
	return data
}

// TestEnsureASNFile 覆盖已存在、缺失且无 fetch、下载成功、下载失败与内容非法。
func TestEnsureASNFile(t *testing.T) {
	ctx := context.Background()

	t.Run("文件存在直接返回", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), DefaultASNFilename)
		// 已存在文件不会触发校验，用任意内容即可。
		if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
			t.Fatalf("写入测试文件失败: %v", err)
		}
		if err := EnsureASNFile(ctx, path, nil); err != nil {
			t.Fatalf("文件存在时应返回 nil: %v", err)
		}
	})

	t.Run("缺失且 fetch 为 nil 报错", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), DefaultASNFilename)
		if err := EnsureASNFile(ctx, path, nil); err == nil {
			t.Fatal("缺失且 fetch 为 nil 应返回错误")
		}
	})

	t.Run("下载成功并写回", func(t *testing.T) {
		payload := readASNAsset(t)
		path := filepath.Join(t.TempDir(), DefaultASNFilename)
		var gotURL string
		fetch := func(_ context.Context, url string) ([]byte, error) {
			gotURL = url
			return payload, nil
		}
		if err := EnsureASNFile(ctx, path, fetch); err != nil {
			t.Fatalf("EnsureASNFile 失败: %v", err)
		}
		if gotURL != DefaultASNDownloadURL {
			t.Fatalf("fetch URL = %q, want %q", gotURL, DefaultASNDownloadURL)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("读取写回文件失败: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("写回内容与合法资产不一致")
		}
	})

	t.Run("下载失败上抛", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), DefaultASNFilename)
		sentinel := errors.New("download boom")
		fetch := func(context.Context, string) ([]byte, error) {
			return nil, sentinel
		}
		if err := EnsureASNFile(ctx, path, fetch); !errors.Is(err, sentinel) {
			t.Fatalf("错误应包含 sentinel，实际 %v", err)
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("下载失败不应写回文件，stat err=%v", statErr)
		}
	})

	runEnsureASNInvalidPayloadCase(t, ctx)

	t.Run("下载内容为空不写回", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), DefaultASNFilename)
		fetch := func(context.Context, string) ([]byte, error) {
			return nil, nil
		}
		if err := EnsureASNFile(ctx, path, fetch); err == nil {
			t.Fatal("空内容应返回错误")
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("空内容不应写回文件，stat err=%v", statErr)
		}
	})
}

// runEnsureASNInvalidPayloadCase 覆盖下载内容非法时不写回文件的子用例。
func runEnsureASNInvalidPayloadCase(t *testing.T, ctx context.Context) {
	t.Helper()
	t.Run("下载内容非法不写回", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), DefaultASNFilename)
		fetch := func(context.Context, string) ([]byte, error) {
			return []byte("this-is-not-an-mmdb"), nil
		}
		if err := EnsureASNFile(ctx, path, fetch); err == nil {
			t.Fatal("非法 mmdb 内容应返回错误")
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("非法内容不应写回文件，stat err=%v", statErr)
		}
	})
}

// TestASNReaderConcurrentLookupAndClose 验证查询与 Close 并发互斥安全。
// 依赖 assets/GeoLite2-ASN.mmdb（该文件不入库，CI 无资产时 t.Skip）。
func TestASNReaderConcurrentLookupAndClose(t *testing.T) {
	path := asnAssetPath()
	if _, err := os.Stat(path); err != nil {
		t.Skipf("ASN 资产不存在，跳过: %v", err)
	}
	reader, err := OpenASN(path)
	if err != nil {
		t.Fatalf("OpenASN 失败: %v", err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Errorf("Close 失败: %v", err)
		}
	})

	const n = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 500; j++ {
				reader.Lookup("1.1.1.1")
				reader.LookupIP(net.ParseIP("8.8.8.8"))
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_ = reader.Close()
	}()
	close(start)
	wg.Wait()
}

// TestASNReaderZeroValueConcurrent 验证 nil 与零值接收者在并发
// Lookup/LookupIP/Close 下均安全（无 panic、无竞态）。
func TestASNReaderZeroValueConcurrent(t *testing.T) {
	var nilReader *ASNReader
	empty := &ASNReader{}

	const n = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			var r *ASNReader = empty
			if idx%2 == 0 {
				r = nilReader
			}
			for j := 0; j < 200; j++ {
				r.Lookup("1.1.1.1")
				r.LookupIP(net.ParseIP("1.1.1.1"))
				_ = r.Close()
			}
		}(i)
	}
	close(start)
	wg.Wait()
}
