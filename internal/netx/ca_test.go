package netx

import (
	"crypto/x509"
	"testing"
)

// newEmbeddedTestPool 从内嵌 PEM 构造证书池供测试辅助使用。
//
// 证书文件由 scripts/fetch-ca.sh 在测试前准备；解析失败说明文件缺失或损坏，直接
// 判定测试失败。本辅助不做网络访问。
func newEmbeddedTestPool(t *testing.T) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(embeddedCA) {
		t.Fatal("内嵌 CA 无法解析，请先执行 ./scripts/fetch-ca.sh --force")
	}
	return pool
}

// stubEmbeddedParser 临时替换 parseEmbeddedRootCAs seam 并清空证书池缓存。
//
// 测试结束自动恢复原实现并再次清空缓存，避免跨用例污染。非并发安全，仅用于
// 串行测试用例。
func stubEmbeddedParser(t *testing.T, parse func() *x509.CertPool) {
	t.Helper()
	oldParse := parseEmbeddedRootCAs
	parseEmbeddedRootCAs = parse
	resetRootCAPoolCache()
	t.Cleanup(func() {
		parseEmbeddedRootCAs = oldParse
		resetRootCAPoolCache()
	})
}

// TestEmbeddedCAParses 确认内嵌证书文件有效且至少含一张证书。
func TestEmbeddedCAParses(t *testing.T) {
	pool := newEmbeddedTestPool(t)
	if len(pool.Subjects()) == 0 {
		t.Fatal("内嵌 CA 证书池不应为空")
	}
}

// TestRootCAPoolUsesEmbeddedOnly 验证 rootCAPool 始终解析内嵌 CA 且返回同一池。
func TestRootCAPoolUsesEmbeddedOnly(t *testing.T) {
	embedded := newEmbeddedTestPool(t)
	calls := 0
	stubEmbeddedParser(t, func() *x509.CertPool {
		calls++
		return embedded
	})

	first := rootCAPool()
	second := rootCAPool()
	if first != embedded || second != embedded {
		t.Fatal("rootCAPool 应返回内嵌 CA 证书池")
	}
	if calls != 1 {
		t.Fatalf("内嵌 CA 应只解析一次，实际 %d 次", calls)
	}
}

// TestRootCAPoolUnavailable 验证内嵌 CA 解析失败时返回非 nil 空池且缓存该结果。
//
// 关键不变量：即使解析失败，rootCAPool 也必须返回非 nil 的 *x509.CertPool，避免
// tls.Config.RootCAs=nil 触发 Go 静默回退系统根证书；空池使验证必然失败（失败即
// 关闭）。
func TestRootCAPoolUnavailable(t *testing.T) {
	calls := 0
	stubEmbeddedParser(t, func() *x509.CertPool {
		calls++
		return nil
	})

	first := rootCAPool()
	if first == nil {
		t.Fatal("内嵌 CA 不可用时应返回非 nil 空池，实际为 nil")
	}
	if n := len(first.Subjects()); n != 0 {
		t.Fatalf("内嵌 CA 不可用时应返回空池，实际含 %d 张证书", n)
	}
	second := rootCAPool()
	if second == nil {
		t.Fatal("缓存后仍应返回非 nil 空池，实际为 nil")
	}
	if first != second {
		t.Fatal("缓存后应返回同一空池实例")
	}
	if calls != 1 {
		t.Fatalf("内嵌 CA 应只解析一次，实际 %d 次", calls)
	}
}
