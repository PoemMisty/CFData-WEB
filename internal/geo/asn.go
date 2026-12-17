package geo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang"

	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// ASN 数据库的默认文件名与下载地址。
const (
	// DefaultASNFilename 是本地 GeoLite2 ASN 数据库的默认文件名。
	// 该文件体积较大，不入库，由运行期下载或 CI 提供。
	DefaultASNFilename = "GeoLite2-ASN.mmdb"
	// DefaultASNDownloadURL 是 GeoLite2 ASN 数据库的默认下载地址。
	DefaultASNDownloadURL = "https://jsd.onmicrosoft.cn/gh/seketiti/GeoLiet2@release/GeoLite2-ASN.mmdb"
)

// asnRecord 是 maxminddb 中 ASN 记录的最小投影。
type asnRecord struct {
	// AutonomousSystemNumber 是自治系统编号。
	AutonomousSystemNumber uint `maxminddb:"autonomous_system_number"`
	// AutonomousSystemOrganization 是自治系统组织名。
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

// ASNReader 封装 GeoLite2 ASN 数据库读取器。
//
// maxminddb.Reader 本身支持并发查询；额外使用 RWMutex 是为了让 Close 与
// 查询互斥，保证 Close 返回后不会再有进行中的查询访问已关闭的 reader。
// Close 之后 reader 置为 nil，后续查询返回未命中。零值或 nil 接收者安全。
type ASNReader struct {
	mu     sync.RWMutex
	reader *maxminddb.Reader
}

// OpenASN 打开指定路径的 ASN 数据库文件。
//
// 文件不存在或格式非法时返回带路径的错误，不在本包内打印或退出。
func OpenASN(path string) (*ASNReader, error) {
	path = runtimepath.Resolve(path)
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开 ASN 数据库失败 %s: %w", path, err)
	}
	return &ASNReader{reader: reader}, nil
}

// Lookup 按 IP 文本查询 ASN 编号与组织名。
//
// ipText 会去除首尾空白；net.ParseIP 失败、reader 为空（含 Close 后）、
// 查询出错，或 ASN 编号为 0 且组织名为空时返回 ok=false。
// 否则编号格式化为 "AS<number>" 并返回组织名。并发安全。
func (r *ASNReader) Lookup(ipText string) (number string, org string, ok bool) {
	ip := net.ParseIP(strings.TrimSpace(ipText))
	if ip == nil {
		return "", "", false
	}
	return r.LookupIP(ip)
}

// LookupIP 按 net.IP 查询 ASN 编号与组织名。
//
// nil 接收者、nil IP、reader 为空或查询失败均返回 ok=false。
// 并发安全；Close 进行中会被写锁阻塞，Close 之后返回 ok=false。
func (r *ASNReader) LookupIP(ip net.IP) (number string, org string, ok bool) {
	if r == nil || ip == nil {
		return "", "", false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.reader == nil {
		return "", "", false
	}
	var record asnRecord
	if err := r.reader.Lookup(ip, &record); err != nil {
		return "", "", false
	}
	if record.AutonomousSystemNumber == 0 && record.AutonomousSystemOrganization == "" {
		return "", "", false
	}
	return fmt.Sprintf("AS%d", record.AutonomousSystemNumber), record.AutonomousSystemOrganization, true
}

// Close 关闭底层数据库。
//
// nil 接收者或重复调用均安全；关闭后 reader 被置空，后续查询返回未命中。
// 若底层 Close 报错则返回该错误，但无论成功与否都会释放引用。
func (r *ASNReader) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reader == nil {
		return nil
	}
	err := r.reader.Close()
	r.reader = nil
	if err != nil {
		return fmt.Errorf("关闭 ASN 数据库失败: %w", err)
	}
	return nil
}

// EnsureASNFile 确保 ASN 数据库文件存在。
//
// 文件已存在直接返回 nil，不调用 fetch；文件缺失时调用
// fetch(ctx, DefaultASNDownloadURL) 下载，下载内容会先用 maxminddb.FromBytes
// 校验是否为合法 mmdb，校验通过后才以原子方式写回 path（权限 0644，非敏感
// 数据）。这样可避免把错误页/截断内容写入后污染后续查询。fetch 为 nil 且文件
// 缺失、下载失败、内容为空或非法、写入失败均返回错误，不在本包内打印或退出。
func EnsureASNFile(ctx context.Context, path string, fetch func(ctx context.Context, url string) ([]byte, error)) error {
	path = runtimepath.Resolve(path)
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查 ASN 文件失败 %s: %w", path, err)
	}
	if fetch == nil {
		return fmt.Errorf("ASN 文件不存在且未提供下载函数: %s", path)
	}
	data, err := fetch(ctx, DefaultASNDownloadURL)
	if err != nil {
		return fmt.Errorf("下载 ASN 数据库失败: %w", err)
	}
	// 写入前校验内容：空数据或非法 mmdb 直接报错，绝不落盘。
	if len(data) == 0 {
		return errors.New("下载的 ASN 数据库内容为空")
	}
	reader, err := maxminddb.FromBytes(data)
	if err != nil {
		return fmt.Errorf("下载的 ASN 数据库内容无效: %w", err)
	}
	_ = reader.Close()
	if err := writeFileAtomic(path, data, 0o644); err != nil {
		return fmt.Errorf("保存 ASN 数据库失败 %s: %w", path, err)
	}
	return nil
}
