package geo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// 数据中心位置数据的内置来源与默认文件名。
const (
	// DefaultLocationsURL 是 CF 数据中心位置数据的默认下载地址。
	// 该地址由社区维护，返回 []model.Location 形式的 JSON。
	DefaultLocationsURL = "https://ip.609909.xyz/locations.json"
	// DefaultLocationsFilename 是本地位置数据的默认文件名，通常位于 assets/。
	DefaultLocationsFilename = "locations.json"
)

// Locations 是数据中心位置查询表。
//
// 内部使用 map + sync.RWMutex：构造后视为只读，查询并发安全；
// 保留写锁是为了未来支持热更新时仍能保证一致性。nil 接收者的查询/长度
// 方法均安全，返回未命中或 0。
type Locations struct {
	mu    sync.RWMutex
	items map[string]model.Location
}

// NewLocations 基于给定映射构造查询表。
//
// 会复制输入映射，避免调用方后续修改影响内部状态；优先使用 Location.Iata
// 作为键，若其为空则回退到映射键；最终键与 Location.Iata 都规范化为大写
// 去空白，二者均为空时跳过。m 为 nil 时返回空表。
func NewLocations(m map[string]model.Location) *Locations {
	items := make(map[string]model.Location, len(m))
	for mapKey, loc := range m {
		key := normalizeIATA(loc.Iata)
		if key == "" {
			key = normalizeIATA(mapKey)
		}
		if key == "" {
			continue
		}
		loc.Iata = key
		items[key] = loc
	}
	return &Locations{items: items}
}

// ParseLocations 把 JSON 数据解析为以规范化 IATA 为键的位置映射。
//
// 输入应为 []model.Location；空数据、空白数据、非法 JSON 或顶层 null 返回
// 错误（顶层 null 不会被静默当作空列表）。数组中的 null 元素会解析为零值并
// 因空 IATA 被跳过。IATA 会统一转为大写并去除首尾空白，空 IATA 跳过，重复
// IATA 后者覆盖前者。返回的映射非 nil（即使数组为空）。
func ParseLocations(data []byte) (map[string]model.Location, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("locations 数据为空")
	}
	// 顶层 null 会被 json.Unmarshal 静默解析为 nil 切片；这里显式拒绝，
	// 与 config 包拒绝顶层 null 的行为保持一致。
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("locations 顶层不能为 null")
	}
	var list []model.Location
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("解析 locations JSON 失败: %w", err)
	}
	result := make(map[string]model.Location, len(list))
	for _, loc := range list {
		key := normalizeIATA(loc.Iata)
		if key == "" {
			continue
		}
		loc.Iata = key
		result[key] = loc
	}
	return result, nil
}

// LoadLocationsFile 从本地文件加载位置数据。
//
// 文件不存在时返回的错误可用 errors.Is(err, os.ErrNotExist) 判定；
// 读取或解析失败均返回带路径的错误，不在本包内打印或退出。
func LoadLocationsFile(path string) (*Locations, error) {
	path = runtimepath.Resolve(path)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("locations 文件不存在 %s: %w", path, err)
		}
		return nil, fmt.Errorf("读取 locations 文件失败 %s: %w", path, err)
	}
	m, err := ParseLocations(data)
	if err != nil {
		return nil, fmt.Errorf("解析 locations 文件失败 %s: %w", path, err)
	}
	return NewLocations(m), nil
}

// LoadOrDownloadLocations 从本地文件加载位置数据；文件缺失时通过 fetch 下载。
//
// 行为：
//   - 文件存在：直接读取并解析，不调用 fetch；
//   - 文件缺失（os.ErrNotExist）：调用 fetch(ctx, DefaultLocationsURL)，
//     先解析成功再以原子方式写回 path（权限 0644，非敏感数据），最后返回；
//   - 文件缺失且 fetch 为 nil：返回错误；
//   - fetch 或解析失败：原样包装后上抛，不写回损坏数据。
//
// 本函数不打印日志、不退出进程，降级策略由调用方决定。
func LoadOrDownloadLocations(ctx context.Context, path string, fetch func(ctx context.Context, url string) ([]byte, error)) (*Locations, error) {
	path = runtimepath.Resolve(path)
	data, err := os.ReadFile(path)
	if err == nil {
		m, parseErr := ParseLocations(data)
		if parseErr != nil {
			return nil, fmt.Errorf("解析 locations 文件失败 %s: %w", path, parseErr)
		}
		return NewLocations(m), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取 locations 文件失败 %s: %w", path, err)
	}
	if fetch == nil {
		return nil, fmt.Errorf("locations 文件不存在且未提供下载函数: %s", path)
	}
	data, err = fetch(ctx, DefaultLocationsURL)
	if err != nil {
		return nil, fmt.Errorf("下载 locations 数据失败: %w", err)
	}
	m, err := ParseLocations(data)
	if err != nil {
		return nil, fmt.Errorf("解析下载的 locations 数据失败: %w", err)
	}
	if err := writeFileAtomic(path, data, 0o644); err != nil {
		return nil, fmt.Errorf("保存 locations 文件失败 %s: %w", path, err)
	}
	return NewLocations(m), nil
}

// Lookup 按 IATA 查询数据中心位置。
//
// 查询键会统一大写并去除首尾空白。nil 接收者、空 IATA 或未命中均返回
// (model.Location{}, false)。查询受读锁保护，可并发调用。
func (l *Locations) Lookup(iata string) (model.Location, bool) {
	if l == nil {
		return model.Location{}, false
	}
	key := normalizeIATA(iata)
	if key == "" {
		return model.Location{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	loc, ok := l.items[key]
	return loc, ok
}

// Len 返回已加载的数据中心数量；nil 接收者返回 0。
func (l *Locations) Len() int {
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.items)
}

// normalizeIATA 把 IATA 代码规范化为大写并去除首尾空白。
func normalizeIATA(iata string) string {
	return strings.ToUpper(strings.TrimSpace(iata))
}
