package proxycfg

import (
	"errors"
	"net/url"
	"sync"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// Manager 持有管理面代理的运行期值，实例级并发安全。
//
// 字段只有读锁保护下的归一化完整 URL 字符串；空字符串表示“当前无代理”。
// Manager 不负责把代理注入 HTTP client（该职责由 `transport/ws` 的
// `managementHTTPClient` 消费，M5e 已落地），也不与持久化配置
// 自动同步：运行期值仅在构造时按决策取初始种子，之后只由 Set 改变。
// 严禁在包级保存 Manager 或其它可变状态，调用方应通过构造注入复用同一实例。
type Manager struct {
	// mu 保护 value，读多写少使用 RWMutex；Get 持读锁，Set 持写锁。
	mu sync.RWMutex
	// value 是经 netx.ParseProxyURL 归一后的完整 URL，空串表示无代理。
	value string
}

// ResolveInitial 按“配置优先、环境兜底”的规则构造运行期 Manager。
//
// 参数：
//   - configProxy：持久化配置 network.proxy 的值；先经 netx.ParseProxyURL
//     归一，合法且非空时作为初始值并立即返回；
//   - env：环境代理提供者，通常为 netx.ProxyFromEnv；nil 视为没有环境代理；
//   - logf：可选日志回调（格式同 fmt.Printf）；nil 时静默。
//
// 错误语义：configProxy 为空或仅空白时视为未配置，直接尝试 env；configProxy
// 非法时**不阻断启动**，仅通过 logf 记录一条脱敏日志（错误文本来自
// netx.ParseProxyURL，已去除原始 URL/userinfo），随后回退 env；env 返回的 URL
// 同样重新经 netx.ParseProxyURL 归一，解析失败时同样记录脱敏日志并视为无代理。
// 两者都无时初始值为空字符串。
//
// 并发约束：返回的 *Manager 可被多个 goroutine 并发调用 Get/Set；本函数本身
// 只构造新实例，不读写包级状态。
func ResolveInitial(configProxy string, env func() *url.URL, logf func(string, ...any)) *Manager {
	m := &Manager{}
	if u, err := netx.ParseProxyURL(configProxy); err != nil {
		// 配置非法：按决策回退环境/空，且不阻断启动。ParseProxyURL 的错误
		// 已脱敏（不回显原始 URL/userinfo），可安全写入日志。
		if logf != nil {
			logf("管理面代理配置无效，已回退环境代理或空: %s", err.Error())
		}
	} else if u != nil {
		m.value = u.String()
		return m
	}

	if env == nil {
		return m
	}
	envURL := env()
	if envURL == nil {
		return m
	}
	// 环境值仍统一经 ParseProxyURL 归一，避免不同来源的 scheme 大小写或
	// socks5h 表示不一致；解析失败按无代理处理。
	parsed, err := netx.ParseProxyURL(envURL.String())
	if err != nil {
		// 环境代理非法同样不阻断启动；错误文本已由 netx 固定脱敏，可安全记录。
		if logf != nil {
			logf("管理面环境代理无效，已忽略: %s", err.Error())
		}
		return m
	}
	if parsed == nil {
		return m
	}
	m.value = parsed.String()
	return m
}

// Get 返回当前运行期代理的归一化完整 URL。
//
// 返回值可能是 http/https/socks5 协议，保留 userinfo；空字符串表示当前无代理。
// 读取持读锁，可被多个 goroutine 并发调用。m 为 nil 时安全返回空字符串。
func (m *Manager) Get() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.value
}

// Set 校验并更新运行期代理值。
//
// raw 先经 netx.ParseProxyURL 解析：
//   - 空串或仅空白：视为清除，内部值置为空字符串；
//   - 合法：保存归一化后的完整 URL（scheme 小写、socks5h→socks5、保留
//     userinfo）；
//   - 非法：返回脱敏错误且**不改变**当前值。
//
// 更新在写锁内完成，与 Get 并发安全。m 为 nil 时返回错误，便于装配期尽早
// 发现注入缺失。
func (m *Manager) Set(raw string) error {
	if m == nil {
		return errors.New("代理管理器不能为 nil")
	}
	u, err := netx.ParseProxyURL(raw)
	if err != nil {
		return err
	}
	value := ""
	if u != nil {
		value = u.String()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.value = value
	return nil
}
