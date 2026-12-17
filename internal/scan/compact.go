package scan

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/pool"
)

// compactSubnet 相关默认参数，与 legacy tasks_compact.go 保持一致。
const (
	// defaultCompactThreads 是精简时的默认并发数。
	defaultCompactThreads = 100
	// defaultCompactTimeout 是单次拨号的默认超时。
	defaultCompactTimeout = time.Second
	// defaultCompactPort 是默认拨号端口。
	defaultCompactPort = 80
	// defaultCompactMaxEmptyRounds 是默认的连续空轮上限。
	defaultCompactMaxEmptyRounds = 2
	// defaultCompactSeed 是未注入 RNG 时使用的固定种子，保证结果可复现。
	defaultCompactSeed = 1
	// compactOctetCount 是 IPv4 末位取值范围（0..255）。
	compactOctetCount = 256
)

// CompactOptions 是 IPv4 地址库精简参数。
type CompactOptions struct {
	// Source 是地址库输入，必填。
	Source Source
	// Threads 是并发拨号数；<=0 视为 100。
	Threads int
	// Timeout 是单次拨号超时；<=0 视为 1s。
	Timeout time.Duration
	// DialPort 是拨号端口；<=0 视为 80。
	DialPort int
	// MaxEmptyRounds 是连续无新命中的停止阈值；<=0 视为 2。
	MaxEmptyRounds int
	// Dialer 是可选的拨号器；nil 时使用带 Timeout、强制内置 DNS 的 netx.Dialer。
	Dialer *netx.Dialer
	// Rand 是可注入的随机源；nil 时使用固定默认种子。
	Rand *rand.Rand
	// OnProgress 是每轮进度回调（pass、done、total、累计 found）。由 pool 串行
	// 回调，实现必须快速返回且不得重入 RunCompactIPv4。
	OnProgress func(pass, done, total, found int)
	// OnHit 是命中回调（pass、连通 IP），可为 nil。可能与其他回调并发执行，
	// 实现需自行保证并发安全并快速返回。
	OnHit func(pass int, ip string)

	// dial 仅用于同包测试注入；nil 时回退到 Dialer 或 net.Dialer。
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// CompactResult 是精简结果。
type CompactResult struct {
	// Subnets 是保留的 a.b.c.0/24 子网，按四段数值升序；无命中时为空切片。
	Subnets []string
	// Rounds 是实际执行的轮数。
	Rounds int
}

// compactDialFunc 是拨号函数签名。
type compactDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// compactConfig 是归一化后的运行参数，仅在单次调用内可见。
type compactConfig struct {
	threads        int
	timeout        time.Duration
	port           int
	maxEmptyRounds int
	rng            *rand.Rand
	dial           compactDialFunc
	onProgress     func(pass, done, total, found int)
	onHit          func(pass int, ip string)
}

// compactSubnetState 是单个 /24 子网的扫描状态。
type compactSubnetState struct {
	// subnet 是规范化的 a.b.c.0/24。
	subnet string
	// usedIPs 记录已尝试过的末位 0..255。
	usedIPs map[int]bool
	// found 表示该 /24 已命中，不再参与后续轮次。
	found bool
}

// RunCompactIPv4 轮询精简 IPv4 地址库。
//
// 流程：读 Source → ParseIPList（丢弃非法行）→ 映射为去重的 /24 状态 → 每轮对
// 每个未命中且未试满 256 个末位的 /24 随机取一个未用末位 IP 并发拨号 DialPort，
// 任一 IP 连通即命中该 /24。连续 MaxEmptyRounds 轮无新命中即停止；无命中返回
// 空 Subnets（上层据此保留原库）。取消时返回已命中的部分结果与 ctx.Err()。
// 空输入返回空结果与 nil。本函数只返回子网列表，不写文件。
func RunCompactIPv4(ctx context.Context, opts CompactOptions) (CompactResult, error) {
	if opts.Source == nil {
		return CompactResult{}, fmt.Errorf("scan: compact Source 不能为空")
	}
	cfg := normalizeCompactOptions(opts)
	content, err := opts.Source.Load(ctx)
	if err != nil {
		return CompactResult{}, err
	}
	cidrs, _, err := ParseIPList(content)
	if err != nil {
		return CompactResult{}, err
	}
	states := initCompactSubnetStates(cidrs)
	valid := make(map[string]struct{})
	emptyRounds, rounds := 0, 0
	for pass := 1; ; pass++ {
		if err := ctx.Err(); err != nil {
			return buildCompactResult(valid, rounds), err
		}
		pending := collectPendingSubnets(states)
		if len(pending) == 0 {
			break
		}
		targets := generateOneIPPerPendingSubnet(pending, cfg.rng)
		if len(targets) == 0 {
			break
		}
		hits, runErr := scanCompactRound(ctx, cfg, pass, targets, len(valid))
		rounds = pass
		mergeCompactHits(states, valid, hits)
		if len(hits) == 0 {
			emptyRounds++
		} else {
			emptyRounds = 0
		}
		if runErr != nil {
			return buildCompactResult(valid, rounds), runErr
		}
		if emptyRounds >= cfg.maxEmptyRounds {
			break
		}
	}
	return buildCompactResult(valid, rounds), nil
}

// normalizeCompactOptions 填充默认值并解析拨号函数。
func normalizeCompactOptions(opts CompactOptions) compactConfig {
	cfg := compactConfig{
		threads:        opts.Threads,
		timeout:        opts.Timeout,
		port:           opts.DialPort,
		maxEmptyRounds: opts.MaxEmptyRounds,
		rng:            opts.Rand,
		onProgress:     opts.OnProgress,
		onHit:          opts.OnHit,
	}
	if cfg.threads <= 0 {
		cfg.threads = defaultCompactThreads
	}
	if cfg.timeout <= 0 {
		cfg.timeout = defaultCompactTimeout
	}
	if cfg.port <= 0 {
		cfg.port = defaultCompactPort
	}
	if cfg.maxEmptyRounds <= 0 {
		cfg.maxEmptyRounds = defaultCompactMaxEmptyRounds
	}
	if cfg.rng == nil {
		cfg.rng = rand.New(rand.NewSource(defaultCompactSeed))
	}
	switch {
	case opts.dial != nil:
		cfg.dial = opts.dial
	case opts.Dialer != nil:
		cfg.dial = opts.Dialer.DialContext
	default:
		dialer := &netx.Dialer{Timeout: cfg.timeout}
		cfg.dial = dialer.DialContext
	}
	return cfg
}

// initCompactSubnetStates 把 CIDR 列表展开并归并为去重的 /24 状态。
//
// 裸 IP 经 ParseIPList 变为 /32，展开后仍按网络号归并到其 /24；非 IPv4 跳过。
func initCompactSubnetStates(cidrs []string) map[string]*compactSubnetState {
	states := make(map[string]*compactSubnetState, len(cidrs))
	for _, cidr := range cidrs {
		for _, expanded := range expandSubnets(strings.TrimSpace(cidr), 24, 4) {
			_, ipNet, err := net.ParseCIDR(expanded)
			if err != nil {
				continue
			}
			base := ipNet.IP.To4()
			if base == nil {
				continue
			}
			key := fmt.Sprintf("%d.%d.%d.0/24", base[0], base[1], base[2])
			if _, exists := states[key]; exists {
				continue
			}
			states[key] = &compactSubnetState{subnet: key, usedIPs: make(map[int]bool)}
		}
	}
	return states
}

// collectPendingSubnets 返回仍需扫描的 /24 状态，按数值升序保证可复现。
func collectPendingSubnets(states map[string]*compactSubnetState) []*compactSubnetState {
	pending := make([]*compactSubnetState, 0, len(states))
	for _, state := range states {
		if !state.found && len(state.usedIPs) < compactOctetCount {
			pending = append(pending, state)
		}
	}
	sort.Slice(pending, func(i, j int) bool {
		return compactSubnetLess(pending[i].subnet, pending[j].subnet)
	})
	return pending
}

// generateOneIPPerPendingSubnet 为每个 pending 子网随机生成一个未用末位 IP。
//
// 随机末位若已被占用则线性 +1 取模，最多尝试 256 次；末位用尽（理论上不会发生，
// 因调用方已过滤 len(usedIPs)>=256）时跳过该子网。仅主 goroutine 调用 RNG。
func generateOneIPPerPendingSubnet(pending []*compactSubnetState, rng *rand.Rand) []string {
	targets := make([]string, 0, len(pending))
	for _, state := range pending {
		if len(state.usedIPs) >= compactOctetCount {
			continue
		}
		last := rng.Intn(compactOctetCount)
		for tries := 0; tries < compactOctetCount && state.usedIPs[last]; tries++ {
			last = (last + 1) % compactOctetCount
		}
		if state.usedIPs[last] {
			continue
		}
		state.usedIPs[last] = true
		ip, ok := compactSubnetIP(state.subnet, last)
		if !ok {
			continue
		}
		targets = append(targets, ip)
	}
	return targets
}

// compactSubnetIP 用指定末位构造子网内的 IP。
func compactSubnetIP(subnet string, last int) (string, bool) {
	octets := strings.Split(strings.TrimSuffix(subnet, "/24"), ".")
	if len(octets) != 4 {
		return "", false
	}
	octets[3] = strconv.Itoa(last)
	return strings.Join(octets, "."), true
}

// compactRoundCollector 串行收集单轮命中的 IP。
type compactRoundCollector struct {
	mu    sync.Mutex
	hits  []string
	onHit func(pass int, ip string)
	pass  int
}

// add 记录一个命中 IP，并在持锁状态下触发 OnHit。
func (c *compactRoundCollector) add(ip string) {
	c.mu.Lock()
	c.hits = append(c.hits, ip)
	if c.onHit != nil {
		c.onHit(c.pass, ip)
	}
	c.mu.Unlock()
}

// count 返回当前命中数。
func (c *compactRoundCollector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.hits)
}

// snapshot 返回命中的 IP 副本。
func (c *compactRoundCollector) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.hits))
	copy(out, c.hits)
	return out
}

// scanCompactRound 并发拨号本轮目标并返回命中的 IP。
//
// 每次拨号受 cfg.timeout 约束；进度 found 为 baseFound 加上本轮已命中数。pool 会
// 串行化进度回调。返回 pool 的错误（取消/panic），hits 仍为已收集部分。
func scanCompactRound(ctx context.Context, cfg compactConfig, pass int, targets []string, baseFound int) ([]string, error) {
	collector := &compactRoundCollector{onHit: cfg.onHit, pass: pass}
	progress := func(done, total int) {
		if cfg.onProgress != nil {
			cfg.onProgress(pass, done, total, baseFound+collector.count())
		}
	}
	err := pool.Run(ctx, len(targets), cfg.threads, progress, func(ctx context.Context, idx int) {
		if ctx.Err() != nil {
			return
		}
		ip := targets[idx]
		dialCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
		defer cancel()
		addr := net.JoinHostPort(ip, strconv.Itoa(cfg.port))
		conn, dialErr := cfg.dial(dialCtx, "tcp", addr)
		if dialErr != nil {
			return
		}
		conn.Close()
		collector.add(ip)
	})
	return collector.snapshot(), err
}

// mergeCompactHits 把命中 IP 归并到状态与有效子网集合。
func mergeCompactHits(states map[string]*compactSubnetState, valid map[string]struct{}, hits []string) {
	for _, ip := range hits {
		subnet, ok := compactSubnetOfIP(ip)
		if !ok {
			continue
		}
		if state, exists := states[subnet]; exists {
			state.found = true
		}
		valid[subnet] = struct{}{}
	}
}

// compactSubnetOfIP 提取 IP 所在 /24（a.b.c.0/24）。
func compactSubnetOfIP(ip string) (string, bool) {
	octets := strings.Split(ip, ".")
	if len(octets) != 4 {
		return "", false
	}
	return fmt.Sprintf("%s.%s.%s.0/24", octets[0], octets[1], octets[2]), true
}

// buildCompactResult 把有效子网集合转换为排序后的结果。
func buildCompactResult(valid map[string]struct{}, rounds int) CompactResult {
	return CompactResult{Subnets: sortedCompactSubnets(valid), Rounds: rounds}
}

// sortedCompactSubnets 返回按四段数值升序排列的 /24 子网。
func sortedCompactSubnets(set map[string]struct{}) []string {
	subnets := make([]string, 0, len(set))
	for subnet := range set {
		subnets = append(subnets, subnet)
	}
	sort.Slice(subnets, func(i, j int) bool {
		return compactSubnetLess(subnets[i], subnets[j])
	})
	return subnets
}

// compactSubnetLess 比较两个 /24 子网的数值大小；解析失败时退化为字典序。
func compactSubnetLess(a, b string) bool {
	ao, aok := parseCompactSubnetOctets(a)
	bo, bok := parseCompactSubnetOctets(b)
	if !aok || !bok {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if ao[i] != bo[i] {
			return ao[i] < bo[i]
		}
	}
	return false
}

// parseCompactSubnetOctets 解析 a.b.c.0/24 的四段数值。
func parseCompactSubnetOctets(subnet string) ([4]int, bool) {
	var out [4]int
	parts := strings.Split(strings.TrimSuffix(subnet, "/24"), ".")
	if len(parts) != 4 {
		return out, false
	}
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil {
			return out, false
		}
		out[i] = value
	}
	return out, true
}
