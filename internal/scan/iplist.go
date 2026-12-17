package scan

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
)

// maxSubnetExpansion 限制单个 CIDR 展开的子网数量（按 /24 或 /48 计）。
//
// 与 legacy 的 1<<16 保持一致：超大前缀（如 /0）只取前 1<<16 个子网，避免
// 内存与耗时失控。
const maxSubnetExpansion = 1 << 16

// defaultSampleSeed 是 SampleIPv4/SampleIPv6 未注入 rng 时使用的固定种子。
// 固定种子保证同一输入产生稳定输出，便于复现与测试。
const defaultSampleSeed = 1

// ParseIPList 解析 IP 段文本。
//
// 规则：
//   - 去除 UTF-8 BOM；逐行去首尾空白，空行跳过且不计入 dropped；
//   - 不含 "/" 的行必须是合法 IP，补全为 /32（IPv4）或 /128（IPv6）；
//   - 含 "/" 的行必须是合法 CIDR，保持原样；
//   - 其余非空非法行丢弃并计入 dropped。
//
// 返回值 cidrs 保持输入顺序；scanner 读取错误时返回该错误（bytes 源通常不会）。
func ParseIPList(content []byte) (cidrs []string, dropped int, err error) {
	content = bytes.TrimPrefix(content, []byte{0xEF, 0xBB, 0xBF})
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			if _, _, parseErr := net.ParseCIDR(line); parseErr != nil {
				dropped++
				continue
			}
			cidrs = append(cidrs, line)
			continue
		}
		ip := net.ParseIP(line)
		if ip == nil {
			dropped++
			continue
		}
		if ip.To4() != nil {
			cidrs = append(cidrs, line+"/32")
		} else {
			cidrs = append(cidrs, line+"/128")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, dropped, fmt.Errorf("解析 IP 列表失败: %w", err)
	}
	return cidrs, dropped, nil
}

// SampleIPv4 从 IPv4 CIDR 列表抽样。
//
// 先对 cidrs 去重（保序），再按 /24 展开（单次展开上限 maxSubnetExpansion），
// 对每个 /24 子网随机取 1 个 host IP；结果按首次出现顺序去重。rng 仅在本函数
// 内单线程使用，为 nil 时使用固定默认种子 defaultSampleSeed。
func SampleIPv4(cidrs []string, rng *rand.Rand) []string {
	return sampleCIDRs(cidrs, 24, 4, rng)
}

// SampleIPv6 从 IPv6 CIDR 列表抽样。
//
// 语义同 SampleIPv4，但按 /48 展开并只保留 IPv6 地址。rng 单线程使用，为 nil
// 时使用固定默认种子 defaultSampleSeed。
func SampleIPv6(cidrs []string, rng *rand.Rand) []string {
	return sampleCIDRs(cidrs, 48, 16, rng)
}

// sampleCIDRs 是 v4/v6 抽样共享实现。
//
// targetOnes 为目标前缀长度（24 或 48），byteLen 为地址字节数（4 或 16）。
// 遍历去重后的 CIDR，逐个展开子网并随机取 host IP，最后按首次出现顺序去重。
func sampleCIDRs(cidrs []string, targetOnes, byteLen int, rng *rand.Rand) []string {
	if rng == nil {
		rng = rand.New(rand.NewSource(defaultSampleSeed))
	}
	wantV4 := byteLen == 4
	var (
		out  []string
		seen = make(map[string]struct{})
	)
	for _, subnet := range dedupeCIDRs(cidrs) {
		for _, expanded := range expandSubnets(subnet, targetOnes, byteLen) {
			ip, ok := randomHostIP(expanded, rng)
			if !ok {
				continue
			}
			if (net.ParseIP(ip).To4() != nil) != wantV4 {
				continue
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

// dedupeCIDRs 按首次出现顺序去除重复 CIDR。
func dedupeCIDRs(cidrs []string) []string {
	if len(cidrs) < 2 {
		return cidrs
	}
	seen := make(map[string]struct{}, len(cidrs))
	out := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		key := strings.TrimSpace(c)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, c)
	}
	return out
}

// expandSubnets 把 CIDR 展开为若干 targetOnes 前缀的子网（字符串形式）。
//
// 前缀已不短于 targetOnes 时直接返回原 CIDR；否则按 targetOnes 对齐并向
// 后枚举，枚举数量上限 maxSubnetExpansion。byteLen 用于校验地址族并确定
// 网络号字节数；非法 CIDR 或地址族不符返回 nil。
func expandSubnets(subnet string, targetOnes, byteLen int) []string {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(subnet))
	if err != nil {
		return nil
	}
	ones, bits := ipNet.Mask.Size()
	if bits != byteLen*8 {
		return nil
	}
	if ones >= targetOnes {
		return []string{subnet}
	}
	var base net.IP
	if byteLen == 4 {
		base = ipNet.IP.To4()
	} else {
		base = ipNet.IP.To16()
	}
	if base == nil {
		return nil
	}
	shift := targetOnes - ones
	if shift > 16 {
		shift = 16
	}
	count := 1 << uint(shift)
	prefixBytes := targetOnes / 8
	var network uint64
	for i := 0; i < prefixBytes; i++ {
		network = network<<8 | uint64(base[i])
	}
	subnets := make([]string, 0, count)
	for i := 0; i < count; i++ {
		cur := network + uint64(i)
		ip := make(net.IP, byteLen)
		for j := prefixBytes - 1; j >= 0; j-- {
			ip[j] = byte(cur & 0xFF)
			cur >>= 8
		}
		subnets = append(subnets, ip.String()+"/"+strconv.Itoa(targetOnes))
	}
	return subnets
}

// randomHostIP 在给定 CIDR 内随机取一个 host IP。
//
// 网络号之外的 host 位逐字节随机填充（高位在前，每次最多 8 位），因此可能
// 取到子网网络地址或广播地址，与 legacy 行为一致。非法 CIDR 返回 false。
func randomHostIP(subnet string, rng *rand.Rand) (string, bool) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(subnet))
	if err != nil {
		return "", false
	}
	base := ip.Mask(ipNet.Mask)
	if v4 := base.To4(); v4 != nil {
		base = v4
	} else if v16 := base.To16(); v16 != nil {
		base = v16
	} else {
		return "", false
	}
	randomIP := make(net.IP, len(base))
	copy(randomIP, base)
	ones, bits := ipNet.Mask.Size()
	hostBits := bits - ones
	for i := len(randomIP) - 1; i >= 0 && hostBits > 0; i-- {
		thisByte := hostBits
		if thisByte > 8 {
			thisByte = 8
		}
		randomIP[i] |= byte(rng.Intn(1 << uint(thisByte)))
		hostBits -= thisByte
	}
	return randomIP.String(), true
}
