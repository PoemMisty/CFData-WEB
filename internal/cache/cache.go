package cache

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// 参与清理的缓存文件名（均为运行基准目录下的文件名）。
//
// 这些文件名与 officialSource、update、compact 以及 NSB 打开 ASN 数据库时使用的
// 运行基准目录缓存路径保持一致；入库的 assets/locations.json 与 assets/GeoLite2-ASN.mmdb
// 属种子资产，不在清理范围内。
const (
	// FileIPv4 是官方 IPv4 段缓存文件名。
	FileIPv4 = "ips-v4.txt"
	// FileIPv6 是官方 IPv6 段缓存文件名。
	FileIPv6 = "ips-v6.txt"
	// FileLocations 是位置数据缓存文件名。
	FileLocations = "locations.json"
	// FileASN 是 GeoLite2 ASN 数据库缓存文件名。
	FileASN = geo.DefaultASNFilename
)

// Reminder 是清理完成后面向用户的固定提示。
//
// 官方 IP 段、位置数据与 ASN 数据库缺失时都会在下次运行时自动下载并缓存；ASN
// 下载失败时降级为空，非标结果的 ASN/ISP 为空但扫描继续，因此提示中明确说明。
const Reminder = "本地缓存已清理，下次运行时会按需自动下载官方 IP 段、位置数据与 ASN 数据库；ASN 数据库下载失败时非标结果的 ASN/ISP 为空但扫描继续。"

// Targets 返回参与清理的缓存文件名列表（固定顺序）。
//
// 返回新切片，调用方可自由修改而不影响包内常量。
func Targets() []string {
	return []string{FileIPv4, FileIPv6, FileLocations, FileASN}
}

// Clear 删除指定目录下的全部缓存文件并返回结果。
//
// 参数：
//   - dir：缓存文件所在目录；空字符串表示运行基准目录（runtimepath.BaseDir）。
//     目录不存在时所有目标文件都会被视为 Missing，不返回错误。
//
// 返回的 Result 中 Deleted/Missing/Failed 恒为非 nil 切片（可能为空），便于 JSON
// 序列化为空数组而非 null。只要存在删除失败项，Success 即为 false；Missing 不计为
// 失败。本函数不检查任务运行状态，任务互斥由接入层负责。
func Clear(dir string) model.CacheClearResult {
	if dir == "" {
		dir = runtimepath.BaseDir()
	}
	result := model.CacheClearResult{
		Success:  true,
		Deleted:  []string{},
		Missing:  []string{},
		Failed:   []string{},
		Reminder: Reminder,
	}
	for _, name := range Targets() {
		err := os.Remove(filepath.Join(dir, name))
		switch {
		case err == nil:
			result.Deleted = append(result.Deleted, name)
		case os.IsNotExist(err):
			result.Missing = append(result.Missing, name)
		default:
			// 仅暴露文件名与底层错误，便于用户定位权限问题；该文本由接入层决定是否下发。
			result.Failed = append(result.Failed, fmt.Sprintf("%s (%v)", name, err))
		}
	}
	if len(result.Failed) > 0 {
		result.Success = false
	}
	return result
}

// RejectedByRunningTask 返回“任务运行中拒绝清理”的标准结果。
//
// v1 在仍有任务运行时拒绝清理；接入层（WS 处理器）在检测到运行中任务后使用本函数
// 构造回执，保证拒绝文案与字段形状一致。name 为固定可读原因，不含内部细节。
func RejectedByRunningTask() model.CacheClearResult {
	return model.CacheClearResult{
		Success:  false,
		Deleted:  []string{},
		Missing:  []string{},
		Failed:   []string{"当前还有任务在运行（包含其他连接）"},
		Reminder: "请先停止正在运行的任务，再清理本地缓存。",
	}
}
