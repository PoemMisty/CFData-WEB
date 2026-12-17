package config

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// Default 返回 v2 默认配置。
//
// 默认值来源为 legacy `defaultCLIFileConfig()` 与 `registerCLIFlags()`
// 的 flag 默认值；官方模式未单独暴露测速并发，Speed.Threads 保留为 0。
// 唯一的刻意差异是 NSB.Relink：按用户要求链路复验默认关闭（false），
// 探针域名 RelinkHost 默认写代号 auto（解析为内置探针域名 probe.609909.xyz）。
// 各分节默认值由下方小函数构造，保证 Default 保持简短且便于按分节维护。
func Default() File {
	return File{
		Schema:   SchemaVersion,
		Mode:     ModeOfficial,
		CLI:      false,
		Scan:     defaultScan(),
		Official: defaultOfficial(),
		NSB:      defaultNSB(),
		Compact:  defaultCompact(),
		Runtime:  defaultRuntime(),
		Output:   defaultOutput(),
		Network:  defaultNetwork(),
	}
}

// defaultScan 返回扫描分节的默认值（tcping）。
func defaultScan() Scan {
	return Scan{Mode: "tcping"}
}

// defaultSpeed 返回官方与非标共享的测速分节默认值。
func defaultSpeed() Speed {
	return Speed{
		URL:     AutoSpeedURL,
		Threads: 0,
		MinMB:   0.1,
		Limit:   5,
	}
}

// defaultOfficial 返回官方优选分节的默认值。
func defaultOfficial() Official {
	return Official{
		IPType:  4,
		Threads: 100,
		Port:    443,
		Delay:   500,
		DC:      "",
		Speed:   defaultSpeed(),
	}
}

// defaultNSB 返回非标（NSB）分节的默认值。
//
// 链路复验（Relink）按需求默认关闭，不随 v1 默认开启；RelinkHost 默认保存
// 代号 auto（由后端解析为内置探针域名 probe.609909.xyz），仅显式开启时生效。
func defaultNSB() NSB {
	return NSB{
		File:         "",
		SourceURL:    "",
		Mixed:        "",
		FallbackPort: 0,
		Threads:      100,
		Delay:        0,
		DC:           "",
		TLS:          true,
		Compact:      true,
		Relink:       false,
		RelinkHost:   AutoRelinkHost,
		ResultLimit:  1000,
		Speed:        defaultSpeed(),
	}
}

// defaultCompact 返回本地 IPv4 地址库精简分节的默认值。
func defaultCompact() Compact {
	return Compact{Enabled: false}
}

// defaultRuntime 返回运行时行为分节的默认值。
func defaultRuntime() Runtime {
	return Runtime{
		Debug:    "false",
		Progress: true,
		NoColor:  false,
		SkipGeo:  false,
	}
}

// defaultOutput 返回导出与上传分节的默认值。
func defaultOutput() Output {
	return Output{
		Export:     defaultExport(),
		GitHub:     defaultGitHub(),
		EdgeTunnel: defaultEdgeTunnel(),
	}
}

// defaultExport 返回本地导出分节的默认值。
func defaultExport() Export {
	return Export{
		File:      "cfdata-results",
		Format:    "txt",
		Fields:    "compact",
		Custom:    "",
		IPType:    "all",
		Qualified: "all",
		V6Bracket: true,
		Separator: "-",
		StartRow:  1,
		EndRow:    20,
	}
}

// defaultGitHub 返回 GitHub 上传分节的默认值。
func defaultGitHub() GitHub {
	return GitHub{
		Enabled:   false,
		Repo:      "",
		Branch:    "main",
		Path:      "",
		Message:   "update cfdata results",
		Token:     "",
		TokenFile: "",
		Upload:    "",
	}
}

// defaultEdgeTunnel 返回 EdgeTunnel 上传分节的默认值。
func defaultEdgeTunnel() EdgeTunnel {
	return EdgeTunnel{
		Enabled:  false,
		Host:     "",
		Password: "",
		Mode:     "overwrite",
	}
}

// defaultNetwork 返回网络分节的默认值。
func defaultNetwork() Network {
	return Network{
		DNS:   DefaultDNS,
		Proxy: "",
	}
}

// DefaultPath 返回默认配置文件路径。
//
// 默认配置位于运行基准目录（见 internal/runtimepath）：非 Android 为可执行文件
// 所在目录，Android 为进程 cwd（filesDir），取不到时回退当前目录/"."。文件名
// 固定为 cfdata-config.json。
func DefaultPath() string {
	return runtimepath.Path(runtimepath.ConfigFilename)
}

// expandHome 先去除首尾空白，再展开路径开头的 ~，其它路径原样返回。
// 当 os.UserHomeDir 失败或返回空值时直接返回（去空白后的）原路径，
// 避免静默拼出相对路径。说明：仅用于配置路径，不涉及安全边界判断。
func expandHome(path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return path
		}
		return home
	}
	if len(path) >= 2 && path[0] == '~' && (path[1] == '/' || path[1] == '\\') {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return path
		}
		return filepath.Join(home, path[2:])
	}
	return path
}
