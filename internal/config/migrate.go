package config

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// v1Values 是 v1 配置键到原始 JSON 值的映射。
// 各 set 方法仅在键存在且类型可安全转换时覆盖目标字段。
type v1Values map[string]any

// setString 在键存在且为字符串时覆盖目标。
func (v v1Values) setString(key string, dst *string) {
	if raw, ok := v[key]; ok {
		if s, ok := asString(raw); ok {
			*dst = s
		}
	}
}

// setBool 在键存在且可解析为布尔时覆盖目标。
func (v v1Values) setBool(key string, dst *bool) {
	if raw, ok := v[key]; ok {
		if b, ok := asBool(raw); ok {
			*dst = b
		}
	}
}

// setInt 在键存在且可解析为整数时覆盖目标。
func (v v1Values) setInt(key string, dst *int) {
	if raw, ok := v[key]; ok {
		if n, ok := asInt(raw); ok {
			*dst = n
		}
	}
}

// setFloat 在键存在且可解析为浮点数时覆盖目标。
func (v v1Values) setFloat(key string, dst *float64) {
	if raw, ok := v[key]; ok {
		if n, ok := asFloat(raw); ok {
			*dst = n
		}
	}
}

// migrateV1 把 v1 配置映射为 v2 结构。
//
// v1 文件有两种历史形态：
//   - 顶层直接平铺配置键（最早格式）；
//   - 顶层为模板对象，真实配置位于 "config" 子对象中。
//
// 本函数优先读取 "config" 子对象；为兼容未知/多余键，逐键按需覆盖
// Default() 的结果，缺失键保留默认值。迁移不做字段级校验，校验由 Validate
// 负责；但顶层为 null 或 "config" 非对象/null 属于结构性错误，直接返回错误。
func migrateV1(probe map[string]json.RawMessage) (File, error) {
	if probe == nil {
		return File{}, fmt.Errorf("配置顶层不能为 null")
	}
	source := probe
	if raw, ok := probe["config"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw, &nested); err != nil {
			return File{}, fmt.Errorf(`"config" 字段必须为对象: %w`, err)
		}
		if nested == nil {
			return File{}, fmt.Errorf(`"config" 字段不能为 null`)
		}
		source = nested
	}
	fields := make(v1Values, len(source))
	for key, raw := range source {
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			// 单个坏字段不应阻断整份配置迁移，保留对应默认值。
			continue
		}
		fields[key] = value
	}
	f := Default()
	applyV1(&f, fields)
	return f, nil
}

// applyV1 按 v1→v2 迁移映射逐键覆盖 v2 配置。
// 按分节拆分为多个小函数，便于与迁移表逐段核对。
func applyV1(f *File, fields v1Values) {
	applyV1Core(f, fields)
	applyV1Official(f, fields)
	applyV1NSB(f, fields)
	applyV1Export(f, fields)
	applyV1Upload(f, fields)
}

// applyV1Core 迁移运行模式、扫描方式、compact 与网络相关键。
func applyV1Core(f *File, fields v1Values) {
	fields.setBool("cli", &f.CLI)
	fields.setString("mode", &f.Mode)
	fields.setString("scanmode", &f.Scan.Mode)
	fields.setBool("compactipv4", &f.Compact.Enabled)
	fields.setString("dns", &f.Network.DNS)
	fields.setString("proxy", &f.Network.Proxy)
}

// applyV1Official 迁移官方模式（含官方测速）相关键。
func applyV1Official(f *File, fields v1Values) {
	fields.setInt("offiptype", &f.Official.IPType)
	fields.setInt("offthreads", &f.Official.Threads)
	fields.setInt("offport", &f.Official.Port)
	fields.setInt("offdelay", &f.Official.Delay)
	fields.setString("offdc", &f.Official.DC)
	fields.setString("offurl", &f.Official.Speed.URL)
	fields.setFloat("offspeedmin", &f.Official.Speed.MinMB)
	fields.setInt("offspeedlimit", &f.Official.Speed.Limit)
}

// applyV1NSB 迁移非标模式（含非标测速与链路复验）相关键。
func applyV1NSB(f *File, fields v1Values) {
	fields.setInt("nsbthreads", &f.NSB.Threads)
	fields.setString("nsbfile", &f.NSB.File)
	fields.setString("nsbsourceurl", &f.NSB.SourceURL)
	fields.setInt("nsbfallbackport", &f.NSB.FallbackPort)
	fields.setInt("nsbdelay", &f.NSB.Delay)
	fields.setString("nsbdc", &f.NSB.DC)
	fields.setBool("nsbtls", &f.NSB.TLS)
	fields.setBool("nsbcompact", &f.NSB.Compact)
	fields.setBool("relink", &f.NSB.Relink)
	// v1 的 relinkhost 可能写字面内置域名或空串，迁移时归一为代号 auto；
	// 自定义域名保持原样，缺失键保留 Default() 的 auto。
	if raw, ok := fields["relinkhost"]; ok {
		if s, ok := asString(raw); ok {
			f.NSB.RelinkHost = normalizeRelinkHostForStorage(s)
		}
	}
	fields.setInt("nsbresultlimit", &f.NSB.ResultLimit)
	fields.setString("nsburl", &f.NSB.Speed.URL)
	fields.setInt("nsbspeedtest", &f.NSB.Speed.Threads)
	fields.setFloat("nsbspeedmin", &f.NSB.Speed.MinMB)
	fields.setInt("nsbspeedlimit", &f.NSB.Speed.Limit)
}

// applyV1Export 迁移运行时行为与本地导出相关键。
func applyV1Export(f *File, fields v1Values) {
	fields.setBool("progress", &f.Runtime.Progress)
	fields.setBool("nocolor", &f.Runtime.NoColor)
	fields.setBool("skipgeo", &f.Runtime.SkipGeo)
	if raw, ok := fields["debug"]; ok {
		f.Runtime.Debug = debugString(raw)
	}

	fields.setString("out", &f.Output.Export.File)
	fields.setString("outformat", &f.Output.Export.Format)
	fields.setString("outfields", &f.Output.Export.Fields)
	fields.setString("outcustom", &f.Output.Export.Custom)
	fields.setString("outiptype", &f.Output.Export.IPType)
	fields.setString("outqualified", &f.Output.Export.Qualified)
	fields.setBool("outv6bracket", &f.Output.Export.V6Bracket)
	fields.setString("outseparator", &f.Output.Export.Separator)
	fields.setInt("outstartrow", &f.Output.Export.StartRow)
	fields.setInt("outendrow", &f.Output.Export.EndRow)
}

// applyV1Upload 迁移 GitHub 与 EdgeTunnel 上传相关键。
func applyV1Upload(f *File, fields v1Values) {
	fields.setBool("github", &f.Output.GitHub.Enabled)
	fields.setString("ghrepo", &f.Output.GitHub.Repo)
	fields.setString("ghbranch", &f.Output.GitHub.Branch)
	fields.setString("ghpath", &f.Output.GitHub.Path)
	fields.setString("ghmessage", &f.Output.GitHub.Message)
	fields.setString("ghtoken", &f.Output.GitHub.Token)
	fields.setString("ghtokenfile", &f.Output.GitHub.TokenFile)
	fields.setString("ghupload", &f.Output.GitHub.Upload)

	fields.setBool("edgetunnel", &f.Output.EdgeTunnel.Enabled)
	fields.setString("ethost", &f.Output.EdgeTunnel.Host)
	fields.setString("etpassword", &f.Output.EdgeTunnel.Password)
	fields.setString("etmode", &f.Output.EdgeTunnel.Mode)
}

// debugString 把 legacy debug 字段（兼容 bool 与 string）规范化为 canonical 取值。
//
// true -> "error"；false/空 -> "false"；字符串经 normalizeDebugValue 归一化为
// false/error/all/true 之一，确保迁移后能通过 config.Validate 并落盘。
func debugString(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "error"
		}
		return "false"
	case string:
		return normalizeDebugValue(x)
	default:
		return "false"
	}
}

// normalizeDebugValue 把 legacy/别名 debug 取值归一化为 canonical 集合。
//
// canonical 取值为 "false"、"error"、"all"、"true"（与 config.Validate 及前端一致）。
// legacy 别名对齐 v1：`err`/`program` -> "error"；`full`/`全部` -> "all"；
// `1`/`yes`/`y`/`on` -> "error"；`0`/`no`/`n`/`off`/空 -> "false"；其它未知非空值
// 保守归为 "error"，避免旧配置在保存阶段被 Validate 拒绝。
func normalizeDebugValue(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "false", "0", "no", "n", "off":
		return "false"
	case "error", "err", "program", "1", "yes", "y", "on":
		return "error"
	case "all", "full", "全部":
		return "all"
	case "true":
		return "true"
	default:
		return "error"
	}
}

// asString 尝试把 JSON 值转换为字符串，仅接受原生字符串类型。
func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

// asBool 兼容 bool 以及常见的 "true"/"false"/"1"/"0" 字符串与数值表示。
func asBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1", "yes":
			return true, true
		case "false", "0", "no", "":
			return false, true
		}
	case float64:
		return x != 0, true
	}
	return false, false
}

// asInt 兼容 JSON 数值与数字字符串。
// 对浮点数采取严格策略：只有整数值（如 4.0）且落在 int 可表示范围内才接受；
// 2.5 等非整数返回 ok=false，由调用方保留默认值，避免静默截断。
func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		// int 上限为 2^(bits-1)-1，但 float64 无法精确表示 64 位上限，
		// 因此用半开区间判断：x >= 2^(bits-1) 即越界；下界 -2^(bits-1)
		// 可被 float64 精确表示，等于下界仍合法。
		upper := math.Ldexp(1, strconv.IntSize-1)
		if math.Trunc(x) != x || x >= upper || x < -upper {
			return 0, false
		}
		return int(x), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// asFloat 兼容 JSON 数值与数字字符串。
func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
