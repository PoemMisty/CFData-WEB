package export

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// TestFilterIPType 验证 IP 类型筛选（含缺省按 ":" 判断与非法取值）。
func TestFilterIPType(t *testing.T) {
	rows := []Row{
		{"ip": "1.1.1.1", "ipType": "IPv4"},
		{"ip": "::1"},
		{"ip": "2.2.2.2", "ipType": "IPv6"},
		{"ip": "3.3.3.3"},
	}
	tests := []struct {
		name   string
		filter string
		want   int
	}{
		{"all-default", "", 4},
		{"all", "all", 4},
		{"all-zh", "全部", 4},
		{"ipv4", "ipv4", 2},
		{"ipv4-num", "4", 2},
		{"ipv6", "ipv6", 2},
		{"ipv6-num", "6", 2},
		{"invalid", "weird", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Filter(rows, Options{IPType: tt.filter, Qualified: "all", StartRow: 1})
			if len(got) != tt.want {
				t.Fatalf("筛选 %q 得到 %d 行, want %d", tt.filter, len(got), tt.want)
			}
		})
	}
}

// TestFilterQualified 验证合格筛选（默认阈值 0.1、untested 不计入 unqualified）。
func TestFilterQualified(t *testing.T) {
	rows := []Row{
		{"ip": "a", "speed": "12.00MB/s"},
		{"ip": "b", "speed": "0.05MB/s"},
		{"ip": "c", "speed": ""},
		{"ip": "d", "speed": "-"},
		{"ip": "e", "speed": "未测速"},
		{"ip": "f", "speed": "abc"},
		{"ip": "g", "speed": "1.00MB/s"},
	}
	tests := []struct {
		name   string
		filter string
		min    float64
		want   int
	}{
		{"qualified-default", "qualified", 0, 2},
		{"unqualified-default", "unqualified", 0, 2},
		{"all", "all", 0, 7},
		{"empty", "", 0, 7},
		{"invalid-ignored", "bogus", 0, 7},
		{"qualified-min2", "qualified", 2, 1},
		{"qualified-zh", "合格", 0, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Filter(rows, Options{IPType: "all", Qualified: tt.filter, QualifiedSpeedMin: tt.min, StartRow: 1})
			if len(got) != tt.want {
				t.Fatalf("筛选 %q(min=%v) 得到 %d 行, want %d", tt.filter, tt.min, len(got), tt.want)
			}
		})
	}
}

// TestFilterRange 验证行区间：1 起且含端点、越界与倒置处理。
func TestFilterRange(t *testing.T) {
	rows := []Row{
		{"ip": "0"}, {"ip": "1"}, {"ip": "2"}, {"ip": "3"}, {"ip": "4"},
	}
	tests := []struct {
		name       string
		start, end int
		wantIPs    []string
	}{
		{"start0-end2", 0, 2, []string{"0", "1"}},
		{"start2-end4", 2, 4, []string{"1", "2", "3"}},
		{"end0", 1, 0, []string{"0", "1", "2", "3", "4"}},
		{"end-over", 4, 100, []string{"3", "4"}},
		{"start-over", 6, 0, nil},
		{"end-before-start", 4, 2, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Filter(rows, Options{IPType: "all", Qualified: "all", StartRow: tt.start, EndRow: tt.end})
			ips := make([]string, 0, len(got))
			for _, row := range got {
				ips = append(ips, row["ip"])
			}
			if len(ips) != len(tt.wantIPs) {
				t.Fatalf("区间(%d,%d) = %v, want %v", tt.start, tt.end, ips, tt.wantIPs)
			}
			for i := range ips {
				if ips[i] != tt.wantIPs[i] {
					t.Fatalf("区间(%d,%d) = %v, want %v", tt.start, tt.end, ips, tt.wantIPs)
				}
			}
		})
	}
}

// TestFormatTXT 验证 TXT 的方括号、分隔符、仅非空额外字段与行尾换行。
func TestFormatTXT(t *testing.T) {
	row := Row{
		"ip": "2606:4700::1", "port": "443",
		"ipport": "2606:4700::1:443", "dc": "SJC", "loc": "LAX",
	}
	tests := []struct {
		name string
		opts Options
		want string
	}{
		{"bracket-default", Options{Format: "txt", V6Bracket: true}, "[2606:4700::1]:443#SJC-LAX\n"},
		{"no-bracket", Options{Format: "txt", V6Bracket: false}, "2606:4700::1:443#SJC-LAX\n"},
		{"space", Options{Format: "txt", V6Bracket: true, Separator: "空格"}, "[2606:4700::1]:443#SJC LAX\n"},
		{"tab", Options{Format: "txt", V6Bracket: true, Separator: "tab"}, "[2606:4700::1]:443#SJC\tLAX\n"},
		{"custom", Options{Format: "txt", V6Bracket: true, Separator: "|"}, "[2606:4700::1]:443#SJC|LAX\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Format([]Row{row}, tt.opts)
			if err != nil {
				t.Fatalf("Format 失败: %v", err)
			}
			if got != tt.want {
				t.Fatalf("输出 = %q, want %q", got, tt.want)
			}
		})
	}

	// loc 为空时只输出 dc；行尾仍有换行。
	got, err := Format([]Row{{"ip": "1.1.1.1", "port": "80", "ipport": "1.1.1.1:80", "dc": "SJC"}}, Options{Format: "txt"})
	if err != nil || got != "1.1.1.1:80#SJC\n" {
		t.Fatalf("空 loc 输出 = %q, err=%v", got, err)
	}

	// 仅提供 ipport 时直接使用；ip/port 都空时回退拼接 ":port"。
	got, _ = Format([]Row{{"ipport": "1.2.3.4:8080"}}, Options{Format: "txt", Fields: "ipport"})
	if got != "1.2.3.4:8080\n" {
		t.Fatalf("ipport 回退 = %q", got)
	}
	got, _ = Format([]Row{{"port": "80"}}, Options{Format: "txt", Fields: "ipport"})
	if got != ":80\n" {
		t.Fatalf("空 ip/ipport 回退 = %q", got)
	}
}

// TestFormatCSV 验证 CSV 中文表头、字段顺序、转义与无 BOM。
func TestFormatCSV(t *testing.T) {
	rows := []Row{
		{"ip": "1.1.1.1", "port": "443", "speed": "a,b\"c\nd"},
	}
	content, err := Format(rows, Options{Format: "csv", Fields: "ip,port,speed"})
	if err != nil {
		t.Fatalf("Format 失败: %v", err)
	}
	if bytes.HasPrefix([]byte(content), []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatal("Format 输出不应包含 BOM")
	}
	records, err := csv.NewReader(strings.NewReader(content)).ReadAll()
	if err != nil {
		t.Fatalf("CSV 解析失败: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("CSV 行数 = %d, want 2", len(records))
	}
	if !reflect.DeepEqual(records[0], []string{"IP地址", "端口号", "下载速度"}) {
		t.Fatalf("表头 = %v", records[0])
	}
	if !reflect.DeepEqual(records[1], []string{"1.1.1.1", "443", "a,b\"c\nd"}) {
		t.Fatalf("数据行 = %v", records[1])
	}

	// 空行集合仍输出表头。
	content, err = Format(nil, Options{Format: "csv", Fields: "ipport"})
	if err != nil || content != "ip:port\n" {
		t.Fatalf("空集合输出 = %q, err=%v", content, err)
	}
}

// TestResolveFields 覆盖 compact/ipport/all/显式 key 的字段解析规则。
func TestResolveFields(t *testing.T) {
	officialWithSpeed := []Row{{"ip": "1.1.1.1", "speed": "1MB/s"}}
	officialNoSpeed := []Row{{"ip": "1.1.1.1", "latency": "10ms"}}
	nsbRows := []Row{{"ip": "1.1.1.1", "tls": "true"}}
	mixedRows := []Row{{"ip": "1.1.1.1", "port": "443", "dc": "SJC"}}

	tests := []struct {
		name   string
		spec   string
		format string
		rows   []Row
		want   []string
	}{
		{"compact-official-speed", "", "csv", officialWithSpeed, []string{"ip", "port", "latency", "speed", "dc", "region", "city"}},
		{"compact-official-nospeed", "compact", "csv", officialNoSpeed, []string{"ip", "port", "latency", "dc", "region", "city"}},
		{"compact-nsb", "", "csv", nsbRows, []string{"ip", "port", "tls", "latency", "speed", "outboundIP", "ipType", "originalInput", "dc", "loc", "region", "city", "asnNumber", "asnOrg"}},
		{"compact-txt", "", "txt", officialWithSpeed, []string{"ipport", "dc", "loc"}},
		{"ipport", "ipport", "csv", officialWithSpeed, []string{"ipport"}},
		{"all", "all", "csv", mixedRows, []string{"ip", "port", "dc"}},
		{"explicit-case", "IP,Port,SPEED", "csv", officialWithSpeed, []string{"ip", "port", "speed"}},
		{"explicit-drop-invalid", "ip,unknown,port", "csv", officialWithSpeed, []string{"ip", "port"}},
		{"explicit-all-invalid", "unknown", "csv", officialWithSpeed, []string{"ipport"}},
		{"explicit-dedup", "ip,IP", "csv", officialWithSpeed, []string{"ip"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveFields(tt.spec, tt.format, tt.rows, nil)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("resolveFields(%q) = %v, want %v", tt.spec, got, tt.want)
			}
		})
	}
}

// TestCustomFields 验证自定义字段解析、追加、覆盖与重复 key 后缀。
func TestCustomFields(t *testing.T) {
	if got := parseCustomFields(""); len(got) != 0 {
		t.Fatalf("空串应无字段: %+v", got)
	}
	if got := parseCustomFields("nocolon,:x,x:,"); len(got) != 0 {
		t.Fatalf("非法项应被跳过: %+v", got)
	}

	fields := parseCustomFields("note:hello")
	want := []customField{{Key: "note", Label: "note", Value: "hello"}}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("解析 = %+v, want %+v", fields, want)
	}

	fields = parseCustomFields("speed=高速:99")
	want = []customField{{Key: "speed", Label: "高速", Value: "99"}}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("key= 形式 = %+v, want %+v", fields, want)
	}

	// 相同 key 追加数字后缀。
	fields = parseCustomFields("a:1,a:2")
	want = []customField{{Key: "a", Label: "a", Value: "1"}, {Key: "a1", Label: "a", Value: "2"}}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("重复 key = %+v, want %+v", fields, want)
	}

	// 追加到字段选择末尾。
	got := resolveFields("ip", "csv", []Row{{"ip": "1.1.1.1"}}, parseCustomFields("note:hello"))
	if !reflect.DeepEqual(got, []string{"ip", "note"}) {
		t.Fatalf("自定义追加 = %v", got)
	}

	// 覆盖已有 key 的取值与标题。
	content, err := Format([]Row{{"ip": "1.1.1.1", "speed": "1MB/s"}}, Options{
		Format: "csv", Fields: "ip,speed", Custom: "speed=高速:99",
	})
	if err != nil {
		t.Fatalf("Format 失败: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(content)).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatalf("CSV 解析失败: %v records=%v", err, records)
	}
	if !reflect.DeepEqual(records[0], []string{"IP地址", "高速"}) {
		t.Fatalf("覆盖标题失败: %v", records[0])
	}
	if !reflect.DeepEqual(records[1], []string{"1.1.1.1", "99"}) {
		t.Fatalf("覆盖取值失败: %v", records[1])
	}
}

// TestSafeFilename 验证去目录与空名回退。
func TestSafeFilename(t *testing.T) {
	tests := map[string]string{
		"":            "ip.csv",
		"   ":         "ip.csv",
		"/a/b/c.csv":  "c.csv",
		"plain.txt":   "plain.txt",
		"d/../x.json": "x.json",
	}
	for in, want := range tests {
		if got := SafeFilename(in); got != want {
			t.Fatalf("SafeFilename(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestWriteFileDefaultName 验证空名默认文件名、BOM 前缀与正文内容。
func TestWriteFileDefaultName(t *testing.T) {
	name, err := WriteFile("", "csv", "a,b\n")
	if err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	if name != "cfdata-results.csv" {
		t.Fatalf("默认名 = %q", name)
	}
	target := runtimepath.Resolve(name)
	t.Cleanup(func() { _ = os.Remove(target) })
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	if !bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("缺少 BOM: % x", data)
	}
	if string(data[3:]) != "a,b\n" {
		t.Fatalf("正文 = %q", data[3:])
	}
}

// TestWriteFileExtension 验证扩展名补齐/替换与大小写不敏感匹配。
func TestWriteFileExtension(t *testing.T) {
	cases := []struct{ in, format, want string }{
		{"results", "txt", "results.txt"},
		{"data.json", "csv", "data.csv"},
		{"Keep.CSV", "csv", "Keep.CSV"},
	}
	for _, c := range cases {
		name, err := WriteFile(c.in, c.format, "x")
		if err != nil {
			t.Fatalf("WriteFile(%q) 失败: %v", c.in, err)
		}
		t.Cleanup(func() { _ = os.Remove(runtimepath.Resolve(name)) })
		if name != c.want {
			t.Fatalf("WriteFile(%q) 名 = %q, want %q", c.in, name, c.want)
		}
	}
}

// TestWriteFileRelativeUsesBaseDir 验证显式相对路径去目录后相对运行基准目录解析。
func TestWriteFileRelativeUsesBaseDir(t *testing.T) {
	name, err := WriteFile(filepath.Join("sub", "x.csv"), "csv", "x")
	if err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	target := runtimepath.Resolve(name)
	t.Cleanup(func() { _ = os.Remove(target) })
	if name != "x.csv" {
		t.Fatalf("相对路径展示名 = %q, want x.csv", name)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("基准目录未生成文件: %v", err)
	}
}

// TestWriteFileAbsolutePath 验证显式绝对路径保留并原样展示。
func TestWriteFileAbsolutePath(t *testing.T) {
	target := filepath.Join(t.TempDir(), "abs.csv")
	name, err := WriteFile(target, "csv", "x")
	if err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	if name != filepath.Clean(target) {
		t.Fatalf("绝对路径展示名 = %q, want %q", name, filepath.Clean(target))
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("绝对路径未生成文件: %v", err)
	}
}

// TestWriteFileOverwrite 验证已存在文件被覆盖。
func TestWriteFileOverwrite(t *testing.T) {
	name, err := WriteFile("cfdata-overwrite-test.csv", "csv", "one")
	if err != nil {
		t.Fatalf("首次写入失败: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(runtimepath.Resolve(name)) })
	if _, err := WriteFile(name, "csv", "two"); err != nil {
		t.Fatalf("覆盖写入失败: %v", err)
	}
	data, _ := os.ReadFile(runtimepath.Resolve(name))
	if string(data[3:]) != "two" {
		t.Fatalf("覆盖内容 = %q", data[3:])
	}
}

// TestWriteFileUnsupportedFormat 验证非 csv/txt 返回错误。
func TestWriteFileUnsupportedFormat(t *testing.T) {
	if _, err := WriteFile("f.json", "json", "x"); err == nil {
		t.Fatal("不支持的格式应返回错误")
	}
}

// TestWriteFileCleanupOnRenameFailure 验证 rename 失败时清理同目录临时文件。
func TestWriteFileCleanupOnRenameFailure(t *testing.T) {
	name := "blocked.csv"
	target := runtimepath.Resolve(name)
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("建目录失败: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(target) })
	if _, err := WriteFile(name, "csv", "x"); err == nil {
		t.Fatal("目标为目录时应返回错误")
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(target), ".cfdata-*"))
	if err != nil {
		t.Fatalf("Glob 失败: %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("临时文件未清理: %v", leftovers)
	}
}

// TestRender 验证 Render 先筛选后渲染。
func TestRender(t *testing.T) {
	rows := []Row{
		{"ip": "1.1.1.1", "port": "443", "ipport": "1.1.1.1:443"},
		{"ip": "2.2.2.2", "port": "80", "ipport": "2.2.2.2:80"},
		{"ip": "3.3.3.3", "port": "8080", "ipport": "3.3.3.3:8080"},
	}
	got, err := Render(rows, Options{
		Format: "txt", Fields: "ipport", IPType: "all", Qualified: "all",
		StartRow: 2, EndRow: 3,
	})
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	if got != "2.2.2.2:80\n3.3.3.3:8080\n" {
		t.Fatalf("Render 输出 = %q", got)
	}
}

// TestFilterOrderCombined 验证筛选顺序为 IP 类型 → 合格 → 行区间。
//
// 若顺序错乱（例如先切区间再筛选）最终行集合会不同，从而证明顺序。
func TestFilterOrderCombined(t *testing.T) {
	rows := []Row{
		{"ip": "1.1.1.1", "ipType": "IPv4", "speed": "5MB/s"},
		{"ip": "::1", "speed": "10MB/s"},
		{"ip": "2.2.2.2", "speed": "0.01MB/s"},
		{"ip": "3.3.3.3", "speed": "8MB/s"},
		{"ip": "4.4.4.4", "speed": "9MB/s"},
	}
	got := Filter(rows, Options{
		IPType: "ipv4", Qualified: "qualified", QualifiedSpeedMin: 0.1, StartRow: 1, EndRow: 2,
	})
	// ipType(ipv4)：1.1.1.1、2.2.2.2、3.3.3.3、4.4.4.4；
	// qualified：1.1.1.1(5)、3.3.3.3(8)、4.4.4.4(9)；range[1,2]：1.1.1.1、3.3.3.3。
	ips := make([]string, 0, len(got))
	for _, row := range got {
		ips = append(ips, row["ip"])
	}
	want := []string{"1.1.1.1", "3.3.3.3"}
	if !reflect.DeepEqual(ips, want) {
		t.Fatalf("组合筛选 = %v, want %v", ips, want)
	}
}

// TestSortOfficialRowsTieBreakers 验证同 speed 按 latency 升序、同 latency 按 IP 升序。
func TestSortOfficialRowsTieBreakers(t *testing.T) {
	rows := []Row{
		{"ip": "3.3.3.3", "speed": "5MB/s", "latency": "20ms"},
		{"ip": "1.1.1.1", "speed": "5MB/s", "latency": "10ms"},
		{"ip": "2.2.2.2", "speed": "", "latency": "10ms"},
		{"ip": "0.0.0.0", "speed": "", "latency": "10ms"},
	}
	sortOfficialRows(rows)
	order := []string{"1.1.1.1", "3.3.3.3", "0.0.0.0", "2.2.2.2"}
	for i, want := range order {
		if rows[i]["ip"] != want {
			t.Fatalf("排序[%d] = %q, want %q（实际顺序 %v）", i, rows[i]["ip"], want, order)
		}
	}
}

// TestWriteFileMode 验证发布后的文件权限为 0644（仅 Unix 系）。
func TestWriteFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不使用 Unix 权限位")
	}
	name, err := WriteFile("cfdata-perm-test.txt", "txt", "x")
	if err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(runtimepath.Resolve(name)) })
	info, err := os.Stat(runtimepath.Resolve(name))
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("文件权限 = %04o, want 0644", perm)
	}
}

// TestHelperBranches 覆盖 normalizeFormat/fieldLabel/rowsAreOfficial 与 custom key 冲突等
// 不易通过组合场景命中的直接分支。
func TestHelperBranches(t *testing.T) {
	if got := normalizeFormat(""); got != "txt" {
		t.Fatalf("normalizeFormat(\"\") = %q, want txt", got)
	}
	if got := normalizeFormat(" CSV "); got != "csv" {
		t.Fatalf("normalizeFormat(\" CSV \") = %q, want csv", got)
	}
	if got := fieldLabel("weird", nil); got != "weird" {
		t.Fatalf("未知 key 标题 = %q, want weird", got)
	}
	if rowsAreOfficial(nil) {
		t.Fatal("空集合应视为非官方")
	}

	// 显式 key 命中 custom key 的分支。
	got := resolveFields("note", "csv", []Row{{"ip": "1.1.1.1"}}, parseCustomFields("note:hi"))
	if !reflect.DeepEqual(got, []string{"note"}) {
		t.Fatalf("custom key 显式选择 = %v, want [note]", got)
	}

	// 重复 key 生成的候选与新 key 冲突时，循环递增后缀直至不冲突。
	fields := parseCustomFields("a1:x,a:1,a:2")
	keys := make([]string, 0, len(fields))
	for _, f := range fields {
		keys = append(keys, f.Key)
	}
	if !reflect.DeepEqual(keys, []string{"a1", "a", "a2"}) {
		t.Fatalf("冲突后缀 keys = %v, want [a1 a a2]", keys)
	}
}

// intPtrValue 返回 int 指针，供数值过滤测试使用。
func intPtrValue(value int) *int { return &value }

// floatPtrValue 返回 float64 指针，供数值过滤测试使用。
func floatPtrValue(value float64) *float64 { return &value }

// TestFilterNumericThresholds 验证延迟/丢包/网速三个数值条件的边界与缺失行处理。
func TestFilterNumericThresholds(t *testing.T) {
	rows := []Row{
		{"ip": "a", "latency": "10ms", "lossRate": "0%", "speed": "5.00MB/s"},
		{"ip": "b", "latency": "50ms", "lossRate": "10%", "speed": "1.00MB/s"},
		{"ip": "c", "latency": "", "lossRate": "", "speed": ""},
		{"ip": "d", "latency": "abc", "lossRate": "abc", "speed": "未测速"},
		{"ip": "e", "latency": "10ms", "lossRate": "25%", "speed": "0.50MB/s"},
	}

	ips := func(list []Row) []string {
		out := make([]string, 0, len(list))
		for _, row := range list {
			out = append(out, row["ip"])
		}
		return out
	}

	// 延迟：严格小于上限；0/ nil 关闭；缺失/不可解析丢弃。
	if got := ips(Filter(rows, Options{IPType: "all", StartRow: 1, LatencyMax: intPtrValue(50)})); !reflect.DeepEqual(got, []string{"a", "e"}) {
		t.Fatalf("latencyMax=50 = %v, want [a e]", got)
	}
	if got := ips(Filter(rows, Options{IPType: "all", StartRow: 1, LatencyMax: intPtrValue(0)})); len(got) != len(rows) {
		t.Fatalf("latencyMax=0 应关闭过滤, got %v", got)
	}

	// 丢包：0 仅 0%，>0 为 <=；nil 关闭；缺失/不可解析丢弃。
	if got := ips(Filter(rows, Options{IPType: "all", StartRow: 1, LossMax: floatPtrValue(0)})); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("lossMax=0 = %v, want [a]", got)
	}
	if got := ips(Filter(rows, Options{IPType: "all", StartRow: 1, LossMax: floatPtrValue(10)})); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("lossMax=10 = %v, want [a b]", got)
	}

	// 网速：严格大于下限；0/ nil 关闭；未测速/缺失丢弃。
	if got := ips(Filter(rows, Options{IPType: "all", StartRow: 1, SpeedMin: floatPtrValue(1)})); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("speedMin=1 = %v, want [a]", got)
	}
	if got := ips(Filter(rows, Options{IPType: "all", StartRow: 1, SpeedMin: floatPtrValue(0)})); len(got) != len(rows) {
		t.Fatalf("speedMin=0 应关闭过滤, got %v", got)
	}
}

// TestFilterNumericOrderAndRange 验证三条件为 AND，且行区间在数值过滤之后应用。
func TestFilterNumericOrderAndRange(t *testing.T) {
	rows := []Row{
		{"ip": "a", "latency": "10ms", "lossRate": "0%", "speed": "5.00MB/s"},
		{"ip": "b", "latency": "20ms", "lossRate": "0%", "speed": "5.00MB/s"},
		{"ip": "c", "latency": "20ms", "lossRate": "20%", "speed": "5.00MB/s"},
		{"ip": "d", "latency": "20ms", "lossRate": "0%", "speed": "1.00MB/s"},
	}
	opts := Options{
		IPType:     "all",
		LatencyMax: intPtrValue(30),
		LossMax:    floatPtrValue(0),
		SpeedMin:   floatPtrValue(2),
		StartRow:   1,
		EndRow:     1,
	}
	got := Filter(rows, opts)
	if len(got) != 1 || got[0]["ip"] != "a" {
		t.Fatalf("AND + 区间 = %v, want [a]", got)
	}

	// 若区间先于数值过滤，EndRow=2 会保留 a、b；正确顺序下区间作用于过滤后的 [a b]。
	opts.EndRow = 2
	got = Filter(rows, opts)
	if len(got) != 2 || got[0]["ip"] != "a" || got[1]["ip"] != "b" {
		t.Fatalf("区间应作用于过滤后结果: %v", got)
	}
}

// TestMatchNumeric 验证逐行谓词与 Filter 语义一致。
func TestMatchNumeric(t *testing.T) {
	opts := Options{LatencyMax: intPtrValue(50), LossMax: floatPtrValue(0), SpeedMin: floatPtrValue(1)}
	if !MatchNumeric(Row{"latency": "10ms", "lossRate": "0%", "speed": "2MB/s"}, opts) {
		t.Fatal("满足条件的行应匹配")
	}
	if MatchNumeric(Row{"latency": "", "lossRate": "0%", "speed": "2MB/s"}, opts) {
		t.Fatal("缺失延迟应不匹配")
	}
	if MatchNumeric(Row{"latency": "10ms", "lossRate": "1%", "speed": "2MB/s"}, opts) {
		t.Fatal("丢包超限应不匹配")
	}
	// 未启用的条件视为满足。
	if !MatchNumeric(Row{}, Options{}) {
		t.Fatal("无阈值时任意行应匹配")
	}
}

// TestCSVSanitizeCell 覆盖公式注入转义的单元格规则。
//
// 仅导出/上传内容套用；落盘原始 CSV 与原始下载不得调用（见 transport/ws 测试）。
func TestCSVSanitizeCell(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"=cmd", "'=cmd"},
		{"+cmd", "'+cmd"},
		{"-cmd", "'-cmd"},
		{"@cmd", "'@cmd"},
		{"\t=", "'\t="},
		{"\r=", "'\r="},
		{"-", "-"},
		{"-1", "-1"},
		{"-1.5", "-1.5"},
		{"-1e3", "-1e3"},
		{"+1", "'+1"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := CSVSanitizeCell(tc.in); got != tc.want {
			t.Fatalf("CSVSanitizeCell(%q) = %q，期望 %q", tc.in, got, tc.want)
		}
	}

	content, err := Format([]Row{{"ip": "=cmd", "port": "-1.5"}}, Options{Format: "csv", Fields: "ip,port"})
	if err != nil {
		t.Fatalf("Format 失败: %v", err)
	}
	if content != "IP地址,端口号\n'=cmd,-1.5\n" {
		t.Fatalf("导出 CSV 转义异常: %q", content)
	}
}
