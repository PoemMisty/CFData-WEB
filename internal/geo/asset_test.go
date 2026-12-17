package geo

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLocationsAsset 验证入库的 locations.json 能被解析且含已知条目。
// 资产缺失时跳过。
func TestLocationsAsset(t *testing.T) {
	path := filepath.Join("..", "..", "assets", DefaultLocationsFilename)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("locations 资产不存在，跳过: %v", err)
	}
	m, err := ParseLocations(data)
	if err != nil {
		t.Fatalf("解析 locations 资产失败: %v", err)
	}
	if len(m) == 0 {
		t.Fatal("locations 资产解析结果为空")
	}
	// TIA（地拉那）为资产中的已知条目，校验解析结果确有内容。
	if loc, ok := m["TIA"]; !ok || loc.City == "" {
		t.Fatalf("locations 资产缺少已知条目 TIA: %+v", loc)
	}
}

// TestIPCSVAsset 验证入库的 ip.csv 非空且含表头与数据行。
// 资产缺失时跳过。
func TestIPCSVAsset(t *testing.T) {
	path := filepath.Join("..", "..", "assets", "ip.csv")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("ip.csv 资产不存在，跳过: %v", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		t.Fatal("ip.csv 资产为空")
	}
	// 文件可能带 UTF-8 BOM，按行切分后仅断言表头含 "IP" 与至少一条数据。
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		t.Fatalf("ip.csv 数据行过少: %d", len(lines))
	}
	if !strings.Contains(lines[0], "IP") {
		t.Fatalf("ip.csv 表头异常: %q", lines[0])
	}
}
