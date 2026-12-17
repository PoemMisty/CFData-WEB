package geo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// TestParseLocations 覆盖正常解析、空 IATA、重复覆盖、大小写归一与非法输入。
func TestParseLocations(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		want    map[string]model.Location
		wantErr bool
	}{
		{
			name: "正常解析并归一",
			data: `[{"iata":"hkg","city":"Hong Kong"},{"iata":" SJC ","city":"San Jose"}]`,
			want: map[string]model.Location{
				"HKG": {Iata: "HKG", City: "Hong Kong"},
				"SJC": {Iata: "SJC", City: "San Jose"},
			},
		},
		{
			name: "空 IATA 跳过",
			data: `[{"iata":""},{"iata":"   "},{"iata":" NRT ","city":"Tokyo"}]`,
			want: map[string]model.Location{
				"NRT": {Iata: "NRT", City: "Tokyo"},
			},
		},
		{
			name: "重复 IATA 后者覆盖",
			data: `[{"iata":"HKG","city":"A"},{"iata":" hkg ","city":"B"}]`,
			want: map[string]model.Location{
				"HKG": {Iata: "HKG", City: "B"},
			},
		},
		{
			name: "小写归一",
			data: `[{"iata":"lax","city":"Los Angeles"}]`,
			want: map[string]model.Location{
				"LAX": {Iata: "LAX", City: "Los Angeles"},
			},
		},
		{
			name: "空数组返回空映射",
			data: `[]`,
			want: map[string]model.Location{},
		},
		{name: "空白输入报错", data: "   \n\t", wantErr: true},
		{name: "非法 JSON 报错", data: `[{"iata":`, wantErr: true},
		{name: "顶层 null 报错", data: `null`, wantErr: true},
		{name: "带空白的顶层 null 报错", data: `  null  `, wantErr: true},
		{name: "null 元素被跳过", data: `[null,{"iata":"HKG","city":"Hong Kong"}]`, want: map[string]model.Location{
			"HKG": {Iata: "HKG", City: "Hong Kong"},
		}},
		{name: "全 null 元素返回空映射", data: `[null,null]`, want: map[string]model.Location{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseLocations([]byte(tt.data))
			if tt.wantErr {
				if err == nil {
					t.Fatal("ParseLocations 应返回错误")
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseLocations 返回意外错误: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("解析结果不一致:\n got=%+v\nwant=%+v", got, tt.want)
			}
		})
	}
}

// TestLocationsLookup 覆盖命中、未命中、空白/小写与 nil 接收者。
func TestLocationsLookup(t *testing.T) {
	locs := NewLocations(map[string]model.Location{
		"HKG": {Iata: "hkg", City: "Hong Kong"},
	})

	if loc, ok := locs.Lookup(" hkg "); !ok || loc.City != "Hong Kong" {
		t.Fatalf("Lookup( hkg ) = (%+v, %v), want Hong Kong/true", loc, ok)
	}
	if _, ok := locs.Lookup("SJC"); ok {
		t.Fatal("Lookup(SJC) 应未命中")
	}
	if _, ok := locs.Lookup("   "); ok {
		t.Fatal("Lookup(空白) 应未命中")
	}
	if locs.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", locs.Len())
	}

	var nilLocs *Locations
	if _, ok := nilLocs.Lookup("HKG"); ok {
		t.Fatal("nil 接收者 Lookup 应返回 false")
	}
	if nilLocs.Len() != 0 {
		t.Fatalf("nil 接收者 Len() = %d, want 0", nilLocs.Len())
	}
	if NewLocations(nil).Len() != 0 {
		t.Fatal("NewLocations(nil) 应为空表")
	}

	// Location.Iata 为空时应回退到映射键。
	byKey := NewLocations(map[string]model.Location{"sjc": {City: "San Jose"}})
	if loc, ok := byKey.Lookup("SJC"); !ok || loc.City != "San Jose" {
		t.Fatalf("映射键回退失败: Lookup(SJC) = (%+v, %v)", loc, ok)
	}
}

// TestLoadLocationsFile 覆盖正常加载与文件缺失错误。
func TestLoadLocationsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "locations.json")
	if err := os.WriteFile(path, []byte(`[{"iata":"hkg","city":"Hong Kong"}]`), 0o600); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}
	locs, err := LoadLocationsFile(path)
	if err != nil {
		t.Fatalf("LoadLocationsFile 失败: %v", err)
	}
	if loc, ok := locs.Lookup("HKG"); !ok || loc.City != "Hong Kong" {
		t.Fatalf("加载后 Lookup(HKG) = (%+v, %v)", loc, ok)
	}

	missing := filepath.Join(dir, "missing.json")
	if _, err := LoadLocationsFile(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("缺失文件错误应可用 errors.Is(os.ErrNotExist) 判定，实际 %v", err)
	}
}

// TestLoadOrDownloadLocations 覆盖缺失下载、fetch 失败、文件存在不下载与 nil fetch。
func TestLoadOrDownloadLocations(t *testing.T) {
	ctx := context.Background()
	valid := []byte(`[{"iata":"hkg","city":"Hong Kong"}]`)

	t.Run("文件缺失时下载并写回", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "locations.json")
		var gotURL string
		fetch := func(_ context.Context, url string) ([]byte, error) {
			gotURL = url
			return valid, nil
		}
		locs, err := LoadOrDownloadLocations(ctx, path, fetch)
		if err != nil {
			t.Fatalf("LoadOrDownloadLocations 失败: %v", err)
		}
		if gotURL != DefaultLocationsURL {
			t.Fatalf("fetch URL = %q, want %q", gotURL, DefaultLocationsURL)
		}
		if loc, ok := locs.Lookup("HKG"); !ok || loc.City != "Hong Kong" {
			t.Fatalf("下载后 Lookup(HKG) = (%+v, %v)", loc, ok)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("下载后应写回文件: %v", err)
		}
	})

	t.Run("fetch 错误原样上抛", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "locations.json")
		sentinel := errors.New("download boom")
		fetch := func(context.Context, string) ([]byte, error) {
			return nil, sentinel
		}
		_, err := LoadOrDownloadLocations(ctx, path, fetch)
		if !errors.Is(err, sentinel) {
			t.Fatalf("错误应包含 sentinel，实际 %v", err)
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("下载失败不应写回文件，stat err=%v", statErr)
		}
	})

	t.Run("文件存在时不调用 fetch", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "locations.json")
		if err := os.WriteFile(path, valid, 0o600); err != nil {
			t.Fatalf("写入测试文件失败: %v", err)
		}
		called := false
		fetch := func(context.Context, string) ([]byte, error) {
			called = true
			return nil, errors.New("不应调用")
		}
		if _, err := LoadOrDownloadLocations(ctx, path, fetch); err != nil {
			t.Fatalf("LoadOrDownloadLocations 失败: %v", err)
		}
		if called {
			t.Fatal("文件存在时不应调用 fetch")
		}
	})

	t.Run("缺失且 fetch 为 nil 报错", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "locations.json")
		if _, err := LoadOrDownloadLocations(ctx, path, nil); err == nil {
			t.Fatal("缺失且 fetch 为 nil 应返回错误")
		}
	})

	runLoadOrDownloadInvalidContentCase(t, ctx)
}

// runLoadOrDownloadInvalidContentCase 覆盖下载内容非法时不写回文件的子用例。
func runLoadOrDownloadInvalidContentCase(t *testing.T, ctx context.Context) {
	t.Helper()
	t.Run("下载内容非法不写回", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "locations.json")
		fetch := func(context.Context, string) ([]byte, error) {
			return []byte("{bad"), nil
		}
		if _, err := LoadOrDownloadLocations(ctx, path, fetch); err == nil {
			t.Fatal("非法下载内容应返回错误")
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("非法下载内容不应写回文件，stat err=%v", statErr)
		}
	})
}

// TestLocationsConcurrentLookup 验证构造后并发 Lookup/Len 的竞态安全。
func TestLocationsConcurrentLookup(t *testing.T) {
	locs := NewLocations(map[string]model.Location{
		"HKG": {Iata: "HKG", City: "Hong Kong"},
		"SJC": {Iata: "SJC", City: "San Jose"},
	})

	const n = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 1000; j++ {
				locs.Lookup("hkg")
				locs.Lookup("SJC")
				locs.Len()
			}
		}()
	}
	close(start)
	wg.Wait()

	if locs.Len() != 2 {
		t.Fatalf("并发查询后 Len() = %d, want 2", locs.Len())
	}
}
