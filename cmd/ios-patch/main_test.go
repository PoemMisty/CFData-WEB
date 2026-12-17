package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildCLIFixture 构造最小可补丁 64 位 arm64 Mach-O 样本。
func buildCLIFixture() []byte {
	const (
		codeLimit = 8192
		pageSize  = 4096
		hashSize  = 32
		codeSlot  = 2
	)
	dylib := "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
	dylibSize := 24 + len(dylib) + 1
	for dylibSize%8 != 0 {
		dylibSize++
	}
	sizeofcmds := 24 + dylibSize + 16
	data := make([]byte, codeLimit)
	binary.LittleEndian.PutUint32(data[0:4], 0xFEEDFACF)
	binary.LittleEndian.PutUint32(data[4:8], 0x0100000C)
	binary.LittleEndian.PutUint32(data[12:16], 2)
	binary.LittleEndian.PutUint32(data[16:20], 3)
	binary.LittleEndian.PutUint32(data[20:24], uint32(sizeofcmds))
	binary.LittleEndian.PutUint32(data[32:36], 0x32)
	binary.LittleEndian.PutUint32(data[36:40], 24)
	binary.LittleEndian.PutUint32(data[40:44], 1)
	off := 56
	binary.LittleEndian.PutUint32(data[off:off+4], 0xC)
	binary.LittleEndian.PutUint32(data[off+4:off+8], uint32(dylibSize))
	binary.LittleEndian.PutUint32(data[off+8:off+12], 24)
	copy(data[off+24:], dylib)
	off += dylibSize
	blobLen := 20 + 44 + codeSlot*hashSize
	binary.LittleEndian.PutUint32(data[off:off+4], 0x1D)
	binary.LittleEndian.PutUint32(data[off+4:off+8], 16)
	binary.LittleEndian.PutUint32(data[off+8:off+12], codeLimit)
	binary.LittleEndian.PutUint32(data[off+12:off+16], uint32(blobLen))

	cdLen := 44 + codeSlot*hashSize
	blob := make([]byte, blobLen)
	binary.BigEndian.PutUint32(blob[0:4], 0xFADE0CC0)
	binary.BigEndian.PutUint32(blob[4:8], uint32(blobLen))
	binary.BigEndian.PutUint32(blob[8:12], 1)
	binary.BigEndian.PutUint32(blob[12:16], 0)
	binary.BigEndian.PutUint32(blob[16:20], 20)
	cd := blob[20:]
	binary.BigEndian.PutUint32(cd[0:4], 0xFADE0C02)
	binary.BigEndian.PutUint32(cd[4:8], uint32(cdLen))
	binary.BigEndian.PutUint32(cd[12:16], 0x2)
	binary.BigEndian.PutUint32(cd[16:20], 44)
	binary.BigEndian.PutUint32(cd[28:32], codeSlot)
	binary.BigEndian.PutUint32(cd[32:36], codeLimit)
	cd[36] = hashSize
	cd[37] = 2
	cd[39] = 12
	for slot := 0; slot < codeSlot; slot++ {
		start := slot * pageSize
		end := start + pageSize
		if end > codeLimit {
			end = codeLimit
		}
		digest := sha256.Sum256(data[start:end])
		copy(cd[44+slot*hashSize:], digest[:])
	}
	return append(data, blob...)
}

// TestRunUsageAndErrors 验证参数用法退出码 2 与执行失败退出码 1。
func TestRunUsageAndErrors(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{name: "无参数", args: nil, wantCode: 2, wantStderr: "usage: ios-patch"},
		{name: "单参数", args: []string{"a"}, wantCode: 2, wantStderr: "usage: ios-patch"},
		{name: "verify 缺文件", args: []string{"--verify-only"}, wantCode: 2, wantStderr: "usage: ios-patch"},
		{name: "verify 不存在", args: []string{"--verify-only", "/no/such/file"}, wantCode: 1, wantStderr: "error:"},
		{name: "patch 不存在", args: []string{"/no/such/file", "/tmp/out"}, wantCode: 1, wantStderr: "error:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(tc.args, &stdout, &stderr); got != tc.wantCode {
				t.Fatalf("run(%v) = %d，期望 %d，stderr=%q", tc.args, got, tc.wantCode, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q，期望包含 %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

// TestRunPatchAndVerify 验证 CLI 正反路径：未补丁校验失败、补丁后校验成功。
func TestRunPatchAndVerify(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "darwin-arm64")
	dst := filepath.Join(dir, "ios-arm64")
	if err := os.WriteFile(src, buildCLIFixture(), 0o755); err != nil {
		t.Fatalf("写入样本失败: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if got := run([]string{"--verify-only", src}, &stdout, &stderr); got != 1 {
		t.Fatalf("未补丁校验应返回 1，实际 %d", got)
	}
	stdout.Reset()
	stderr.Reset()
	if got := run([]string{src, dst}, &stdout, &stderr); got != 0 {
		t.Fatalf("Patch 应返回 0，实际 %d，stderr=%q", got, stderr.String())
	}
	if !strings.Contains(stdout.String(), "patched") {
		t.Fatalf("stdout 缺少 patched: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if got := run([]string{"--verify-only", dst}, &stdout, &stderr); got != 0 {
		t.Fatalf("补丁后校验应返回 0，实际 %d，stderr=%q", got, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verify OK") {
		t.Fatalf("stdout 缺少 verify OK: %q", stdout.String())
	}
}
