package iosmacho

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixtureOptions 控制合成 Mach-O 测试样本的关键字段。
type fixtureOptions struct {
	// platform 是 LC_BUILD_VERSION.platform；0 表示保留默认 macOS(1)。
	platform uint32
	// dylibs 是要写入的 LC_LOAD_DYLIB 路径列表。
	dylibs []string
	// flags 是 CodeDirectory flags；0 表示保留默认 ad-hoc(0x2)。
	flags uint32
	// noBuildVersion 为 true 时不写入 LC_BUILD_VERSION 命令。
	noBuildVersion bool
	// noSignature 为 true 时不写入 LC_CODE_SIGNATURE 命令。
	noSignature bool
	// cpuType 非 0 时覆盖 CPU 类型。
	cpuType uint32
}

// align8 把 n 向上对齐到 8 字节。
func align8(n int) int {
	if rem := n % 8; rem != 0 {
		return n + 8 - rem
	}
	return n
}

// dylibCommandBytes 构造单条 LC_LOAD_DYLIB 命令字节（路径以 NUL 结尾并对齐 8）。
func dylibCommandBytes(path string) []byte {
	raw := len(path) + 1
	padded := align8(raw)
	cmdSize := 24 + padded
	buf := make([]byte, cmdSize)
	binary.LittleEndian.PutUint32(buf[0:4], lcLoadDylib)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(cmdSize))
	binary.LittleEndian.PutUint32(buf[8:12], 24)
	copy(buf[24:], path)
	return buf
}

// buildFixture 生成满足解析约束的合成 64 位 arm64 Mach-O 及其 ad-hoc 签名。
func buildFixture(t *testing.T, opts fixtureOptions) []byte {
	t.Helper()
	platform := opts.platform
	if platform == 0 {
		platform = platformMacOS
	}
	flags := opts.flags
	if flags == 0 {
		flags = csAdhoc
	}
	arch := opts.cpuType
	if arch == 0 {
		arch = cpuTypeARM64
	}
	dylibs := opts.dylibs
	if dylibs == nil {
		dylibs = []string{
			"/usr/lib/libSystem.B.dylib",
			"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
		}
	}

	const codeLimit = uint32(csPageSize * 2)
	commands := make([][]byte, 0, len(dylibs)+2)
	if !opts.noBuildVersion {
		cmd := make([]byte, 24)
		binary.LittleEndian.PutUint32(cmd[0:4], lcBuildVersion)
		binary.LittleEndian.PutUint32(cmd[4:8], 24)
		binary.LittleEndian.PutUint32(cmd[8:12], platform)
		commands = append(commands, cmd)
	}
	for _, path := range dylibs {
		commands = append(commands, dylibCommandBytes(path))
	}
	sizeofcmds := 0
	for _, cmd := range commands {
		sizeofcmds += len(cmd)
	}
	if !opts.noSignature {
		sizeofcmds += 16
	}

	data := make([]byte, int(codeLimit))
	binary.LittleEndian.PutUint32(data[0:4], machMagic64)
	binary.LittleEndian.PutUint32(data[4:8], arch)
	binary.LittleEndian.PutUint32(data[12:16], machExecute)
	ncmds := len(commands)
	if !opts.noSignature {
		ncmds++
	}
	binary.LittleEndian.PutUint32(data[16:20], uint32(ncmds))
	binary.LittleEndian.PutUint32(data[20:24], uint32(sizeofcmds))

	offset := 32
	for _, cmd := range commands {
		copy(data[offset:], cmd)
		offset += len(cmd)
	}
	cursor := offset
	if !opts.noSignature {
		// datasize = 20 字节 superblob 头 + 44 字节 CodeDirectory 头 + nCodeSlots*32。
		nCodeSlots := (codeLimit + csPageSize - 1) / csPageSize
		datasize := uint32(20 + 44 + int(nCodeSlots)*csHashSizeSHA256)
		binary.LittleEndian.PutUint32(data[cursor:cursor+4], lcCodeSignature)
		binary.LittleEndian.PutUint32(data[cursor+4:cursor+8], 16)
		binary.LittleEndian.PutUint32(data[cursor+8:cursor+12], codeLimit)
		binary.LittleEndian.PutUint32(data[cursor+12:cursor+16], datasize)
		cursor += 16
	}
	for i := cursor; i < len(data); i++ {
		data[i] = byte(i*31 + 7)
	}
	if opts.noSignature {
		return data
	}
	return append(data, buildSignature(data, codeLimit, flags)...)
}

// buildSignature 按给定代码区与 flags 生成 superblob + CodeDirectory 签名。
func buildSignature(code []byte, codeLimit, flags uint32) []byte {
	nCodeSlots := (codeLimit + csPageSize - 1) / csPageSize
	cdLength := uint32(44 + int(nCodeSlots)*csHashSizeSHA256)
	cd := make([]byte, cdLength)
	binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDirectory)
	binary.BigEndian.PutUint32(cd[4:8], cdLength)
	binary.BigEndian.PutUint32(cd[8:12], 0x20400)
	binary.BigEndian.PutUint32(cd[12:16], flags)
	binary.BigEndian.PutUint32(cd[16:20], 44)
	binary.BigEndian.PutUint32(cd[20:24], 44)
	binary.BigEndian.PutUint32(cd[28:32], nCodeSlots)
	binary.BigEndian.PutUint32(cd[32:36], codeLimit)
	cd[36] = csHashSizeSHA256
	cd[37] = csHashTypeSHA256
	cd[39] = csPageSize4KLog2
	for slot := uint32(0); slot < nCodeSlots; slot++ {
		digest := slotDigest(code, codeLimit, slot)
		copy(cd[44+int(slot)*csHashSizeSHA256:], digest[:])
	}
	blobLength := uint32(20 + len(cd))
	blob := make([]byte, blobLength)
	binary.BigEndian.PutUint32(blob[0:4], csMagicEmbeddedSignature)
	binary.BigEndian.PutUint32(blob[4:8], blobLength)
	binary.BigEndian.PutUint32(blob[8:12], 1)
	binary.BigEndian.PutUint32(blob[12:16], 0)
	binary.BigEndian.PutUint32(blob[16:20], 20)
	copy(blob[20:], cd)
	return blob
}

// writeFixture 把样本写入临时目录并返回路径。
func writeFixture(t *testing.T, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("写入样本失败: %v", err)
	}
	return path
}

// TestPatchAndVerify 覆盖平台改写、dylib 等长改写、签名重算、权限保留与校验输出。
func TestPatchAndVerify(t *testing.T) {
	src := writeFixture(t, "src-macos", buildFixture(t, fixtureOptions{}), 0o755)
	dst := filepath.Join(t.TempDir(), "dst-ios")
	var out bytes.Buffer
	if err := Patch(src, dst, &out); err != nil {
		t.Fatalf("Patch 失败: %v", err)
	}
	text := out.String()
	for _, want := range []string{"platform 1 -> 2", "CoreFoundation.framework/CoreFoundation", "ad-hoc re-sign complete", "patched src-macos -> "} {
		if !strings.Contains(text, want) {
			t.Fatalf("Patch 输出缺少 %q:\n%s", want, text)
		}
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("stat dst 失败: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("dst 权限 = %o，期望 755", info.Mode().Perm())
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("读取 dst 失败: %v", err)
	}
	commands, err := iterCommands(data)
	if err != nil {
		t.Fatalf("解析 dst 命令失败: %v", err)
	}
	platform, err := findPlatform(data, commands)
	if err != nil || platform != platformIOS {
		t.Fatalf("dst platform = %d, err=%v，期望 iOS(2)", platform, err)
	}
	dylibs, err := iterDylibs(data, commands)
	if err != nil {
		t.Fatalf("解析 dst dylib 失败: %v", err)
	}
	for _, dylib := range dylibs {
		if strings.Contains(dylib.rawPath, "/Versions/") {
			t.Fatalf("dst 仍含版本化路径: %s", dylib.rawPath)
		}
	}
	var verifyOut bytes.Buffer
	if err := Verify(dst, &verifyOut); err != nil {
		t.Fatalf("Verify 失败: %v", err)
	}
	for _, want := range []string{"verify OK", "platform=2 (iOS)", "signature=code slots 2/2 all match"} {
		if !strings.Contains(verifyOut.String(), want) {
			t.Fatalf("Verify 输出缺少 %q:\n%s", want, verifyOut.String())
		}
	}
	if entries, err := os.ReadDir(filepath.Dir(dst)); err == nil {
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ".tmp-") {
				t.Fatalf("dst 目录残留临时文件 %s", entry.Name())
			}
		}
	}
}

// TestPatchRejectsInvalidInputs 覆盖非 ad-hoc 签名、缺少构建版本与非 arm64 架构拒绝。
func TestPatchRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "非 ad-hoc 签名拒绝重签",
			data: buildFixture(t, fixtureOptions{flags: 0x10000}),
			want: "refusing to re-sign",
		},
		{
			name: "缺少 LC_BUILD_VERSION",
			data: buildFixture(t, fixtureOptions{noBuildVersion: true}),
			want: "no LC_BUILD_VERSION",
		},
		{
			name: "x86_64 架构拒绝",
			data: buildFixture(t, fixtureOptions{cpuType: 0x01000007}),
			want: "unsupported CPU type",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := writeFixture(t, "src", tc.data, 0o755)
			dst := filepath.Join(t.TempDir(), "dst")
			err := Patch(src, dst, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Patch 错误 = %v，期望包含 %q", err, tc.want)
			}
			if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
				t.Fatalf("失败时不应产出 dst")
			}
		})
	}
}

// TestVerifyRejectsInvalidArtifacts 覆盖平台、dylib、签名槽与结构错误。
func TestVerifyRejectsInvalidArtifacts(t *testing.T) {
	t.Run("未补丁平台", func(t *testing.T) {
		path := writeFixture(t, "macos", buildFixture(t, fixtureOptions{}), 0o755)
		err := Verify(path, nil)
		if err == nil || !strings.Contains(err.Error(), "expected iOS(2)") {
			t.Fatalf("Verify 错误 = %v，期望平台不符", err)
		}
	})
	t.Run("残留版本化 dylib", func(t *testing.T) {
		data := buildFixture(t, fixtureOptions{
			platform: platformIOS,
			dylibs:   []string{"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"},
		})
		path := writeFixture(t, "versions", data, 0o755)
		err := Verify(path, nil)
		if err == nil || !strings.Contains(err.Error(), "versioned path") {
			t.Fatalf("Verify 错误 = %v，期望版本化路径拒绝", err)
		}
	})
	t.Run("签名槽被篡改", func(t *testing.T) {
		src := writeFixture(t, "src", buildFixture(t, fixtureOptions{}), 0o755)
		dst := filepath.Join(t.TempDir(), "ios")
		if err := Patch(src, dst, nil); err != nil {
			t.Fatalf("Patch 失败: %v", err)
		}
		data, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("读取失败: %v", err)
		}
		data[5000] ^= 0xFF
		path := writeFixture(t, "tampered", data, 0o755)
		if err := Verify(path, nil); err == nil || !strings.Contains(err.Error(), "code signature slot mismatch") {
			t.Fatalf("Verify 错误 = %v，期望槽位不匹配", err)
		}
	})
	t.Run("缺少代码签名", func(t *testing.T) {
		data := buildFixture(t, fixtureOptions{
			platform:    platformIOS,
			noSignature: true,
			dylibs:      []string{"/usr/lib/libSystem.B.dylib"},
		})
		path := writeFixture(t, "nosig", data, 0o755)
		if err := Verify(path, nil); err == nil || !strings.Contains(err.Error(), "missing LC_CODE_SIGNATURE") {
			t.Fatalf("Verify 错误 = %v，期望缺少签名", err)
		}
	})
	t.Run("非法 magic 与过短文件", func(t *testing.T) {
		badMagic := buildFixture(t, fixtureOptions{})
		binary.LittleEndian.PutUint32(badMagic[0:4], 0xDEADBEEF)
		path := writeFixture(t, "badmagic", badMagic, 0o755)
		if err := Verify(path, nil); err == nil || !strings.Contains(err.Error(), "unsupported Mach-O magic") {
			t.Fatalf("Verify 错误 = %v，期望 magic 错误", err)
		}
		short := writeFixture(t, "short", []byte{1, 2, 3, 4}, 0o755)
		if err := Verify(short, nil); err == nil || !strings.Contains(err.Error(), "too short") {
			t.Fatalf("Verify 错误 = %v，期望长度错误", err)
		}
	})
}

// TestPatchCleansTempWhenRenameFails 验证替换 dst 失败时临时文件被清理。
func TestPatchCleansTempWhenRenameFails(t *testing.T) {
	src := writeFixture(t, "src", buildFixture(t, fixtureOptions{}), 0o755)
	parent := t.TempDir()
	dst := filepath.Join(parent, "existing-dir")
	if err := os.Mkdir(dst, 0o755); err != nil {
		t.Fatalf("创建目标目录失败: %v", err)
	}
	if err := Patch(src, dst, nil); err == nil {
		t.Fatal("Patch 目标为已存在目录时应失败")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("读取目录失败: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("失败后残留临时文件 %s", entry.Name())
		}
	}
}
