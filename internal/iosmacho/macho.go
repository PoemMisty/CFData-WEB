package iosmacho

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Mach-O 与代码签名格式常量。
const (
	// machMagic64 是 64 位小端 Mach-O magic（MH_MAGIC_64）。
	machMagic64 = 0xFEEDFACF
	// cpuTypeARM64 是 arm64 CPU 类型；拒绝 x86_64 等其他架构。
	cpuTypeARM64 = 0x0100000C
	// machExecute 是可执行文件类型 MH_EXECUTE。
	machExecute = 2
	// lcLoadDylib 是 LC_LOAD_DYLIB 命令号。
	lcLoadDylib = 0xC
	// lcLoadWeakDylib 是 LC_LOAD_WEAK_DYLIB 命令号。
	lcLoadWeakDylib = 0x80000018
	// lcBuildVersion 是 LC_BUILD_VERSION 命令号。
	lcBuildVersion = 0x32
	// lcCodeSignature 是 LC_CODE_SIGNATURE 命令号。
	lcCodeSignature = 0x1D
	// platformMacOS 是 LC_BUILD_VERSION.platform 的 macOS 取值。
	platformMacOS = 1
	// platformIOS 是 LC_BUILD_VERSION.platform 的 iOS 取值。
	platformIOS = 2
	// csMagicEmbeddedSignature 是 embedded signature superblob magic。
	csMagicEmbeddedSignature = 0xFADE0CC0
	// csMagicCodeDirectory 是 CodeDirectory blob magic。
	csMagicCodeDirectory = 0xFADE0C02
	// csHashTypeSHA256 是 CodeDirectory hashType 的 SHA-256 取值。
	csHashTypeSHA256 = 2
	// csPageSize4KLog2 是 CodeDirectory pageSize 取值（4096 = 1<<12）。
	csPageSize4KLog2 = 12
	// csHashSizeSHA256 是 SHA-256 摘要字节数。
	csHashSizeSHA256 = 32
	// csPageSize 是代码槽分页字节数（4 KiB）。
	csPageSize = 1 << csPageSize4KLog2
	// csAdhoc 是 CodeDirectory 的 ad-hoc 签名标志位。
	csAdhoc = 0x2
	// csLinkerSigned 是 CodeDirectory 的链接器临时签名标志位。
	csLinkerSigned = 0x20000
)

// pathMap 把 macOS framework 版本目录路径映射为 iOS 可用路径。
//
// iOS 无 Versions/A|C 目录且映射目标更短，因此可在原位置补 NUL 原地改写，保持
// cmdsize 与文件布局不变。
var pathMap = map[string]string{
	"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation": "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
	"/System/Library/Frameworks/Security.framework/Versions/A/Security":             "/System/Library/Frameworks/Security.framework/Security",
	"/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation":         "/System/Library/Frameworks/Foundation.framework/Foundation",
	"/usr/lib/libSystem.B.dylib": "/usr/lib/libSystem.B.dylib",
}

// knownDylibPaths 是已知可在 iOS 上使用的 dylib 路径集合，用于校验警告判定。
var knownDylibPaths = map[string]struct{}{
	"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation": {},
	"/System/Library/Frameworks/Security.framework/Security":             {},
	"/System/Library/Frameworks/Foundation.framework/Foundation":         {},
	"/usr/lib/libSystem.B.dylib":                                         {},
	"/usr/lib/libresolv.9.dylib":                                         {},
}

// machHeader 是解析校验后的 64 位 Mach-O 头关键字段。
type machHeader struct {
	// cpuType 是 CPU 类型（必须为 arm64）。
	cpuType uint32
	// ncmds 是 load command 数量。
	ncmds uint32
	// sizeofcmds 是 load command 区字节数。
	sizeofcmds uint32
}

// loadCommand 是遍历得到的单个 load command 位置与大小。
type loadCommand struct {
	// cmd 是命令号。
	cmd uint32
	// cmdSize 是命令总字节数。
	cmdSize uint32
	// offset 是命令在文件中的绝对偏移。
	offset int
}

// codeDirectory 是解析后的 CodeDirectory 关键字段，偏移均为文件绝对偏移或
// CodeDirectory 内相对偏移（按字段名语义区分）。
type codeDirectory struct {
	// abs 是 CodeDirectory 在文件中的绝对起始偏移。
	abs int
	// length 是 CodeDirectory blob 总长度。
	length uint32
	// flags 是 CodeDirectory 签名标志。
	flags uint32
	// hashOffset 是代码槽哈希区相对 CodeDirectory 起点的偏移。
	hashOffset uint32
	// nSpecialSlots 是特殊槽数量（哈希区之前、不参与改写）。
	nSpecialSlots uint32
	// nCodeSlots 是代码页哈希槽数量。
	nCodeSlots uint32
	// codeLimit 是参与签名的代码字节上限。
	codeLimit uint32
	// hashSize 是单个哈希摘要字节数。
	hashSize uint8
	// hashType 是哈希算法类型（仅支持 SHA-256=2）。
	hashType uint8
	// pageSize 是页大小对数（仅支持 4096=12）。
	pageSize uint8
}

// parseMachHeader 校验 Mach-O 头并解析关键字段。
//
// 仅接受 64 位小端、arm64 架构且文件类型为 MH_EXECUTE 的 Mach-O：x86_64 同样
// 满足 MH_MAGIC_64，因此必须同时校验 cputype 与 filetype。长度不足、magic/
// 架构/类型不符或 ncmds 异常时返回错误。
func parseMachHeader(data []byte) (machHeader, error) {
	if len(data) < 32 {
		return machHeader{}, errors.New("file is too short to be a 64-bit Mach-O")
	}
	magic := binary.LittleEndian.Uint32(data[0:4])
	cpuType := binary.LittleEndian.Uint32(data[4:8])
	fileType := binary.LittleEndian.Uint32(data[12:16])
	ncmds := binary.LittleEndian.Uint32(data[16:20])
	sizeofcmds := binary.LittleEndian.Uint32(data[20:24])
	if magic != machMagic64 {
		return machHeader{}, fmt.Errorf("unsupported Mach-O magic: 0x%08X (only 64-bit little-endian 0xFEEDFACF is supported)", magic)
	}
	if cpuType != cpuTypeARM64 {
		return machHeader{}, fmt.Errorf("unsupported CPU type: 0x%08X (only arm64=0x0100000C is supported; x86_64 and others are rejected)", cpuType)
	}
	if fileType != machExecute {
		return machHeader{}, fmt.Errorf("unsupported Mach-O file type: %d (only MH_EXECUTE=2 is supported)", fileType)
	}
	if ncmds > 10000 {
		return machHeader{}, fmt.Errorf("invalid load command count: %d", ncmds)
	}
	return machHeader{cpuType: cpuType, ncmds: ncmds, sizeofcmds: sizeofcmds}, nil
}

// commandsEnd 返回 load command 区尾偏移 32+sizeofcmds，并校验其不越过文件末尾。
func commandsEnd(data []byte) (int, error) {
	hdr, err := parseMachHeader(data)
	if err != nil {
		return 0, err
	}
	end := 32 + int(hdr.sizeofcmds)
	if end > len(data) {
		return 0, fmt.Errorf("load command region out of bounds: 32+%d=%d > file size %d", hdr.sizeofcmds, end, len(data))
	}
	return end, nil
}

// iterCommands 遍历 load command 并执行边界校验。
//
// 每个命令头需落在 load command 区内、cmdsize>=8 且不越过区尾；任何越界都返回
// 错误，避免按损坏的 cmdsize 改写任意文件字节。
func iterCommands(data []byte) ([]loadCommand, error) {
	hdr, err := parseMachHeader(data)
	if err != nil {
		return nil, err
	}
	end := 32 + int(hdr.sizeofcmds)
	if end > len(data) {
		return nil, fmt.Errorf("load command region out of bounds: 32+%d=%d > file size %d", hdr.sizeofcmds, end, len(data))
	}
	commands := make([]loadCommand, 0, hdr.ncmds)
	offset := 32
	for index := uint32(0); index < hdr.ncmds; index++ {
		if offset+8 > end {
			return nil, fmt.Errorf("load command %d header out of bounds (offset=%d)", index, offset)
		}
		cmd := binary.LittleEndian.Uint32(data[offset : offset+4])
		cmdSize := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		if cmdSize < 8 || offset+int(cmdSize) > end {
			return nil, fmt.Errorf("load command %d has invalid size: cmd=0x%X cmdsize=%d", index, cmd, cmdSize)
		}
		commands = append(commands, loadCommand{cmd: cmd, cmdSize: cmdSize, offset: offset})
		offset += int(cmdSize)
	}
	return commands, nil
}

// codeSignatureRange 返回 LC_CODE_SIGNATURE 的 (dataoff, datasize)。
//
// 未发现该命令时返回 found=false；命令过短或范围越过文件末尾返回错误。
func codeSignatureRange(data []byte, commands []loadCommand) (dataoff, datasize uint32, found bool, err error) {
	for _, c := range commands {
		if c.cmd != lcCodeSignature {
			continue
		}
		if c.cmdSize < 16 {
			return 0, 0, false, fmt.Errorf("LC_CODE_SIGNATURE too short: cmdsize=%d", c.cmdSize)
		}
		dataoff = binary.LittleEndian.Uint32(data[c.offset+8 : c.offset+12])
		datasize = binary.LittleEndian.Uint32(data[c.offset+12 : c.offset+16])
		if int(dataoff) > len(data) || int(datasize) > len(data)-int(dataoff) {
			return 0, 0, false, fmt.Errorf("code signature range out of bounds: dataoff=%d datasize=%d file size=%d", dataoff, datasize, len(data))
		}
		return dataoff, datasize, true, nil
	}
	return 0, 0, false, nil
}

// parseCodeDirectories 解析 embedded signature superblob 中的 CodeDirectory。
//
// 仅支持单一 ad-hoc CodeDirectory（blob_type=0）；alternate CodeDirectory 或 CMS
// 等附加 blob 语义不同，直接返回错误避免只重算部分槽位。所有长度与偏移做边界
// 校验，返回的 codeDirectory 已含关键字段但尚未做 flags/哈希参数语义校验。
func parseCodeDirectories(data []byte, dataoff, datasize uint32) ([]codeDirectory, error) {
	start := int(dataoff)
	if datasize < 12 {
		return nil, errors.New("code signature blob is too short to parse superblob")
	}
	magic := binary.BigEndian.Uint32(data[start : start+4])
	length := binary.BigEndian.Uint32(data[start+4 : start+8])
	count := binary.BigEndian.Uint32(data[start+8 : start+12])
	if magic != csMagicEmbeddedSignature {
		return nil, fmt.Errorf("invalid code signature superblob magic: 0x%08X (expected 0xFADE0CC0)", magic)
	}
	if length > datasize || length < 12 || count > 64 {
		return nil, fmt.Errorf("invalid code signature superblob length/count: length=%d count=%d", length, count)
	}
	blobEnd := start + int(length)
	directories := make([]codeDirectory, 0, count)
	for index := uint32(0); index < count; index++ {
		entry := start + 12 + int(index)*8
		if entry+8 > blobEnd {
			return nil, errors.New("superblob BlobIndex out of bounds")
		}
		blobType := binary.BigEndian.Uint32(data[entry : entry+4])
		blobOffset := binary.BigEndian.Uint32(data[entry+4 : entry+8])
		if blobType != 0 {
			return nil, fmt.Errorf("unsupported code signature blob type: 0x%X (only a single ad-hoc CodeDirectory is supported)", blobType)
		}
		cdAbs := start + int(blobOffset)
		if cdAbs+44 > blobEnd {
			return nil, errors.New("CodeDirectory header out of bounds")
		}
		cd, err := decodeCodeDirectory(data, cdAbs, start, blobEnd)
		if err != nil {
			return nil, err
		}
		directories = append(directories, cd)
	}
	return directories, nil
}

// decodeCodeDirectory 从 cdAbs 解析单个 CodeDirectory 并校验 magic 与长度边界。
func decodeCodeDirectory(data []byte, cdAbs, blobStart, blobEnd int) (codeDirectory, error) {
	magic := binary.BigEndian.Uint32(data[cdAbs : cdAbs+4])
	length := binary.BigEndian.Uint32(data[cdAbs+4 : cdAbs+8])
	flags := binary.BigEndian.Uint32(data[cdAbs+12 : cdAbs+16])
	hashOffset := binary.BigEndian.Uint32(data[cdAbs+16 : cdAbs+20])
	nSpecial := binary.BigEndian.Uint32(data[cdAbs+24 : cdAbs+28])
	nCode := binary.BigEndian.Uint32(data[cdAbs+28 : cdAbs+32])
	codeLimit := binary.BigEndian.Uint32(data[cdAbs+32 : cdAbs+36])
	hashSize := data[cdAbs+36]
	hashType := data[cdAbs+37]
	pageSize := data[cdAbs+39]
	if magic != csMagicCodeDirectory {
		return codeDirectory{}, fmt.Errorf("invalid CodeDirectory magic: 0x%08X", magic)
	}
	if length < 44 || cdAbs+int(length) > blobEnd {
		return codeDirectory{}, fmt.Errorf("CodeDirectory length out of bounds: %d", length)
	}
	return codeDirectory{
		abs:           cdAbs,
		length:        length,
		flags:         flags,
		hashOffset:    hashOffset,
		nSpecialSlots: nSpecial,
		nCodeSlots:    nCode,
		codeLimit:     codeLimit,
		hashSize:      hashSize,
		hashType:      hashType,
		pageSize:      pageSize,
	}, nil
}

// validateCodeDirectory 校验签名类型、哈希参数与槽位范围。
//
// 真实现代签名（未含 CS_ADHOC/CS_LINKER_SIGNED 位）必须拒绝，避免破坏平台签名
// 或因重算恰好匹配造成“假通过”；codeLimit 必须覆盖 load command 区，否则本次
// 对平台/dylib 的改写不受签名保护。nCodeSlots 必须等于按 codeLimit 向上取整的
// 页数，且哈希槽不得越过 CodeDirectory。
func validateCodeDirectory(cd codeDirectory, dataoff, commandsEnd int) error {
	if cd.flags&(csAdhoc|csLinkerSigned) == 0 {
		return fmt.Errorf("CodeDirectory flags=0x%X lacks CS_ADHOC(0x2)/CS_LINKER_SIGNED(0x20000); refusing to re-sign a real distribution signature", cd.flags)
	}
	if cd.hashType != csHashTypeSHA256 {
		return fmt.Errorf("unsupported CodeDirectory hashType=%d (only SHA-256=2 is supported)", cd.hashType)
	}
	if cd.pageSize != csPageSize4KLog2 {
		return fmt.Errorf("unsupported CodeDirectory pageSize=%d (only 4096=12 is supported)", cd.pageSize)
	}
	if cd.hashSize != csHashSizeSHA256 {
		return fmt.Errorf("CodeDirectory hashSize=%d (SHA-256 expects 32)", cd.hashSize)
	}
	if int(cd.codeLimit) < commandsEnd {
		return fmt.Errorf("CodeDirectory codeLimit=%d is smaller than load command region end %d (signature does not cover Mach-O header and load commands)", cd.codeLimit, commandsEnd)
	}
	if cd.codeLimit == 0 || int(cd.codeLimit) > dataoff {
		return fmt.Errorf("CodeDirectory codeLimit=%d is invalid (expected 0<limit<=signature start %d)", cd.codeLimit, dataoff)
	}
	expectedSlots := (cd.codeLimit + csPageSize - 1) / csPageSize
	if cd.nCodeSlots != expectedSlots {
		return fmt.Errorf("CodeDirectory nCodeSlots=%d does not match codeLimit-derived value %d", cd.nCodeSlots, expectedSlots)
	}
	slotsStart := cd.hashOffset
	slotsEnd := uint64(slotsStart) + uint64(cd.nCodeSlots)*uint64(cd.hashSize)
	if uint64(cd.hashOffset) < uint64(cd.nSpecialSlots)*uint64(cd.hashSize) || slotsEnd > uint64(cd.length) {
		return fmt.Errorf("CodeDirectory hash slots out of bounds: hashOffset=%d nSpecial=%d nCode=%d length=%d", cd.hashOffset, cd.nSpecialSlots, cd.nCodeSlots, cd.length)
	}
	return nil
}

// slotDigest 计算第 slot 个代码槽覆盖的页范围 SHA-256 摘要。
func slotDigest(data []byte, codeLimit uint32, slot uint32) [csHashSizeSHA256]byte {
	start := int(slot) * csPageSize
	end := start + csPageSize
	if end > int(codeLimit) {
		end = int(codeLimit)
	}
	return sha256.Sum256(data[start:end])
}

// resignAdhoc 重算 ad-hoc 代码签名的全部代码槽哈希（原地修改 data）。
//
// 无 LC_CODE_SIGNATURE 时向 out 写提示并返回（是否强制要求签名由 Verify 决定）；
// 签名结构非法或 flags 非 ad-hoc/linker 时返回错误。逐 CodeDirectory 在写入前
// 校验合法性，任一失败立即返回并整体放弃（仅内存改写不落盘，前序槽位随错误
// 丢弃，不影响磁盘文件）；通过校验的 CodeDirectory 按顺序全部重算。
func resignAdhoc(data []byte, out io.Writer) error {
	commands, err := iterCommands(data)
	if err != nil {
		return err
	}
	dataoff, datasize, found, err := codeSignatureRange(data, commands)
	if err != nil {
		return err
	}
	if !found {
		fmt.Fprintln(out, "no LC_CODE_SIGNATURE found; skipping ad-hoc re-sign")
		return nil
	}
	commandsEnd, err := commandsEnd(data)
	if err != nil {
		return err
	}
	directories, err := parseCodeDirectories(data, dataoff, datasize)
	if err != nil {
		return err
	}
	totalSlots := uint32(0)
	codeLimit := uint32(0)
	for _, cd := range directories {
		if err := validateCodeDirectory(cd, int(dataoff), commandsEnd); err != nil {
			return err
		}
		totalSlots += cd.nCodeSlots
		codeLimit = cd.codeLimit
		for slot := uint32(0); slot < cd.nCodeSlots; slot++ {
			digest := slotDigest(data, cd.codeLimit, slot)
			writeAt := cd.abs + int(cd.hashOffset) + int(slot)*int(cd.hashSize)
			copy(data[writeAt:writeAt+int(cd.hashSize)], digest[:])
		}
	}
	if len(directories) == 0 {
		return errors.New("LC_CODE_SIGNATURE present but no CodeDirectory blob found")
	}
	fmt.Fprintf(out, "ad-hoc re-sign complete: nCodeSlots=%d codeLimit=%d\n", totalSlots, codeLimit)
	fmt.Fprintln(out, "iOS device still requires ldid + entitlements (no distribution signing performed)")
	return nil
}

// dylibCommand 是解析后的 dylib 命令路径信息。
type dylibCommand struct {
	// offset 是命令绝对起始偏移。
	offset int
	// nameOffset 是路径相对命令起点的偏移。
	nameOffset uint32
	// cmdSize 是命令总字节数。
	cmdSize uint32
	// rawPath 是 NUL 前的原始路径字节（字符串形式保留原始字节）。
	rawPath string
}

// iterDylibs 遍历 LC_LOAD_DYLIB 与 LC_LOAD_WEAK_DYLIB 并解析路径。
//
// 命令过短、name_offset 非法（<12 或 >=cmdsize）返回错误；路径取 name_offset 到
// 命令末尾并按首个 NUL 截断，与补丁改写和校验共用同一口径。
func iterDylibs(data []byte, commands []loadCommand) ([]dylibCommand, error) {
	result := make([]dylibCommand, 0)
	for _, c := range commands {
		if c.cmd != lcLoadDylib && c.cmd != lcLoadWeakDylib {
			continue
		}
		if c.cmdSize < 12 {
			return nil, fmt.Errorf("dylib command too short: cmdsize=%d", c.cmdSize)
		}
		nameOffset := binary.LittleEndian.Uint32(data[c.offset+8 : c.offset+12])
		if nameOffset < 12 || nameOffset >= c.cmdSize {
			return nil, fmt.Errorf("invalid dylib name_offset: name_offset=%d cmdsize=%d", nameOffset, c.cmdSize)
		}
		raw := data[c.offset+int(nameOffset) : c.offset+int(c.cmdSize)]
		if nul := bytes.IndexByte(raw, 0); nul >= 0 {
			raw = raw[:nul]
		}
		result = append(result, dylibCommand{
			offset:     c.offset,
			nameOffset: nameOffset,
			cmdSize:    c.cmdSize,
			rawPath:    string(raw),
		})
	}
	return result, nil
}

// patchData 对已读入的内存数据执行平台、dylib 路径改写并返回可读变更列表。
//
// 仅原地修改字节，不改变文件长度或 load command 排列。必须存在 LC_BUILD_VERSION，
// 否则无法在不重排命令的前提下改为 iOS，直接返回错误。
func patchData(data []byte, out io.Writer) ([]string, error) {
	if _, err := parseMachHeader(data); err != nil {
		return nil, err
	}
	commands, err := iterCommands(data)
	if err != nil {
		return nil, err
	}
	changes := make([]string, 0)
	buildVersionFound := false
	for _, c := range commands {
		if c.cmd != lcBuildVersion {
			continue
		}
		if c.cmdSize < 24 {
			return nil, fmt.Errorf("LC_BUILD_VERSION too short: cmdsize=%d", c.cmdSize)
		}
		platform := binary.LittleEndian.Uint32(data[c.offset+8 : c.offset+12])
		buildVersionFound = true
		if platform != platformIOS {
			binary.LittleEndian.PutUint32(data[c.offset+8:c.offset+12], platformIOS)
			changes = append(changes, fmt.Sprintf("platform %d -> %d", platform, platformIOS))
		} else {
			changes = append(changes, "platform is already iOS(2), skipped")
		}
	}
	if !buildVersionFound {
		return nil, errors.New("no LC_BUILD_VERSION found; artifact may only contain LC_VERSION_MIN_MACOSX and cannot be converted to iOS without reordering load commands")
	}
	dylibs, err := iterDylibs(data, commands)
	if err != nil {
		return nil, err
	}
	for _, dylib := range dylibs {
		replacement, ok := pathMap[dylib.rawPath]
		if !ok {
			continue
		}
		if len(replacement) > len(dylib.rawPath) {
			return nil, fmt.Errorf("replacement path is longer than original and cannot be rewritten in place: %s (original %d bytes)", replacement, len(dylib.rawPath))
		}
		patched := replacement + strings.Repeat("\x00", len(dylib.rawPath)-len(replacement))
		start := dylib.offset + int(dylib.nameOffset)
		copy(data[start:start+len(dylib.rawPath)], []byte(patched))
		if replacement != dylib.rawPath {
			changes = append(changes, fmt.Sprintf("dylib %s -> %s", dylib.rawPath, replacement))
		}
	}
	if err := resignAdhoc(data, out); err != nil {
		return nil, err
	}
	return changes, nil
}

// Patch 读取 src，改写平台/framework 路径、重算 ad-hoc 签名并原子写入 dst。
//
// 写入流程为“同目录临时文件 → Verify 校验 → os.Rename”：只有校验通过的临时文件
// 才会替换 dst；任何失败（含校验失败/I/O 错误）都会清理临时文件并保持原 dst
// 不变。权限保留源文件的可执行位（mode&0777）。out 可为 nil（丢弃进度输出）。
func Patch(src, dst string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	source := src
	info, err := os.Stat(source)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("input file does not exist: %s", src)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("failed to read input file %s: %w", src, err)
	}
	changes, err := patchData(data, out)
	if err != nil {
		return err
	}
	if err := writePatchedAtomic(source, dst, info.Mode(), data, out); err != nil {
		return err
	}
	fmt.Fprintf(out, "patched %s -> %s\n", filepath.Base(source), dst)
	for _, change := range changes {
		fmt.Fprintf(out, "  %s\n", change)
	}
	if len(changes) == 0 {
		fmt.Fprintln(out, "  (no changes needed)")
	}
	return nil
}

// writePatchedAtomic 以临时文件 → Verify → Rename 原子写出补丁产物并保留权限。
func writePatchedAtomic(source, dst string, mode os.FileMode, data []byte, out io.Writer) error {
	output := dst
	dir := filepath.Dir(output)
	temp, err := os.CreateTemp(dir, filepath.Base(output)+".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to write output file %s: %w", dst, err)
	}
	tempPath := temp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tempPath)
		}
	}()
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("failed to write output file %s: %w", dst, err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("failed to write output file %s: %w", dst, err)
	}
	if err := os.Chmod(tempPath, mode.Perm()); err != nil {
		return fmt.Errorf("failed to preserve permissions on %s: %w", dst, err)
	}
	if err := Verify(tempPath, out); err != nil {
		return err
	}
	if err := os.Rename(tempPath, output); err != nil {
		return fmt.Errorf("failed to replace output file %s: %w", dst, err)
	}
	keep = true
	return nil
}

// Verify 只读校验补丁后的 Mach-O：platform、dylib 路径与 ad-hoc 签名槽。
//
// 校验要求：LC_BUILD_VERSION.platform == 2；没有 /Versions/ 路径；存在
// LC_CODE_SIGNATURE 且 CodeDirectory 合法；每个代码槽重新计算的 SHA-256 均与
// 存储值一致。未知 framework/usr-lib 路径只向 out 打印警告不失败；out 可为 nil。
func Verify(path string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("file to verify does not exist: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read file %s: %w", path, err)
	}
	if _, err := parseMachHeader(data); err != nil {
		return err
	}
	commands, err := iterCommands(data)
	if err != nil {
		return err
	}
	platform, err := findPlatform(data, commands)
	if err != nil {
		return err
	}
	if platform != platformIOS {
		return fmt.Errorf("LC_BUILD_VERSION.platform=%d, expected iOS(2) (patch not applied)", platform)
	}
	dylibs, err := iterDylibs(data, commands)
	if err != nil {
		return err
	}
	if err := verifyDylibs(dylibs, out); err != nil {
		return err
	}
	matched, total, err := verifySignature(data, commands)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(dylibs))
	for _, dylib := range dylibs {
		paths = append(paths, dylib.rawPath)
	}
	fmt.Fprintln(out, "verify OK")
	fmt.Fprintf(out, "  platform=%d (iOS)\n", platform)
	fmt.Fprintf(out, "  dylibs=%v\n", paths)
	fmt.Fprintf(out, "  signature=code slots %d/%d all match\n", matched, total)
	return nil
}

// findPlatform 返回 LC_BUILD_VERSION.platform；未找到时返回 0。
func findPlatform(data []byte, commands []loadCommand) (uint32, error) {
	var platform uint32
	for _, c := range commands {
		if c.cmd != lcBuildVersion {
			continue
		}
		if c.cmdSize < 24 {
			return 0, fmt.Errorf("LC_BUILD_VERSION too short: cmdsize=%d", c.cmdSize)
		}
		platform = binary.LittleEndian.Uint32(data[c.offset+8 : c.offset+12])
	}
	if platform == 0 {
		return 0, errors.New("LC_BUILD_VERSION not found")
	}
	return platform, nil
}

// verifyDylibs 校验 dylib 路径不含 macOS /Versions/，并对未知路径打印警告。
func verifyDylibs(dylibs []dylibCommand, out io.Writer) error {
	for _, dylib := range dylibs {
		path := dylib.rawPath
		if strings.Contains(path, "/Versions/") {
			return fmt.Errorf("macOS framework versioned path still present: %s (add a mapping to pathMap and re-run patch)", path)
		}
		_, known := knownDylibPaths[path]
		if !known && (strings.HasPrefix(path, "/System/Library/Frameworks/") || strings.HasPrefix(path, "/usr/lib/")) {
			fmt.Fprintf(out, "warning: unknown framework/usr-lib path, confirm iOS availability: %s\n", path)
		}
	}
	return nil
}

// verifySignature 校验 ad-hoc 签名存在、CodeDirectory 合法且全部代码槽哈希匹配。
//
// 缺少 LC_CODE_SIGNATURE 直接报错（Go darwin/arm64 链接器会写入 ad-hoc 签名，缺失
// 说明不是预期产物，不能“跳过即通过”）。返回 matched 与 total 槽数。
func verifySignature(data []byte, commands []loadCommand) (matched, total int, err error) {
	dataoff, datasize, found, err := codeSignatureRange(data, commands)
	if err != nil {
		return 0, 0, err
	}
	if !found {
		return 0, 0, errors.New("missing LC_CODE_SIGNATURE ad-hoc signature; iOS artifact must keep ad-hoc signature")
	}
	commandsEnd, err := commandsEnd(data)
	if err != nil {
		return 0, 0, err
	}
	directories, err := parseCodeDirectories(data, dataoff, datasize)
	if err != nil {
		return 0, 0, err
	}
	if len(directories) == 0 {
		return 0, 0, errors.New("LC_CODE_SIGNATURE present but no CodeDirectory blob found")
	}
	for _, cd := range directories {
		if err := validateCodeDirectory(cd, int(dataoff), commandsEnd); err != nil {
			return 0, 0, err
		}
		for slot := uint32(0); slot < cd.nCodeSlots; slot++ {
			expected := slotDigest(data, cd.codeLimit, slot)
			storedAt := cd.abs + int(cd.hashOffset) + int(slot)*int(cd.hashSize)
			stored := data[storedAt : storedAt+int(cd.hashSize)]
			if !bytes.Equal(expected[:], stored) {
				return 0, 0, fmt.Errorf("code signature slot mismatch: slot=%d (codeLimit=%d)", slot, cd.codeLimit)
			}
			total++
			matched++
		}
	}
	return matched, total, nil
}
