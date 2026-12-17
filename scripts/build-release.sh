#!/bin/sh
# build-release.sh 构建发布用单文件二进制（单平台或 --all 六目标）并注入版本号。
#
# 用法：
#   VERSION=2.0.0 ./scripts/build-release.sh
#   ./scripts/build-release.sh 2.0.0
#   VERSION=2.0.0 OUTPUT=/tmp/cfdata ./scripts/build-release.sh
#   VERSION=v2.0.0 ./scripts/build-release.sh --all
#   OUTPUT_DIR=/tmp/cfdata-dist ./scripts/build-release.sh v2.0.0 --all
#
# 参数/环境变量：
#   --all      交叉编译 6 个桌面目标（见下）到 OUTPUT_DIR 并生成校验和；
#              可出现在参数任意位置。
#   $1         版本号（--all 之外的位置参数），优先于 VERSION 环境变量。
#   VERSION    版本号，默认 dev。
#   OUTPUT     单平台模式的输出文件名/路径，默认仓库根目录的 cfdata；
#              不得以 `/` 结尾（否则 exit 2）。
#   OUTPUT_DIR --all 模式的输出目录，默认 dist（已被 .gitignore 忽略）。
#   GO         Go 命令，默认 go（CI 与本地 PATH 中的 go）。
#
# 版本：位置参数优先于 VERSION，默认 dev；版本按解析值**原样**注入
# `-X main.version`（保留 `v` 前缀，如 tag `v2.0.0` → 注入 `v2.0.0`，与 v1 一致），
# 单平台与 --all 行为一致。
#
# --all 目标（v1 同名，不含版本号）：linux/amd64、linux/arm64、darwin/amd64、
# darwin/arm64、windows/amd64、windows/arm64；统一 CGO_ENABLED=0、-trimpath、
# -ldflags "-s -w -X main.version=<版本>"。产物：
#   cfdata-linux-amd64、cfdata-linux-arm64、
#   cfdata-darwin-amd64、cfdata-darwin-arm64、
#   cfdata-windows-amd64.exe、cfdata-windows-arm64.exe。
# 每个产物另生成 v1 同名 `.sha256`（内容仅哈希），并生成整体 `SHA256SUMS`
# （格式 `<hash>  <file>`，按文件名排序）。SHA-256 工具优先 sha256sum，缺失回退
# shasum -a 256，生成后对两者自检。构建前清理上述已知文件名（含 `.sha256` 与
# SHA256SUMS）及遗留的 `*.tmp.*`，避免旧文件/中断残留误发布。
#
# 说明：使用 CGO_ENABLED=0 生成可移植单文件；-trimpath 去除本机路径，
# -s -w 去除符号表与调试信息，-X main.version 注入版本号（对应 cmd/cfdata 的
# `var version = "dev"`）。产物不提交仓库。
#
# 前置：构建前需存在内嵌根证书包 internal/netx/ca-certificates.crt（不入库，
# 由 scripts/fetch-ca.sh 下载）。本脚本检测到缺失/非法时会自动调用 fetch-ca.sh
# 下载；若下载失败则给出可操作提示并非零退出，避免产出缺失内嵌 CA 的二进制。
set -eu

# WEBUI_INDEX 是前端运行入口（SPA 首页）。//go:embed all:dist 在缺失 index.html 时
# 仍可编译，但发布产物首页会 404，故构建前预检并拒绝。
WEBUI_INDEX="internal/webui/dist/index.html"

# 解析参数：--all 可出现在任意位置，其余首个位置参数视为版本号。
ALL=0
VERSION_ARG=""
for arg in "$@"; do
  case "$arg" in
    --all)
      ALL=1
      ;;
    -*)
      printf '未知选项: %s\n' "$arg" >&2
      exit 2
      ;;
    *)
      if [ -n "$VERSION_ARG" ]; then
        printf '多余的位置参数: %s（只接受一个版本号）\n' "$arg" >&2
        exit 2
      fi
      VERSION_ARG="$arg"
      ;;
  esac
done

# 位置参数优先于 VERSION；缺省 dev。版本原样注入，不去前导 v。
VERSION="${VERSION_ARG:-${VERSION:-dev}}"

# OUTPUT 未设置或为空时回退默认名 cfdata；OUTPUT_DIR 显式空串则报错（见下）。
OUTPUT="${OUTPUT:-cfdata}"
OUTPUT_DIR="${OUTPUT_DIR-dist}"
GO="${GO:-go}"

# 前置校验：GO 必须可执行、OUTPUT 不能以 / 结尾、OUTPUT_DIR 不能为空；
# 错误信息用中文并立即退出。
if ! command -v "$GO" >/dev/null 2>&1; then
  printf '错误: 未找到 Go 命令: %s（可用 GO 环境变量指定可执行文件）\n' "$GO" >&2
  exit 1
fi
case "$OUTPUT" in
  */)
    printf '错误: OUTPUT 不能以 / 结尾（需为产物文件名/路径）: %s\n' "$OUTPUT" >&2
    exit 2
    ;;
esac
if [ -z "$OUTPUT_DIR" ]; then
  printf '错误: OUTPUT_DIR 不能为空（--all 输出目录）\n' >&2
  exit 1
fi

# 切到仓库根目录，保证 ./cmd/cfdata 与 go.mod 的相对路径正确，且可在任意目录调用。
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

# 构建先写同目录临时文件、成功后再原子 mv 到最终名，避免中断/失败留下半截产物。
# TMP_FILE 同一时刻至多一个（构建串行执行）；cleanup_tmp 清理后置空，保证可重复调用。
TMP_FILE=""
cleanup_tmp() {
  if [ -n "$TMP_FILE" ]; then
    rm -f "$TMP_FILE"
    TMP_FILE=""
  fi
}
# EXIT 只清理；HUP/INT/TERM 清理后按 shell 惯例立即以 129/130/143 退出。
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 129' HUP
trap 'cleanup_tmp; exit 130' INT
trap 'cleanup_tmp; exit 143' TERM

# 构建前确认内嵌根证书包存在且合法（非空且含 PEM 证书标记）。缺失/非法时调用
# fetch-ca.sh 下载；下载失败给出可操作提示并非零退出，避免 go:embed 编译失败或
# 产出丢失内嵌 CA 的二进制。
CA_CERT="internal/netx/ca-certificates.crt"
if [ ! -s "$CA_CERT" ] || ! grep -q 'BEGIN CERTIFICATE' "$CA_CERT"; then
  printf '未找到合法的内嵌根证书包，尝试下载: %s\n' "$CA_CERT"
  if ! "$SCRIPT_DIR/fetch-ca.sh" --force; then
    printf '错误: 无法准备 %s。请检查网络后手动执行: ./scripts/fetch-ca.sh --force\n' "$CA_CERT" >&2
    exit 1
  fi
fi

# 构建前确认前端运行入口存在：//go:embed all:dist 在缺失 index.html 时仍可编译，
# 但发布产物首页会 404，故预检并拒绝，给出可操作提示并非零退出。
if [ ! -f "$WEBUI_INDEX" ]; then
  printf '错误: 未找到 %s（前端运行入口）。缺失时虽可编译，但产物首页会 404，故拒绝构建。\n' "$WEBUI_INDEX" >&2
  printf '请先执行: cd web && npm ci && npm run build\n' >&2
  exit 1
fi

# build_target 交叉编译单个目标并打印进度。
# 先写入同目录临时文件，构建成功后才原子替换最终文件；失败时由 trap 清理，
# 保证目标目录中不会出现半截/损坏产物。
# 参数：$1 goos；$2 goarch；$3 输出文件路径。
build_target() {
  goos="$1"
  goarch="$2"
  out="$3"
  tmp="$out.tmp.$$"
  TMP_FILE="$tmp"
  printf '构建目标: %s/%s -> %s\n' "$goos" "$goarch" "$out"
  if ! CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" "$GO" build \
    -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" \
    -o "$tmp" ./cmd/cfdata; then
    printf '错误: 构建目标 %s/%s 失败\n' "$goos" "$goarch" >&2
    exit 1
  fi
  mv -f "$tmp" "$out"
  TMP_FILE=""
}

# 单平台模式：保持既有行为，默认输出 cfdata，版本原样注入。
if [ "$ALL" -eq 0 ]; then
  printf '构建 CFData-WEB 版本: %s\n' "$VERSION"
  tmp="$OUTPUT.tmp.$$"
  TMP_FILE="$tmp"
  if ! CGO_ENABLED=0 "$GO" build \
    -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" \
    -o "$tmp" ./cmd/cfdata; then
    printf '错误: 构建失败（输出: %s）\n' "$OUTPUT" >&2
    exit 1
  fi
  mv -f "$tmp" "$OUTPUT"
  TMP_FILE=""
  printf '产物: %s (%s 字节)\n' "$OUTPUT" "$(wc -c < "$OUTPUT" | tr -d ' ')"
  printf '注入版本: %s\n' "$VERSION"
  exit 0
fi

# --all 模式：准备输出目录，先清理上一次生成的已知文件，避免残留误发布。
if ! mkdir -p "$OUTPUT_DIR"; then
  printf '错误: 无法创建输出目录: %s\n' "$OUTPUT_DIR" >&2
  exit 1
fi
RELEASE_BASES="cfdata-linux-amd64 cfdata-linux-arm64 cfdata-darwin-amd64 cfdata-darwin-arm64 cfdata-windows-amd64.exe cfdata-windows-arm64.exe"
# 清理上次运行可能因 SIGKILL 残留的临时文件，避免随 dist/* 误发布。
rm -f "$OUTPUT_DIR"/*.tmp.*
# shellcheck disable=SC2086  # 以空格分隔的文件名列表，需按空格拆分。
for base in $RELEASE_BASES; do
  rm -f "$OUTPUT_DIR/$base" "$OUTPUT_DIR/$base.sha256"
done
rm -f "$OUTPUT_DIR/SHA256SUMS"

printf '构建 CFData-WEB 版本: %s（6 个桌面目标）\n' "$VERSION"

LINUX_AMD64="$OUTPUT_DIR/cfdata-linux-amd64"
LINUX_ARM64="$OUTPUT_DIR/cfdata-linux-arm64"
DARWIN_AMD64="$OUTPUT_DIR/cfdata-darwin-amd64"
DARWIN_ARM64="$OUTPUT_DIR/cfdata-darwin-arm64"
WINDOWS_AMD64="$OUTPUT_DIR/cfdata-windows-amd64.exe"
WINDOWS_ARM64="$OUTPUT_DIR/cfdata-windows-arm64.exe"

build_target linux amd64 "$LINUX_AMD64"
build_target linux arm64 "$LINUX_ARM64"
build_target darwin amd64 "$DARWIN_AMD64"
build_target darwin arm64 "$DARWIN_ARM64"
build_target windows amd64 "$WINDOWS_AMD64"
build_target windows arm64 "$WINDOWS_ARM64"

# 选择可用的 SHA-256 工具（Linux 优先 sha256sum，macOS 回退 shasum）。
if command -v sha256sum >/dev/null 2>&1; then
  SHA256_CMD="sha256sum"
  SHA256_CHECK="sha256sum -c"
elif command -v shasum >/dev/null 2>&1; then
  SHA256_CMD="shasum -a 256"
  SHA256_CHECK="shasum -a 256 -c"
else
  printf '错误: 需要 sha256sum 或 shasum 以生成校验和。\n' >&2
  exit 1
fi

# 生成每个产物的 v1 同名 .sha256（内容仅哈希）与整体 SHA256SUMS，并自检。
(
  cd "$OUTPUT_DIR"
  # shellcheck disable=SC2086  # 以空格分隔的文件名列表，需按空格拆分。
  for base in $RELEASE_BASES; do
    # shellcheck disable=SC2086  # SHA256_CMD 可能含参数（shasum -a 256），需按空格拆分。
    $SHA256_CMD "$base" | awk '{print $1}' > "$base.sha256"
  done
  # 整体校验和：格式 `<hash>  <file>`，按文件名排序（sort -k2）。
  # shellcheck disable=SC2086  # 同上，需拆分命令与 -a 256。
  $SHA256_CMD $RELEASE_BASES | LC_ALL=C sort -k2 > SHA256SUMS
  # 自检 SHA256SUMS。
  # shellcheck disable=SC2086  # 同上。
  $SHA256_CHECK SHA256SUMS >/dev/null
  # 自检每个 .sha256（内容仅哈希，逐文件比对而非 sha256sum -c 的列表格式）。
  # shellcheck disable=SC2086  # 以空格分隔的文件名列表，需按空格拆分。
  for base in $RELEASE_BASES; do
    expected=$(cat "$base.sha256")
    # shellcheck disable=SC2086  # 同上。
    actual=$($SHA256_CMD "$base" | awk '{print $1}')
    if [ "$expected" != "$actual" ]; then
      printf '校验失败: %s\n' "$base" >&2
      exit 1
    fi
  done
)

printf '\n全部目标构建完成（6 个）：\n'
printf '  %s\n' \
  "$LINUX_AMD64" "$LINUX_ARM64" "$DARWIN_AMD64" "$DARWIN_ARM64" \
  "$WINDOWS_AMD64" "$WINDOWS_ARM64"
printf '校验和: %s/*.sha256 与 %s/SHA256SUMS（已自检通过）\n' "$OUTPUT_DIR" "$OUTPUT_DIR"
printf '注入版本: %s\n' "$VERSION"
