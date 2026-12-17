#!/bin/sh
# fetch-ca.sh 下载 TLS 根证书包到 internal/netx/ca-certificates.crt 供 go:embed 内嵌。
#
# 背景：v2 的 TLS 出口（netx.TLSConfig / 管理面与业务 HTTP 客户端）全平台仅使用内嵌
# `ca-certificates.crt` 证书池，不读取也不回退系统证书池。该证书资产**不入库**，由本脚本
# 在构建/测试前下载，因此所有 CI 作业与本地构建都必须先执行本脚本，否则 go:embed 会让
# `go build ./...` 直接失败（这是预期行为，避免发布缺失内嵌 CA 的产物）。
#
# 用法：
#   ./scripts/fetch-ca.sh            # 文件已存在且校验通过则跳过；否则下载
#   ./scripts/fetch-ca.sh --force    # 强制重新下载（CI 使用，确保拿到最新证书）
#
# 行为：
#   - 基于脚本自身路径解析仓库根目录，可在任意 cwd 调用；
#   - 从 https://curl.se/ca/cacert.pem 下载（curl -fsSL --retry 3 --connect-timeout 10）；
#   - 不固定校验和，与 v1 iOS 工作流一致，始终获取上游最新证书；
#   - 先写入同目录临时文件，校验“非空且包含 BEGIN CERTIFICATE”后再原子替换目标，
#     校验失败报错并非零退出，避免留下半截或非法文件。
set -eu

CA_URL="https://curl.se/ca/cacert.pem"

# 解析参数：当前仅支持 --force。
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force)
      FORCE=1
      ;;
    *)
      printf '错误: 未知参数: %s（仅支持 --force）\n' "$arg" >&2
      exit 2
      ;;
  esac
done

# 解析仓库根目录：脚本位于 <repo>/scripts，故上一级即仓库根，支持任意 cwd。
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
DEST="$REPO_ROOT/internal/netx/ca-certificates.crt"

# validate_ca 校验文件非空且包含 PEM 证书起始标记。
# 参数：$1 待校验文件路径；成功返回 0，否则返回 1。
validate_ca() {
  [ -s "$1" ] || return 1
  grep -q 'BEGIN CERTIFICATE' "$1" || return 1
  return 0
}

# 默认跳过已存在且合法的文件，避免本地反复构建时重复下载；--force 强制刷新。
# 跳过前同样把权限修正为 0644：旧版本可能由 mktemp 以 0600 创建，跨用户构建时
# go:embed 会因无读权限失败。
if [ "$FORCE" -eq 0 ] && validate_ca "$DEST"; then
  if ! chmod 0644 "$DEST"; then
    printf '错误: 无法设置证书文件权限为 0644: %s\n' "$DEST" >&2
    exit 1
  fi
  printf '证书已存在且校验通过，跳过下载: %s\n' "$DEST"
  printf '如需强制刷新请执行: ./scripts/fetch-ca.sh --force\n'
  exit 0
fi

command -v curl >/dev/null 2>&1 || {
  printf '错误: 需要 curl 下载根证书包。\n' >&2
  exit 1
}

# 先初始化临时文件变量并安装 trap，保证 mktemp 之后任何退出/中断都能清理。
# cleanup_tmp 清理后置空，保证可重复调用（信号处理后再触发 EXIT 时无副作用）。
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

# 临时文件放在目标同目录，保证随后 mv 为同文件系统原子替换。
mkdir -p "$(dirname -- "$DEST")"
TMP_FILE=$(mktemp "$DEST.tmp.XXXXXX")

printf '下载根证书包: %s -> %s\n' "$CA_URL" "$DEST"
if ! curl -fsSL --retry 3 --connect-timeout 10 -o "$TMP_FILE" "$CA_URL"; then
  printf '错误: 下载根证书包失败: %s\n' "$CA_URL" >&2
  exit 1
fi

if ! validate_ca "$TMP_FILE"; then
  printf '错误: 下载的证书文件为空或不包含 BEGIN CERTIFICATE: %s\n' "$CA_URL" >&2
  exit 1
fi

mv -f "$TMP_FILE" "$DEST"
TMP_FILE=""
# mktemp 默认创建 0600 文件；显式改为 0644，避免跨用户构建时 go:embed 无读权限。
if ! chmod 0644 "$DEST"; then
  printf '错误: 无法设置证书文件权限为 0644: %s\n' "$DEST" >&2
  exit 1
fi
printf '证书已就绪: %s (%s 字节)\n' "$DEST" "$(wc -c < "$DEST" | tr -d ' ')"
