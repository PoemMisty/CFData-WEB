#!/bin/sh
# CFData-WEB 容器入口：将镜像内二进制同步到持久化运行基准目录 /data 并启动。
#
# 原因：internal/runtimepath 在非 Android 平台以可执行文件所在目录作为运行基准目录，
# 直接把二进制放在 /data 会导致挂载卷覆盖镜像内二进制；直接运行 /opt/cfdata/cfdata
# 又会让配置/缓存/日志/导出写入镜像层。入口脚本把二进制复制到 /data 后 exec
# /data/cfdata，使所有运行文件自然落入可挂载的 /data 卷，并在升级镜像时自动刷新
# /data/cfdata。脚本以非 root 用户（uid 10001）运行，要求 /data 可写。
set -eu

BIN_SRC=/opt/cfdata/cfdata
BIN_DST=/data/cfdata

# 确保运行基准目录与资产子目录存在（绑定挂载空目录或首次初始化卷时）。
# /data 为只读挂载或属主不是 uid 10001 时给出明确中文错误并退出，避免后续
# mkdir/cp 失败只留下难以定位的底层报错。这里统一用 10001:10001 作为提示。
# 注意：per-mount read-only 下对已存在目录的 test -w 与 mkdir -p 仍可能成功，
# 必须用真实写探针（创建/删除临时文件）才能识别只读挂载。

# 临时文件清理：复制二进制失败、写探针中断或被信号打断时不留下半截文件。
TMP=""
PROBE=""
cleanup() {
  if [ -n "$TMP" ]; then
    rm -f "$TMP"
    TMP=""
  fi
  if [ -n "$PROBE" ]; then
    rm -f "$PROBE" 2>/dev/null || true
    PROBE=""
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# fail_unwritable 输出统一中文错误并退出 1：同时覆盖权限不足与只读挂载两类原因。
fail_unwritable() {
  echo "错误：运行目录 /data 不可写或为只读挂载（容器以 uid/gid 10001 的 cfdata 用户运行）。" >&2
  echo "请检查 /data 卷权限（如 chown -R 10001:10001 /path/to/cfdata-data），" >&2
  echo "并确认绑定挂载未使用只读选项（应为 -v /path/to/cfdata-data:/data:rw）。" >&2
  exit 1
}

# probe_dir 在指定目录真实创建后删除临时文件；写失败返回 1（由调用方输出中文错误）。
# 参数：$1 待探测目录。成功返回 0。
probe_dir() {
  PROBE="$1/.write-test.$$"
  if ! ( : > "$PROBE" ) 2>/dev/null; then
    return 1
  fi
  if ! rm -f "$PROBE" 2>/dev/null; then
    return 1
  fi
  PROBE=""
  return 0
}

mkdir -p /data/assets 2>/dev/null || fail_unwritable
probe_dir /data || fail_unwritable
probe_dir /data/assets || fail_unwritable

# 仅在缺失或内容变化时原子替换二进制，避免每次启动无谓重写持久化卷。
if [ ! -f "$BIN_DST" ] || ! cmp -s "$BIN_SRC" "$BIN_DST"; then
  TMP="${BIN_DST}.tmp.$$"
  cp "$BIN_SRC" "$TMP"
  chmod 0755 "$TMP"
  mv -f "$TMP" "$BIN_DST"
  TMP=""
fi

# 仅在目标缺失时播种入库种子数据，不覆盖用户已放入卷内的文件。
for name in locations.json ip.csv; do
  if [ ! -e "/data/assets/$name" ] && [ -f "/opt/cfdata/assets/$name" ]; then
    cp "/opt/cfdata/assets/$name" "/data/assets/$name"
    chmod 0644 "/data/assets/$name"
  fi
done

# exec 直接替换为 cfdata 进程，确保 SIGTERM 等信号由程序自身优雅关闭逻辑处理。
exec "$BIN_DST" "$@"
