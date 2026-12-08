#!/usr/bin/env bash
# 精卫数据库备份（宿主机侧）
#
# 约束：备份只能落在 jingwei 目录内（负责人 2026-12-08 定），所以默认写入
#   ${JINGWEI_DATA_DIR}/backups/pg/ —— data 是 bind mount，容器重建不影响它。
#
# 用法：
#   deploy/backup.sh              # 备份 + 保留 7 份
#   deploy/backup.sh 14           # 备份 + 保留 14 份
#   PG_CONTAINER=xxx deploy/backup.sh
#
# 只做三件事：dump、验头、轮转。不承诺抗磁盘损坏——同盘备份只防误删、
# 逻辑损坏与升级回滚。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 读 .env 拿 JINGWEI_DATA_DIR / POSTGRES_*（不 source，避免 .env 里的值覆盖调用方环境）
if [ -f "$ROOT_DIR/.env" ]; then
  while IFS='=' read -r k v; do
    case "$k" in
      JINGWEI_DATA_DIR|POSTGRES_USER|POSTGRES_DB) [ -n "${!k:-}" ] || export "$k=$v" ;;
    esac
  done < <(grep -E '^(JINGWEI_DATA_DIR|POSTGRES_USER|POSTGRES_DB)=' "$ROOT_DIR/.env" || true)
fi

DATA_DIR="${JINGWEI_DATA_DIR:-$ROOT_DIR/data}"
KEEP="${1:-7}"
PG_CONTAINER="${PG_CONTAINER:-jingwei-postgres-1}"
PG_USER="${POSTGRES_USER:-jingwei}"
PG_DB="${POSTGRES_DB:-jingwei}"
OUT="$DATA_DIR/backups/pg"

case "$DATA_DIR" in
  /*) ;;
  *) echo "[backup] JINGWEI_DATA_DIR 必须是绝对路径：$DATA_DIR" >&2; exit 2 ;;
esac
[ -d "$DATA_DIR" ] || { echo "[backup] 数据目录不存在：$DATA_DIR" >&2; exit 2; }

mkdir -p "$OUT"
TS="$(date +%Y%m%d-%H%M%S)"
FILE="$OUT/$TS.dump"

if ! docker inspect "$PG_CONTAINER" >/dev/null 2>&1; then
  echo "[backup] 容器不存在：$PG_CONTAINER" >&2
  exit 2
fi

echo "[backup] dumping $PG_DB -> $FILE"
# 先写临时文件再改名：中断时不会留下半截 dump 冒充有效备份
TMP="$FILE.part"
trap 'rm -f "$TMP"' EXIT
docker exec "$PG_CONTAINER" pg_dump -U "$PG_USER" -d "$PG_DB" -Fc > "$TMP"
SIZE="$(stat -c %s "$TMP" 2>/dev/null || echo 0)"
if [ "$SIZE" -lt 1024 ]; then
  echo "[backup] dump 过小（${SIZE}B），判定失败" >&2
  exit 3
fi
# custom 格式文件头就是 PGDMP，验一下比只看大小可靠
if [ "$(head -c 5 "$TMP")" != "PGDMP" ]; then
  echo "[backup] 文件头不是 PGDMP，判定失败" >&2
  exit 3
fi
mv "$TMP" "$FILE"
trap - EXIT

# 轮转：只保留最近 KEEP 份
mapfile -t OLDS < <(ls -1t "$OUT"/*.dump 2>/dev/null | tail -n +$((KEEP + 1)) || true)
if [ "${#OLDS[@]}" -gt 0 ]; then
  printf '[backup] 轮转删除 %s 份旧备份\n' "${#OLDS[@]}"
  rm -f "${OLDS[@]}"
fi

TOTAL="$(ls -1 "$OUT"/*.dump 2>/dev/null | wc -l)"
echo "[backup] OK  $FILE  ${SIZE} bytes  现有 ${TOTAL} 份（保留 ${KEEP}）"
