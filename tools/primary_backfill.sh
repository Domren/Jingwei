#!/bin/bash
# 回填 finding_assets 的 primary 角色（修复 syncFindingAssetsTx 历史误标）。
#
# 背景：syncFindingAssetsTx 曾用 `WHERE (ip=$1 OR domain=$1) ORDER BY id LIMIT 1`
# 在全表找主端点资产，取到的是同 host 的**最小 id**，而不是本次绑定的那条资产，
# 于是 primary 落空、主端点资产被标成 related。
#
# 回填口径（与修复后的代码一致）：
#   对每条有 asset_url 的漏洞，在它**已绑定的** finding_assets 行里找同 host 的资产，
#   取 id 最小的一条标 primary。同一个漏洞只标一条。
#
# 用法：
#   bash tools/primary_backfill.sh dry    # 只读预演，打印将发生的变更
#   bash tools/primary_backfill.sh apply  # 真正执行（务必先备份）
#
# 环境变量：
#   PG_CONTAINER  postgres 容器名（默认 jingwei-postgres-1）
#   PG_USER      数据库用户（默认 jingwei）
#   PG_DB        数据库名（默认 jingwei）
set -u
MODE="${1:-dry}"
PG_CONTAINER="${PG_CONTAINER:-jingwei-postgres-1}"
PG_USER="${PG_USER:-jingwei}"
PG_DB="${PG_DB:-jingwei}"

if ! docker ps --format '{{.Names}}' | grep -qx "$PG_CONTAINER"; then
  echo "找不到 postgres 容器：$PG_CONTAINER" >&2
  exit 1
fi

PSQL="docker exec $PG_CONTAINER psql -U $PG_USER -d $PG_DB -tA -c"

HOST_EXPR="regexp_replace(regexp_replace(f.asset_url,'^https?://',''),'[/:].*\$','')"

echo "=== 当前 role 分布 ==="
$PSQL "select role||' = '||count(*) from finding_assets group by role order by 1"

echo
echo "=== 将被改标的行数（同 host 且 id 最小，且当前无 primary） ==="
$PSQL "select count(*) from (
  select fa.finding_id, min(fa.asset_id) as aid
  from finding_assets fa
  join findings f on f.id = fa.finding_id
  join assets a on a.id = fa.asset_id
  where f.asset_url is not null and f.asset_url <> ''
    and (a.ip = $HOST_EXPR or a.domain = $HOST_EXPR)
    and not exists (select 1 from finding_assets p where p.finding_id=fa.finding_id and p.role='primary')
  group by fa.finding_id
) t"

echo
echo "=== 预演样例（前 10 条） ==="
$PSQL "select f.id||' | '||left(f.asset_url,45)||' | asset='||a.id||' | host='||coalesce(a.ip,a.domain,'-') from (
  select fa.finding_id, min(fa.asset_id) as aid
  from finding_assets fa
  join findings f on f.id = fa.finding_id
  join assets a on a.id = fa.asset_id
  where f.asset_url is not null and f.asset_url <> ''
    and (a.ip = $HOST_EXPR or a.domain = $HOST_EXPR)
    and not exists (select 1 from finding_assets p where p.finding_id=fa.finding_id and p.role='primary')
  group by fa.finding_id
) t join findings f on f.id=t.finding_id join assets a on a.id=t.aid order by f.id desc limit 10"

if [ "$MODE" != "apply" ]; then
  echo
  echo "【dry-run 结束】未修改任何数据。确认无误后用 apply 执行。"
  exit 0
fi

echo
echo "=== 开始回填 ==="
$PSQL "with cand as (
  select fa.finding_id, min(fa.asset_id) as aid
  from finding_assets fa
  join findings f on f.id = fa.finding_id
  join assets a on a.id = fa.asset_id
  where f.asset_url is not null and f.asset_url <> ''
    and (a.ip = $HOST_EXPR or a.domain = $HOST_EXPR)
    and not exists (select 1 from finding_assets p where p.finding_id=fa.finding_id and p.role='primary')
  group by fa.finding_id
)
update finding_assets fa set role='primary'
from cand c where fa.finding_id=c.finding_id and fa.asset_id=c.aid and fa.role<>'primary'"

echo
echo "=== 回填后 role 分布 ==="
$PSQL "select role||' = '||count(*) from finding_assets group by role order by 1"
echo
echo "=== 仍无 primary 的漏洞数（预期降到 0 或只剩不同 host 的合理情况） ==="
$PSQL "select count(*) from findings f where f.asset_url is not null and f.asset_url <> '' and not exists (select 1 from finding_assets fa where fa.finding_id=f.id and fa.role='primary')"
