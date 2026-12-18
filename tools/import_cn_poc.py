#!/usr/bin/env python3
"""把 cn_poc_catalog.jsonl 导入精卫：可执行 nuclei YAML 进 poc_templates，分类/指纹元数据进 poc_catalog。

幂等：poc_templates 冲突跳过（不覆盖、不删除）；poc_catalog 冲突更新元数据。
点击精卫「POC 同步」只追加 source='nuclei'，不会删除本脚本导入的 source='cn_catalog' 条目。
"""
import json
import os
import subprocess
import sys

JSONL = sys.argv[1] if len(sys.argv) > 1 else "/root/cn_poc_sources/cn_poc_catalog.jsonl"
CONTAINER = os.environ.get("JINGWEI_PG_CONTAINER", "jingwei-postgres-1")
DB = os.environ.get("JINGWEI_PG_DB", "jingwei")


def q(v):
    """SQL 单引号字面量转义。"""
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return "'" + str(v).replace("'", "''") + "'"


def arr(values):
    return "'" + json.dumps(values or [], ensure_ascii=False).replace("'", "''") + "'::jsonb"


rows = [json.loads(l) for l in open(JSONL, encoding="utf-8") if l.strip()]


def existing_ids():
    p = subprocess.run(
        ["docker", "exec", "-i", CONTAINER, "psql", "-U", "jingwei", "-d", DB, "-tA",
         "-c", "SELECT template_id FROM poc_templates"],
        text=True, capture_output=True,
    )
    if p.returncode != 0:
        print("WARN 无法读取既有 template_id：", p.stderr[-300:], file=sys.stderr)
        return set()
    return {line.strip() for line in p.stdout.splitlines() if line.strip()}


have = existing_ids()
stmts = ["BEGIN;"]
ins_tpl = ins_cat = skip_low = skip_dup = 0
for r in rows:
    if len(r.get("content", "")) > 200_000:
        skip_dup += 1
        continue
    if r["template_id"] in have or (r.get("orig_template_id") and r["orig_template_id"] in have):
        skip_dup += 1
        continue
    have.add(r["template_id"])
    conf = r.get("confidence", "low")
    enabled = conf in ("medium", "high")
    if not enabled:
        skip_low += 1
    tags = list(r.get("tags") or [])
    if r.get("cnvd_id") and r["cnvd_id"].lower() not in [t.lower() for t in tags]:
        tags.append(r["cnvd_id"].lower())
    desc = (r.get("description") or "").replace("\n", " ")
    if conf == "low":
        desc = ("[低置信度-仅状态码匹配，默认停用] " + desc).strip()
    source_url = r.get("source_url", "https://github.com/" + r.get("source_repo", ""))
    note = (r.get("note") or "") + (" | 来源 " + r.get("source_repo", "") + "/" + r.get("source_path", ""))
    stmts.append(
        "INSERT INTO poc_templates(template_id,name,severity,protocol,cve_id,tags,author,description,"
        "refs,source,source_url,content,digest,enabled) VALUES ("
        + ",".join([
            q(r["template_id"]), q(r["name"]), q(r["severity"]), q("http"),
            q(r.get("cve_id", "")), arr(tags), q("cn-poc-import"), q(desc[:600]),
            arr(r.get("refs") or []), q("cn_catalog"), q(source_url),
            q(r["content"]), q(r["digest"]), q(enabled),
        ])
        + ") ON CONFLICT (template_id) DO NOTHING;"
    )
    ins_tpl += 1
    stmts.append(
        "INSERT INTO poc_catalog(template_id,name,vendor,product,category,fingerprint,tags,cve_id,cnvd_id,"
        "severity,source_repo,source_url,original_format,confidence,enabled,note) VALUES ("
        + ",".join([
            q(r["template_id"]), q(r["name"]), q(r.get("vendor", "")), q(r.get("product", "")),
            q(r.get("category", "")), q(r.get("fingerprint", "")), arr(tags),
            q(r.get("cve_id", "")), q(r.get("cnvd_id", "")), q(r["severity"]),
            q(r.get("source_repo", "")), q(source_url), q(r.get("original_format", "")),
            q(conf), q(enabled), q(note[:600]),
        ])
        + ") ON CONFLICT (template_id) DO UPDATE SET "
        + "vendor=EXCLUDED.vendor, category=EXCLUDED.category, fingerprint=EXCLUDED.fingerprint, "
        + "tags=EXCLUDED.tags, cve_id=EXCLUDED.cve_id, cnvd_id=EXCLUDED.cnvd_id, "
        + "confidence=EXCLUDED.confidence, note=EXCLUDED.note, updated_at=now();"
    )
    ins_cat += 1
stmts.append("COMMIT;")

p = subprocess.run(
    ["docker", "exec", "-i", CONTAINER, "psql", "-U", "jingwei", "-d", DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input="\n".join(stmts), text=True, capture_output=True,
)
if p.returncode != 0:
    print("IMPORT FAILED:", p.stderr[-2000:], file=sys.stderr)
    sys.exit(1)
print("IMPORT OK templates=%d catalog=%d disabled_low_confidence=%d skipped_existing=%d" % (ins_tpl, ins_cat, skip_low, skip_dup))
