#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 FingerprintHub 服务指纹里提取「被动读 banner」规则。

输入：0x727/FingerprintHub 的 service_fingerprint_v4.json（MIT）
输出：scanner/fpdata/service_banners.json

只收 probe name == "null" 的条目——这类探测不发任何数据、只读服务端首包，
与精卫 readBanner 的行为一致。主动发包的探测（SNMP get-request 等）不收：
那需要新的探测框架，混进来会让「被动指纹」名不副实。

正则按 Go RE2 兼容性预筛：含反向引用 / 前后瞻 / 原子组 / 占有量词的直接丢弃，
剩下的由 Go 侧编译时再校验一次（编译失败即跳过，不影响其他规则）。
"""
import json
import re
import sys
from collections import Counter

SRC = sys.argv[1] if len(sys.argv) > 1 else "/root/rulesrc/FingerprintHub/service_fingerprint_v4.json"
DST = sys.argv[2] if len(sys.argv) > 2 else "scanner/fpdata/service_banners.json"

MAX_REGEX_LEN = 400

# Go RE2 不支持的构造
RE_UNSUPPORTED = [
    (re.compile(r"\\[1-9]"), "反向引用"),
    (re.compile(r"\(\?="), "前瞻"),
    (re.compile(r"\(\?!"), "否定前瞻"),
    (re.compile(r"\(\?<="), "后瞻"),
    (re.compile(r"\(\?<!"), "否定后瞻"),
    (re.compile(r"\(\?>"), "原子组"),
    (re.compile(r"\(\?x[)\-:]"), "扩展模式 (?x)"),
    (re.compile(r"\*\+|\+\+|\?\+|\}\+"), "占有量词"),
    (re.compile(r"\(\?[A-Za-z]*-[A-Za-z]"), "内联标志带 -"),
]


def re2_ok(rx):
    if not rx or len(rx) > MAX_REGEX_LEN:
        return False, "过长或为空"
    for pat, why in RE_UNSUPPORTED:
        if pat.search(rx):
            return False, why
    return True, ""


def main():
    src = json.load(open(SRC, encoding="utf-8"))
    rules = []
    seen = set()
    stats = Counter()

    for item in src:
        info = item.get("info") or {}
        name = (info.get("name") or item.get("id") or "").strip()
        if not name or name.startswith("$"):
            stats["名称无效"] += 1
            continue

        for req in item.get("tcp") or []:
            if req.get("name") != "null":
                stats["主动探测跳过"] += 1
                continue
            for ex in req.get("extractors") or []:
                if ex.get("type") != "regex":
                    stats["非 regex 提取器"] += 1
                    continue
                for rx in ex.get("regex") or []:
                    ok, why = re2_ok(rx)
                    if not ok:
                        stats["RE2 不兼容: " + why] += 1
                        continue
                    key = (name, rx)
                    if key in seen:
                        stats["重复"] += 1
                        continue
                    seen.add(key)
                    rules.append({
                        "name": name,
                        "regex": rx,
                        "ports": (req.get("port") or "").strip(),
                    })
                    stats["收录"] += 1

    doc = {
        # version 必须是字符串：Go 侧结构体按 string 解析，类型不符会让整个库 unmarshal 失败。
        "version": "1",
        "source": "0x727/FingerprintHub service_fingerprint_v4.json (MIT), probe=null only",
        "total_rules": len(rules),
        "rules": rules,
    }
    with open(DST, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))

    print("源条目: %d" % len(src))
    for k, v in stats.most_common():
        print("  %-28s %d" % (k, v))
    print("产出规则: %d，不同产品: %d" % (len(rules), len({r["name"] for r in rules})))


if __name__ == "__main__":
    main()
