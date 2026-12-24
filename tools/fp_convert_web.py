#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 FingerprintHub 的 Web 指纹转成精卫 fpdata 格式。

输入：0x727/FingerprintHub 的 web_fingerprint_v4.json（MIT）
输出：scanner/fpdata/fingerprints_fingerprinthub.json，格式与 fingerprints_merged.json 一致：
      {"version":..,"total_rules":N,"fingerprint":[{name,method,keyword,level,category}]}

转换口径：
  - word matcher / part 未指定或 body → method=body
  - word matcher / part=header        → method=header
  - favicon matcher                    → method=faviconhash（MMH3 十进制字符串）
  - regex matcher                      → 只接受能安全抽出字面量的 title 型正则，转成 body 关键字；
                                        抽不出就丢弃（宁可少收，不引入误报）
  - condition=and 的多关键字：全部作为同一规则的 keyword（精卫按「全部命中」处理）
  - 关键字太短（<4）或纯数字的丢弃
"""
import json
import re
import sys

SRC = sys.argv[1] if len(sys.argv) > 1 else "/root/rulesrc/FingerprintHub/web_fingerprint_v4.json"
DST = sys.argv[2] if len(sys.argv) > 2 else "scanner/fpdata/fingerprints_fingerprinthub.json"

# title 型正则：<title[^>]*>LITERAL.*?</title>  /  <title>LITERAL</title>
RE_TITLE_LITERAL = re.compile(r"<title[^>]*>([^<>*+?()\[\]{}|\\]{3,80})", re.I)
# 通用：从正则里抽一段连续的安全字面量
RE_SAFE_LITERAL = re.compile(r"[A-Za-z0-9_\-./: ]{5,80}")

MIN_KEYWORD_LEN = 4


def usable_keyword(k):
    k = (k or "").strip()
    if len(k) < MIN_KEYWORD_LEN:
        return False
    if k.isdigit():
        return False
    return True


def convert(item):
    info = item.get("info") or {}
    meta = info.get("metadata") or {}
    name = (meta.get("product") or info.get("name") or item.get("id") or "").strip()
    if not name:
        return []
    vendor = (meta.get("vendor") or "").strip()
    category = "FingerprintHub"
    if vendor:
        category = vendor

    out = []
    for req in item.get("http") or []:
        for m in req.get("matchers") or []:
            mtype = m.get("type")
            part = (m.get("part") or "").lower()

            if mtype == "word":
                words = [w for w in (m.get("words") or []) if usable_keyword(w)]
                if not words:
                    continue
                method = "header" if part == "header" else "body"
                out.append({"name": name, "method": method, "keyword": words,
                            "level": "L2", "category": category})

            elif mtype == "favicon":
                hashes = [str(h).strip() for h in (m.get("hash") or []) if str(h).strip()]
                if not hashes:
                    continue
                out.append({"name": name, "method": "faviconhash", "keyword": hashes,
                            "level": "L2", "category": category})

            elif mtype == "regex":
                for rx in m.get("regex") or []:
                    lit = None
                    mt = RE_TITLE_LITERAL.search(rx)
                    if mt:
                        lit = mt.group(1).strip()
                    if not lit:
                        # 非 title 型：只有整条正则几乎就是字面量时才收
                        if re.fullmatch(r"[\^]?[A-Za-z0-9_\-./: ]{5,80}[\$]?", rx):
                            lit = rx.strip("^$")
                    if lit and usable_keyword(lit):
                        out.append({"name": name, "method": "body", "keyword": [lit],
                                    "level": "L2", "category": category})
    return out


def main():
    src = json.load(open(SRC, encoding="utf-8"))
    rules = []
    seen = set()
    dropped = 0
    for item in src:
        got = convert(item)
        if not got:
            dropped += 1
        for r in got:
            key = (r["name"], r["method"], tuple(sorted(r["keyword"])))
            if key in seen:
                continue
            seen.add(key)
            rules.append(r)

    # version 必须是字符串：Go 侧结构体按 string 解析，类型不符会让整个库 unmarshal 失败。
    doc = {"version": "1", "total_rules": len(rules), "fingerprint": rules}
    with open(DST, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))

    from collections import Counter
    print("源条目: %d，无可用规则被丢弃: %d" % (len(src), dropped))
    print("产出规则: %d" % len(rules))
    print("method 分布:", dict(Counter(r["method"] for r in rules)))
    print("不同产品名:", len({r["name"] for r in rules}))


if __name__ == "__main__":
    main()
