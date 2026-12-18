#!/usr/bin/env python3
"""把 GitHub 上国产软件 POC 仓库（MD / xray YAML / nuclei YAML）转换成精卫可直接执行的 nuclei 模板。

输出 JSONL（每行一个模板 + 分类/指纹元数据），供导入 poc_templates + poc_catalog。
只读取本地已下载的仓库目录，不做网络请求；点击精卫「POC 同步」不会删除这些模板。
"""
import glob
import hashlib
import json
import os
import re
import sys
from collections import Counter

import yaml

BASE = "/root/cn_poc_sources"


def _root(name):
    """解压目录里通常只有一个 <repo>-<branch> 顶层目录。"""
    d = os.path.join(BASE, name)
    if not os.path.isdir(d):
        return ""
    subs = [os.path.join(d, x) for x in os.listdir(d) if os.path.isdir(os.path.join(d, x))]
    return subs[0] if len(subs) == 1 else d


SOURCES = {
    # 精校源优先
    "iamHuFei/HVVault": _root("iamHuFei_HVVault"),
    "zan8in/afrog-pocs": _root("zan8in_afrog-pocs"),
    "LittleBear4/OA-EXPTOOL": os.path.join(_root("LittleBear4_OA-EXPTOOL"), "book"),
    "wgpsec/AboutSecurity": os.path.join(_root("wgpsec_AboutSecurity"), "Vuln"),
    "Threekiii/Awesome-POC": _root("Threekiii_Awesome-POC"),
    "chaitin/xray": os.path.join(_root("chaitin_xray"), "pocs"),
    "onewinner/POCS": _root("onewinner_POCS"),
    # 大体量聚合源
    "ExpLangcn/NucleiTP": _root("ExpLangcn_NucleiTP"),
    "GhostTroops/scan4all": _root("GhostTroops_scan4all"),
    "cyb3r-w0lf/nuclei-template-collection": _root("cyb3r-w0lf_nuclei-template-collection"),
    "linuxadi/40k-nuclei-templates": _root("linuxadi_40k-nuclei-templates"),
    "rix4uni/nucleihub-templates": _root("rix4uni_nucleihub-templates"),
    "adampielak/nuclei-templates": _root("adampielak_nuclei-templates"),
    "ahisec/nuclei_poc_1": _root("ahisec_nuclei_poc_1"),
    "gobysec/GobyVuls": _root("gobysec_GobyVuls"),
    "eeeeeeeeee-code/POC": os.path.join(_root("eeeeeeeeee-code_POC"), "wpoc"),
}
OUT = os.environ.get("CN_POC_OUT", "/root/cn_poc_sources/cn_poc_catalog.jsonl")

# 归一化指纹 token：与 server/fingerprint_builtin.go 的 cnVendorAliases 对齐
VENDORS = [
    ("用友", "yonyou", ["yonyou", "ufida", "用友", "nc-cloud", "yonyou-nc", "yonyou-u8", "u8-crm", "nc65", "nc6.5"]),
    ("帆软", "finereport", ["finereport", "fanruan", "finebi", "fine-report", "帆软", "webreport"]),
    ("致远", "seeyon", ["seeyon", "zhiyuan", "致远", "a8-m", "yyoa"]),
    ("泛微", "weaver", ["weaver", "ecology", "e-cology", "e-office", "eoffice", "泛微", "emobile"]),
    ("通达", "tongda", ["tongda", "通达", "tdxk"]),
    ("蓝凌", "landray", ["landray", "蓝凌", "kmss"]),
    ("万户", "wanhu", ["wanhu", "万户", "ezoffice"]),
    ("金蝶", "kingdee", ["kingdee", "k3cloud", "k3-cloud", "金蝶", "apusic", "eas-cloud"]),
    ("畅捷通", "chanjet", ["chanjet", "tplus", "t-plus", "畅捷通"]),
    ("深信服", "sangfor", ["sangfor", "深信服", "ssl-vpn", "sangfor-edr"]),
    ("天融信", "topsec", ["topsec", "天融信"]),
    ("启明星辰", "venustech", ["venustech", "启明星辰"]),
    ("绿盟", "nsfocus", ["nsfocus", "绿盟"]),
    ("奇安信", "qianxin", ["qianxin", "qax", "奇安信", "qianxin-vpn"]),
    ("安恒", "dbapp", ["dbapp", "dbappsecurity", "安恒"]),
    ("山石", "hillstone", ["hillstone", "山石"]),
    ("迪普", "dptech", ["dptech", "迪普"]),
    ("锐捷", "ruijie", ["ruijie", "锐捷", "rg-uac", "rg-eg", "rg-sam"]),
    ("华三", "h3c", ["h3c", "华三", "comware"]),
    ("华为", "huawei", ["huawei", "华为", "vpn-huawei", "usg"]),
    ("中兴", "zte", ["zte", "中兴"]),
    ("海康威视", "hikvision", ["hikvision", "ivms", "isecure", "海康"]),
    ("大华", "dahua", ["dahua", "大华", "smartpark", "icc"]),
    ("宇视", "uniview", ["uniview", "宇视"]),
    ("若依", "ruoyi", ["ruoyi", "若依"]),
    ("亿赛通", "esafenet", ["esafenet", "亿赛通", "cdg"]),
    ("金和", "jinher", ["jinher", "金和"]),
    ("红帆", "ioffice", ["ioffice", "红帆"]),
    ("广联达", "glodon", ["glodon", "广联达"]),
    ("明源", "mysoft", ["mysoft", "明源"]),
    ("管家婆", "grasp", ["grasp", "管家婆"]),
    ("网御", "leadsec", ["leadsec", "网御"]),
    ("网神", "legendsec", ["legendsec", "网神"]),
    ("O2OA", "o2oa", ["o2oa"]),
    ("一米OA", "yimioa", ["yimioa", "一米oa"]),
    ("禅道", "zentao", ["zentao", "禅道"]),
    ("爱快", "ikuai", ["ikuai", "爱快"]),
    ("TP-LINK", "tplink", ["tplink", "tp-link", "普联"]),
    ("飞鱼星", "feiyuxing", ["feiyuxing", "飞鱼星"]),
    ("蒲公英", "oray", ["oray", "蒲公英", "pgyer"]),
    ("正方", "zfsoft", ["zfsoft", "正方"]),
    ("青果", "kingosoft", ["kingosoft", "青果"]),
    ("浪潮", "inspur", ["inspur", "浪潮"]),
    ("科达", "kedacom", ["kedacom", "科达"]),
    ("中控", "supcon", ["supcon", "中控"]),
    ("和利时", "hollysys", ["hollysys", "和利时"]),
    ("用友/致远等通用OA", "oa", ["oa系统", "协同办公"]),
    # 国产 CMS / 建站
    ("织梦", "dedecms", ["dedecms", "织梦", "dede"]),
    ("帝国", "empirecms", ["empirecms", "帝国cms", "empire cms"]),
    ("PHPCMS", "phpcms", ["phpcms", "phpcms9", "phpcms v9"]),
    ("齐博", "qibo", ["qibo", "齐博"]),
    ("动易", "powereasy", ["powereasy", "动易"]),
    ("科讯", "kesion", ["kesion", "科讯"]),
    ("ShopXO", "shopxo", ["shopxo"]),
    ("Niushop", "niushop", ["niushop"]),
    (" Likeshop", "likeshop", ["likeshop"]),
    ("CRMEB", "crmeb", ["crmeb"]),
    ("Discuz", "discuz", ["discuz", "dz"]),
    ("ECShop", "ecshop", ["ecshop"]),
    ("FastAdmin", "fastadmin", ["fastadmin"]),
    # 国产开发框架 / 低代码
    ("JeecgBoot", "jeecgboot", ["jeecgboot", "jeecg", "jeecg-boot"]),
    ("RuoYi", "ruoyi", ["ruoyi", "若依", "ruoyi-vue", "ruoyi-cloud"]),
    ("芋道", "yudao", ["yudao", "芋道"]),
    ("PigX", "pigx", ["pigx"]),
    ("JeeSite", "jeesite", ["jeesite"]),
    ("SpringBlade", "springblade", ["springblade", "bladex"]),
    ("SmartAdmin", "smartadmin", ["smartadmin"]),
    ("GoAdmin", "goadmin", ["goadmin"]),
    ("Gin-Vue-Admin", "ginvueadmin", ["gin-vue-admin", "ginvueadmin"]),
    ("BuildAdmin", "buildadmin", ["buildadmin"]),
    ("ThinkPHP", "thinkphp", ["thinkphp", "tp5", "tp6"]),
    ("Layui", "layui", ["layui"]),
    ("阿里云", "aliyun", ["aliyun", "阿里云", "nacos", "druid", "fastjson", "seata"]),
    ("腾讯", "tencent", ["tencent", "腾讯", "wechat", "weixin", "wxwork", "企业微信"]),
    ("百度", "baidu", ["baidu", "百度", "ueditor"]),
    ("网易", "netease", ["netease", "网易"]),
    ("京东", "jd", ["jd.com", "京东"]),
    ("美团", "meituan", ["meituan", "美团"]),
    ("字节", "bytedance", ["bytedance", "字节", "volcengine"]),
    ("华为云", "huaweicloud", ["huaweicloud", "华为云", "modelarts"]),
    ("深信服云", "sangforcloud", ["sangfor-cloud", "深信服云"]),
    ("信呼", "xinhu", ["xinhu", "信呼"]),
    ("正方", "zfsoft", ["zfsoft", "正方"]),
    ("青果", "kingosoft", ["kingosoft", "青果"]),
    ("博思数采", "bosssoft", ["bosssoft", "博思"]),
    ("新点", "epoint", ["epoint", "新点"]),
    ("税友", "servyou", ["servyou", "税友"]),
    ("太极", "taiji", ["taiji", "太极"]),
    ("中国电信", "chinatelecom", ["chinatelecom", "中国电信", "天翼"]),
    ("中国移动", "chinamobile", ["chinamobile", "中国移动"]),
    ("中国联通", "chinaunicom", ["chinaunicom", "中国联通"]),
    ("政务", "gov", ["政务", "gov.cn", "电子证照", "一网通办"]),
]

CATEGORY_DIRS = {
    "OA产品漏洞": "OA办公", "OA": "OA办公", "seeyou": "OA办公", "e-cology": "OA办公",
    "ERP": "ERP财务", "财务": "ERP财务",
    "CMS漏洞": "CMS建站", "Web应用漏洞": "Web应用",
    "网络设备漏洞": "网络设备", "ruijie": "网络设备", "h3c": "网络设备",
    "视频监控": "视频监控", "hikvision": "视频监控",
    "安全设备": "安全设备", "防火墙": "安全设备",
    "中间件漏洞": "中间件", "数据库漏洞": "数据库", "开发框架漏洞": "开发框架",
}

SEV_MAP = {
    "critical": "critical", "严重": "critical",
    "high": "high", "高危": "high",
    "medium": "medium", "中危": "medium",
    "low": "low", "低危": "low",
    "info": "info", "信息": "info",
}

reCVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
reCNVD = re.compile(r"CNVD-(?:C-)?\d{4}-\d{4,}", re.I)
reHTTPReq = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s+(\S+)\s+HTTP/[0-9.]+", re.I)
reFence = re.compile(r"```([^\n`]*)\n(.*?)```", re.S)
reFrontmatter = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
reFOV = re.compile(r"(?:app|title|body|header|icon_hash)\s*=\s*\"([^\"]+)\"")

SKIP_DROP_HEADERS = {"host", "accept-encoding", "connection", "content-length", "proxy-connection"}


def slug_id(name, seed):
    raw = re.sub(r"[^a-zA-Z0-9]+", "-", name).strip("-").lower()
    if not raw:
        raw = "cn-poc"
    if not raw.startswith("cn-"):
        raw = "cn-" + raw
    h = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]
    return (raw[:64] + "-" + h).lower()


def classify(text, path):
    hay = (text + " " + path).lower()
    for vendor, token, needles in VENDORS:
        if any(n in hay for n in needles):
            cat = "其他"
            for k, v in CATEGORY_DIRS.items():
                if k.lower() in hay:
                    cat = v
                    break
            return vendor, token, cat
    cat = "其他"
    for k, v in CATEGORY_DIRS.items():
        if k.lower() in hay:
            cat = v
            break
    return "", "", cat


def severity_of(raw):
    if not raw:
        return "high"
    s = str(raw).strip().lower()
    for k, v in SEV_MAP.items():
        if k in s:
            return v
    if "rce" in s or "命令执行" in s or "反序列化" in s or "文件上传" in s:
        return "critical"
    if "sql" in s or "注入" in s or "未授权" in s or "文件读取" in s:
        return "high"
    return "medium"


def extract_ids(text):
    cves = sorted(set(m.upper() for m in reCVE.findall(text)))
    cnvds = sorted(set(m.upper() for m in reCNVD.findall(text)))
    return cves, cnvds


def to_nuclei_id(doc):
    """规范化 nuclei YAML：ASCII id、合法 severity、tags 补指纹 token、BaseURL 补齐。"""
    if not isinstance(doc, dict):
        return None
    info = doc.get("info")
    http = doc.get("http")
    if not isinstance(info, dict) or not isinstance(http, list) or not http:
        return None
    for req in http:
        if not isinstance(req, dict):
            return None
        if "path" not in req and "raw" not in req:
            return None
    name = str(info.get("name") or doc.get("id") or "CN POC")
    info["name"] = name
    info["severity"] = severity_of(info.get("severity"))
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in re.split(r"[,，\s]+", tags) if t.strip()]
    elif not isinstance(tags, list):
        tags = []
    info["tags"] = [str(t) for t in tags]
    for req in http:
        paths = req.get("path")
        if isinstance(paths, str):
            paths = [paths]
        if isinstance(paths, list):
            fixed = []
            for p in paths:
                p = str(p)
                if not p.startswith("{{") and not p.startswith("http"):
                    p = "{{BaseURL}}" + (p if p.startswith("/") else "/" + p)
                fixed.append(p)
            req["path"] = fixed
    return doc


def yaml_dump(doc):
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=200, default_flow_style=False)


def parse_raw_http(block):
    lines = block.strip().splitlines()
    if not lines:
        return None
    m = reHTTPReq.match(lines[0].strip())
    if not m:
        return None
    method, path = m.group(1).upper(), m.group(2)
    headers = []
    body_lines = []
    in_body = False
    for line in lines[1:]:
        if not in_body:
            if line.strip() == "":
                in_body = True
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() in SKIP_DROP_HEADERS:
                    continue
                headers.append(k.strip() + ": " + v.strip())
        else:
            body_lines.append(line)
    raw = [f"{method} {path} HTTP/1.1", "Host: {{Hostname}}"] + headers
    body = "\n".join(body_lines).strip()
    if body:
        raw.append("")
        raw.extend(body_lines)
    return {"method": method, "path": path, "raw": raw}


GENERIC_WORDS = {
    "content-type", "application", "text/html", "text/plain", "server", "location",
    "set-cookie", "cache-control", "connection", "date", "content-length",
    "漏洞描述", "影响版本", "利用步骤", "验证方法", "网络测绘", "远程代码执行",
    "任意文件读取", "任意文件上传", "未授权访问", "sql注入", "命令执行",
}


def matchers_from_text(text, fov_text="", hints=""):
    """尽量从响应示例 / 测绘语句 / 指纹提示提取判别关键字；否则只匹配 200 并标低置信度。"""
    words = []
    status = [200]
    # Markdown 中在请求块后常附 HTTP/1.1 200 OK 及响应体
    resp = re.search(r"HTTP/1\.[01]\s+(\d{3})[^\n]*\n(.*?)(?:```|\Z)", text, re.S)
    if resp:
        status = [int(resp.group(1))]
        body = resp.group(2).strip()
        candidates = re.findall(r"[A-Za-z_][A-Za-z0-9_./:=+-]{5,40}|[\u4e00-\u9fa5]{3,20}", body)
        for c in candidates:
            if c.lower() not in GENERIC_WORDS and c not in words:
                words.append(c)
            if len(words) >= 3:
                break
    if not words and fov_text:
        for m in reFOV.finditer(fov_text):
            v = m.group(1)
            if len(v) >= 4 and len(v) <= 60 and not v.startswith("^"):
                words.append(v)
            if len(words) >= 2:
                break
    if not words and hints:
        # frontmatter fingerprint / 验证方法里的具体标识（privilege.xml、root:、ReportServer 等）
        candidates = re.findall(r"`([^`]{4,60})`|\"([A-Za-z_][A-Za-z0-9_./:=+-]{4,50})\"|"
                                r"([A-Za-z_][A-Za-z0-9_.-]{5,40}\.(?:xml|jsp|php|asp|json|conf|properties))", hints)
        flat = [next((g for g in tup if g), "") for tup in candidates]
        for c in flat:
            cl = c.lower()
            if cl not in GENERIC_WORDS and "http" not in cl and c not in words:
                words.append(c)
            if len(words) >= 2:
                break
    matchers = [{"type": "status", "status": status}]
    for w in words[:3]:
        matchers.append({"type": "word", "words": [w]})
    return matchers, "medium" if words else "low"


def xray_expr_matchers(expr):
    matchers = []
    m = re.search(r"response\.status\s*==\s*(\d{3})", expr)
    if m:
        matchers.append({"type": "status", "status": [int(m.group(1))]})
    for lit in re.findall(r'response\.body\.b?contains\(\s*b?"([^"]{2,120})"\s*\)', expr):
        matchers.append({"type": "word", "words": [lit]})
    for rx in re.findall(r'response\.body\.b?matches\(\s*b?"([^"]{2,120})"\s*\)', expr):
        matchers.append({"type": "regex", "regex": [rx]})
    for hdr, lit in re.findall(r'response\.headers\["([^"]+)"\]\.contains\(\s*"([^"]{2,120})"\s*\)', expr):
        matchers.append({"type": "word", "words": [lit], "part": "header"})
    return matchers


def convert_xray(path, repo):
    try:
        doc = yaml.safe_load(open(path, encoding="utf-8", errors="ignore"))
    except Exception:
        return []
    if not isinstance(doc, dict) or "rules" not in doc or not isinstance(doc["rules"], dict):
        return []
    expr = str(doc.get("expression") or "")
    # 多步骤有变量传递的只取 r0 会失真，跳过以保证质量
    if "output:" in open(path, encoding="utf-8", errors="ignore").read() or "{{" in expr:
        return []
    rules = doc["rules"]
    if len(rules) != 1 or "r0" not in rules:
        return []
    r0 = rules["r0"]
    if not isinstance(r0, dict) or "request" not in r0:
        return []
    req = r0["request"]
    if not isinstance(req, dict):
        return []
    method = str(req.get("method") or "GET").upper()
    p = str(req.get("path") or "/")
    if not p.startswith("{{") and not p.startswith("http"):
        p = "{{BaseURL}}" + (p if p.startswith("/") else "/" + p)
    out_req = {"method": [method], "path": [p]}
    if req.get("headers"):
        hdrs = req["headers"]
        if isinstance(hdrs, dict):
            out_req["headers"] = {str(k): str(v) for k, v in hdrs.items()}
    if req.get("body"):
        out_req["body"] = str(req["body"])
    matchers = xray_expr_matchers(str(r0.get("expression") or ""))
    if not matchers:
        return []
    out_req["matchers-condition"] = "and"
    out_req["matchers"] = matchers
    raw = open(path, encoding="utf-8", errors="ignore").read()
    title = str(doc.get("name") or os.path.basename(path)).replace("poc-yaml-", "").replace("-", " ")
    detail = doc.get("detail") or {}
    links = detail.get("links") or []
    refs = [str(u) for u in links][:5]
    vendor, fp, cat = classify(title + " " + p + " " + raw, path)
    cves, cnvds = extract_ids(raw)
    tid = slug_id(title or os.path.basename(path), path)
    tpl = {
        "id": tid,
        "info": {
            "name": title[:150],
            "author": str(detail.get("author") or "xray-import"),
            "severity": severity_of("high"),
            "description": "由 xray POC 转换（国产/本土软件补充库）",
            "reference": refs,
            "tags": sorted(set([t for t in [fp, vendor.lower() if vendor else "", "cn-poc"] if t])),
        },
        "http": [out_req],
    }
    conf = "medium" if any(m["type"] != "status" for m in matchers) else "low"
    return [build_record(tpl, title, vendor, cat, fp, cves, cnvds, repo, path,
                         "xray_yaml", conf, refs, "xray 规则转换，仅含单步请求")]


def convert_afrog(path, repo):
    """afrog POC：rules 是数组，expression 用 xray 同款语法。"""
    raw = open(path, encoding="utf-8", errors="ignore").read()
    try:
        doc = yaml.safe_load(raw)
    except Exception:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return []
    rules = doc["rules"]
    if len(rules) != 1 or not isinstance(rules[0], dict):
        return []
    r = rules[0]
    method = str(r.get("method") or "GET").upper()
    p = str(r.get("path") or "/")
    if not p.startswith("{{") and not p.startswith("http"):
        p = "{{BaseURL}}" + (p if p.startswith("/") else "/" + p)
    out_req = {"method": [method], "path": [p]}
    if isinstance(r.get("headers"), dict):
        out_req["headers"] = {str(k): str(v) for k, v in r["headers"].items()}
    if r.get("body"):
        out_req["body"] = str(r["body"])
    matchers = xray_expr_matchers(str(r.get("expression") or ""))
    if not matchers:
        return []
    out_req["matchers-condition"] = "and"
    out_req["matchers"] = matchers
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    title = str(info.get("name") or doc.get("id") or os.path.basename(path))
    refs = info.get("reference") or info.get("references") or []
    if isinstance(refs, str):
        refs = [refs]
    refs = [str(u) for u in refs][:5]
    vendor, fp, cat = classify(title + " " + p + " " + raw, path)
    cves, cnvds = extract_ids(raw)
    tpl = {
        "id": slug_id(title, path),
        "info": {
            "name": title[:150],
            "author": str(info.get("author") or "afrog-import"),
            "severity": severity_of(info.get("severity")),
            "description": "由 afrog POC 转换（国产/本土软件补充库）",
            "reference": refs,
            "tags": sorted(set([t for t in [fp, vendor.lower() if vendor else "", "cn-poc"] if t])),
        },
        "http": [out_req],
    }
    conf = "medium" if any(m["type"] != "status" for m in matchers) else "low"
    return [build_record(tpl, title, vendor, cat, fp, cves, cnvds, repo, path,
                         "afrog_yaml", conf, refs, "afrog 规则转换")]


def convert_nuclei_yaml(path, repo, text=None):
    try:
        doc = yaml.safe_load(text if text is not None else open(path, encoding="utf-8", errors="ignore").read())
    except Exception:
        return []
    doc = to_nuclei_id(doc)
    if not doc:
        return []
    raw = text if text is not None else open(path, encoding="utf-8", errors="ignore").read()
    info = doc["info"]
    vendor, fp, cat = classify(raw + " " + path, path)
    tags = set(info["tags"])
    if fp:
        tags.add(fp)
    tags.add("cn-poc")
    info["tags"] = sorted(tags)
    title = str(info["name"])
    cves, cnvds = extract_ids(raw)
    orig_id = str(doc.get("id") or "")
    tid = slug_id(orig_id or title, path)
    doc["id"] = tid
    refs = info.get("reference") or info.get("references") or []
    if isinstance(refs, str):
        refs = [refs]
    refs = [str(u) for u in refs][:5]
    rec = build_record(doc, title, vendor, cat, fp, cves, cnvds, repo, path,
                       "nuclei_yaml", "high", refs, "原生 nuclei 模板规范化（指纹标签对齐）")
    rec["orig_template_id"] = orig_id
    return [rec]


def convert_markdown(path, repo):
    text = open(path, encoding="utf-8", errors="ignore").read()
    fm = {}
    m = reFrontmatter.match(text)
    if m:
        try:
            fm = yaml.safe_load(m.group(1)) or {}
            if not isinstance(fm, dict):
                fm = {}
        except Exception:
            fm = {}
    title = str(fm.get("title") or "")
    if not title:
        h = re.search(r"^#\s+(.+)$", text, re.M)
        title = h.group(1).strip() if h else os.path.basename(path)[:-3]
    fov = re.search(r"##\s*(?:网络测绘|fofa|FOFA|测绘|指纹)\s*```[^\n]*\n(.*?)```", text, re.S)
    fov_text = fov.group(1) if fov else ""
    vendor = str(fm.get("vendor") or "")
    fp = ""
    prod = str(fm.get("product") or "")
    fpm = fm.get("fingerprint")
    if isinstance(fpm, list) and fpm:
        _, fp, _ = classify(" ".join(str(x) for x in fpm), path)
    # 无论 frontmatter 有没有 vendor，都用归一化的厂商名与指纹 token
    _, fp_auto, cat_auto = classify(title + " " + fov_text + " " + str(fm.get("vendor") or "") + " " + prod + " " + path, path)
    if not fp:
        fp = fp_auto
    vendor = ""
    if fp:
        for v, tok, _ in VENDORS:
            if tok == fp:
                vendor = v
                break
    cat = cat_auto
    cves, cnvds = extract_ids(title + " " + text[:6000])
    refs = [u for u in re.findall(r"https?://[^\s)\]\"'>]+", text[:8000])[:5]]
    severity = severity_of(fm.get("severity") or title)
    fpm = fm.get("fingerprint")
    verify = re.search(r"##\s*(?:验证方法|漏洞验证|验证|复现结果)\s*(.*?)(?:\n##|\Z)", text, re.S)
    hints = " ".join([str(fpm) if fpm else "", verify.group(1) if verify else ""])
    blocks = reFence.findall(text)
    out = []
    for lang, body in blocks:
        b = body.strip()
        if not b or len(b) > 16000:
            continue
        # 内嵌 nuclei / xray YAML
        if re.search(r"^id:\s*", b, re.M) and ("http:" in b or "requests:" in b):
            out.extend(convert_nuclei_yaml(path, repo, b))
            continue
        req = parse_raw_http(b)
        if req:
            matchers, conf = matchers_from_text(text[max(0, text.find(b)):], fov_text, hints)
            out_req = {"method": [req["method"]], "path": [req["path"]], "raw": req["raw"],
                       "matchers-condition": "and", "matchers": matchers}
            tpl = {
                "id": slug_id(title, path + b[:200]),
                "info": {
                    "name": title[:150],
                    "author": "cn-poc-import",
                    "severity": severity,
                    "description": "由 Markdown POC 中的原始 HTTP 请求转换；" +
                                   ("请复核匹配关键字" if conf == "low" else ""),
                    "reference": refs,
                    "tags": sorted(set([t for t in [fp, vendor.lower() if vendor else "", "cn-poc"] if t])),
                },
                "http": [out_req],
            }
            out.append(build_record(tpl, title, vendor, cat, fp, cves, cnvds, repo, path,
                                    "md_http", conf, refs,
                                    "MD 原始请求转换" + ("（仅状态码匹配，需复核）" if conf == "low" else "")))
            continue
        # 纯路径型 GET 探测（如 /xxx.jsp?id=1...）
        if b.startswith("/") and not b.startswith("//") and len(b) < 600 and " " not in b.strip():
            matchers, conf = matchers_from_text(text[max(0, text.find(b)):], fov_text, hints)
            out_req = {"method": ["GET"], "path": ["{{BaseURL}}" + b],
                       "matchers-condition": "and", "matchers": matchers}
            tpl = {
                "id": slug_id(title + b[:60], path + b),
                "info": {
                    "name": title[:150],
                    "author": "cn-poc-import",
                    "severity": severity,
                    "description": "由 Markdown POC 路径转换；请复核匹配关键字",
                    "reference": refs,
                    "tags": sorted(set([t for t in [fp, vendor.lower() if vendor else "", "cn-poc"] if t])),
                },
                "http": [out_req],
            }
            out.append(build_record(tpl, title, vendor, cat, fp, cves, cnvds, repo, path,
                                    "md_path", "low", refs, "MD 路径转换（仅状态码匹配，需复核）"))
    return out[:2]  # 单篇文档最多取 2 条，避免同漏洞重复刷屏


def build_record(doc, title, vendor, category, fingerprint, cves, cnvds, repo, path,
                 fmt, confidence, refs, note):
    content = yaml_dump(doc)
    return {
        "template_id": doc["id"],
        "name": title[:200],
        "severity": doc["info"].get("severity", "info"),
        "protocol": "http",
        "tags": doc["info"].get("tags", []),
        "cve_id": cves[0] if cves else "",
        "cnvd_id": cnvds[0] if cnvds else "",
        "description": str(doc["info"].get("description") or "")[:500],
        "refs": refs,
        "content": content,
        "digest": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "vendor": vendor,
        "product": "",
        "category": category,
        "fingerprint": fingerprint,
        "source_repo": repo,
        "source_url": "https://github.com/" + repo,
        "source_path": path,
        "original_format": fmt,
        "confidence": confidence,
        "note": note,
    }


def dedupe_key(rec):
    ident = rec.get("cve_id") or rec.get("cnvd_id") or re.sub(r"\s+", "", rec["name"].lower())
    doc = yaml.safe_load(rec["content"])
    req = (doc.get("http") or [{}])[0]
    paths = req.get("path") or []
    first = str(paths[0] if paths else req.get("raw", [""])[0] if req.get("raw") else "")
    first = re.sub(r"\{\{BaseURL\}\}", "", first)[:80]
    return ident + "|" + first


def _all_needles():
    out = []
    for _, _, needles in VENDORS:
        out.extend(needles)
    return [n.lower() for n in out]


ALL_NEEDLES = _all_needles()
reCNVDMarker = re.compile(r"CNVD-", re.I)
reCJK = re.compile(r"[\u4e00-\u9fff]")


reNameTags = re.compile(r"^\s*(?:name|tags)\s*:\s*(.+)$", re.M)


def looks_cn(text, path):
    """命中国产厂商关键词、CNVD 编号，或 name/tags 里带中文（国产产品）即视为候选。"""
    head = text[:20000]
    hay = (head + " " + path).lower()
    if any(n in hay for n in ALL_NEEDLES):
        return True
    if reCNVDMarker.search(head):
        return True
    for m in reNameTags.finditer(head):
        if reCJK.search(m.group(1)):
            return True
    return False


def main():
    records = {}
    seen_keys = set()
    stats = Counter()
    only = [x.strip() for x in os.environ.get("CN_POC_ONLY", "").split(",") if x.strip()]
    for repo, root in SOURCES.items():
        if only and repo not in only:
            continue
        if not root or not os.path.isdir(root):
            print("skip missing", repo, root, file=sys.stderr)
            continue
        files = sorted(glob.glob(root + "/**/*", recursive=True))
        print("scan", repo, len(files), "files", file=sys.stderr, flush=True)
        for idx, path in enumerate(files):
            if not os.path.isfile(path):
                continue
            low = path.lower()
            try:
                if low.endswith((".yaml", ".yml")):
                    head = open(path, encoding="utf-8", errors="ignore").read(6000)
                    if not looks_cn(head, path):
                        stats["skipped_not_cn"] += 1
                        continue
                    if re.search(r"^rules:\s*$", head, re.M) or re.search(r"^name:\s*poc-yaml-", head, re.M):
                        recs = convert_xray(path, repo)
                        kind = "xray_yaml"
                    elif re.search(r"^rules:\s*\n\s*-\s", head, re.M):
                        recs = convert_afrog(path, repo)
                        kind = "afrog_yaml"
                    else:
                        recs = convert_nuclei_yaml(path, repo)
                        kind = "nuclei_yaml"
                elif low.endswith(".md"):
                    if not looks_cn(open(path, encoding="utf-8", errors="ignore").read(20000), path):
                        stats["skipped_not_cn"] += 1
                        continue
                    recs = convert_markdown(path, repo)
                    kind = "markdown"
                else:
                    continue
            except Exception:
                stats["error"] += 1
                continue
            stats[kind + "_files"] += 1
            for r in recs:
                if len(r.get("content", "")) > 200_000:
                    stats["skipped_oversize"] += 1
                    continue
                try:
                    key = dedupe_key(r)
                except Exception:
                    key = r["template_id"]
                if key in seen_keys:
                    stats["dup"] += 1
                    continue
                seen_keys.add(key)
                records[r["template_id"]] = r
                stats["new"] += 1
            if idx % 20000 == 0:
                print("  ..", repo, idx, "records", len(records), file=sys.stderr, flush=True)
        print("done", repo, "records so far", len(records), file=sys.stderr, flush=True)

    # 保留：能归属国产厂商/指纹，或带 CNVD 编号，或名称含中文（国产产品）
    records = {
        k: v for k, v in records.items()
        if v.get("vendor") or v.get("fingerprint") or v.get("cnvd_id") or reCJK.search(v.get("name", ""))
    }
    with open(OUT, "w", encoding="utf-8") as f:
        for r in records.values():
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("OUT", OUT, "total", len(records))
    print("STATS", dict(stats))
    print("BY FORMAT", dict(Counter(r["original_format"] for r in records.values())))
    print("BY VENDOR", Counter(r["vendor"] for r in records.values()).most_common(40))
    print("BY CATEGORY", Counter(r["category"] for r in records.values()).most_common(20))
    print("BY CONFIDENCE", dict(Counter(r["confidence"] for r in records.values())))


if __name__ == "__main__":
    main()
