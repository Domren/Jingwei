#!/usr/bin/env bash
# gosec 基线扫描：只排除已逐类核对为噪声/协议兼容的规则，保留真实风险规则。
# 排除项依据：精卫代码安全检测-2026-12-17.md
#   G104 未处理错误（大量有意忽略）
#   G115 整数转换（解析/加密/指纹库的显式转换）
#   G706 SSRF/日志注入（扫描器本身就要请求任意目标，属功能面）
#   G501/G505 MD5/SHA1（协议兼容与指纹计算，不用于口令/令牌）
set -euo pipefail
cd "$(dirname "$0")/.."
gosec -exclude-dir=web -exclude-dir=server/webui \
  -exclude=G104,G115,G706,G501,G505 \
  -fmt=text ./...
