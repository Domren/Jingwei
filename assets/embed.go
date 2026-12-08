// Package assets 把仓库里的静态数据文件嵌入二进制。
//
// 为什么必须 embed：finger.yaml 只留在仓库里时镜像里没有它，指纹库只能靠人工跑
// cmd/fingerprint-import 导入——全新部署的空库会让「指纹驱动漏扫」整套静默失效
// （扫描照跑，但一条指纹都不命中）。嵌进二进制后，服务启动即可自检并补齐空库。
package assets

import _ "embed"

// FingerprintYAML 是 assets/fingerprint/finger.yaml 的原文（Hephaestus，Apache-2.0，
// 约 9,962 条规则、2MB）。启动时由 db.SeedFingerprintRules 在规则库为空时导入。
//
//go:embed fingerprint/finger.yaml
var FingerprintYAML []byte
